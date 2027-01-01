// simplewall
// Copyright (c) 2016-2026 Henry++
// Embedded userspace Tailscale client via tsnet_bridge.exe (zero OS routes / zero system Tailscale interference)

#include "global.h"
#include <shellapi.h>

static R_QUEUED_LOCK lock_ts_proc = PR_QUEUED_LOCK_INIT;
static HANDLE ts_hjob = NULL;
static HANDLE ts_hproc = NULL;
static HANDLE ts_hstdin_write = NULL;
static volatile LONG ts_bridge_pid = 0;
static uint16_t ts_ctrl_port = 0;
static uint16_t ts_tcp_port = 0;
static uint16_t ts_udp_port = 0;
static uint8_t ts_token_raw[16] = {0};
static char ts_token_hex[33] = {0};
static PR_STRING ts_bridge_exe_path = NULL;
static WCHAR ts_last_error[256] = {0};

static TS_ADAPTER_INFO ts_adapter_cache = {0};
static R_QUEUED_LOCK lock_ts_adapter = PR_QUEUED_LOCK_INIT;
static volatile LONG ts_refresh_in_progress = 0;
static volatile LONG ts_login_in_progress = 0;

// Stage a file from UNC share to local %ProgramData%\simplewall\runtime\ if needed
static PR_STRING _app_ts_resolve_bridge_exe ()
{
	PR_STRING src_path = _r_obj_concatstrings (2, _r_app_getdirectory ()->buffer, L"\\tsnet_bridge.exe");

	if (!src_path)
		return NULL;

	if (!_r_fs_isexists (&src_path->sr))
	{
		_r_obj_dereference (src_path);
		return NULL;
	}

	// If launched from a UNC network share (\\server\...), copy locally so Windows & WFP work smoothly
	if (src_path->buffer[0] == L'\\' && src_path->buffer[1] == L'\\')
	{
		WCHAR local_dir[MAX_PATH] = {0};
		WCHAR local_exe[MAX_PATH] = {0};
		DWORD len = GetEnvironmentVariableW (L"ProgramData", local_dir, RTL_NUMBER_OF (local_dir) - 40);

		if (len == 0)
			len = GetTempPathW (RTL_NUMBER_OF (local_dir) - 40, local_dir);

		if (len > 0)
		{
			while (len > 0 && local_dir[len - 1] == L'\\')
				local_dir[--len] = UNICODE_NULL;

			wcscat_s (local_dir, RTL_NUMBER_OF (local_dir), L"\\simplewall");
			CreateDirectoryW (local_dir, NULL);
			wcscat_s (local_dir, RTL_NUMBER_OF (local_dir), L"\\runtime");
			CreateDirectoryW (local_dir, NULL);

			_r_str_printf (local_exe, RTL_NUMBER_OF (local_exe), L"%s\\tsnet_bridge.exe", local_dir);

			// Copy if missing or size differs
			WIN32_FILE_ATTRIBUTE_DATA src_attr = {0}, dst_attr = {0};
			BOOLEAN need_copy = TRUE;

			if (GetFileAttributesExW (src_path->buffer, GetFileExInfoStandard, &src_attr) &&
				GetFileAttributesExW (local_exe, GetFileExInfoStandard, &dst_attr))
			{
				if (src_attr.nFileSizeLow == dst_attr.nFileSizeLow &&
					src_attr.nFileSizeHigh == dst_attr.nFileSizeHigh &&
					CompareFileTime (&src_attr.ftLastWriteTime, &dst_attr.ftLastWriteTime) == 0)
				{
					need_copy = FALSE;
				}
			}

			if (!need_copy || CopyFileW (src_path->buffer, local_exe, FALSE))
			{
				_r_obj_dereference (src_path);
				return _r_obj_createstring (local_exe);
			}
		}
	}

	return src_path;
}

static BOOLEAN _app_ts_http_request (
	_In_ const char *method,
	_In_ const char *path,
	_Out_opt_ char **out_body,
	_Out_opt_ size_t *out_len,
	_In_ int timeout_ms
)
{
	uint16_t port;
	char tok[33];
	SOCKET s;
	struct sockaddr_in sa;
	char req[512];
	int req_len;
	DWORD tv_ms = (DWORD)(timeout_ms > 0 ? timeout_ms : 8000);
	size_t cap = 4096;
	size_t total = 0;
	char *buf = NULL;
	BOOLEAN ok = FALSE;

	if (out_body)
		*out_body = NULL;
	if (out_len)
		*out_len = 0;

	_r_queuedlock_acquireshared (&lock_ts_proc);
	port = ts_ctrl_port;
	memcpy (tok, ts_token_hex, sizeof (tok));
	_r_queuedlock_releaseshared (&lock_ts_proc);

	if (port == 0)
		return FALSE;

	s = socket (AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (s == INVALID_SOCKET)
		return FALSE;

	setsockopt (s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv_ms, (int)sizeof (tv_ms));
	setsockopt (s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv_ms, (int)sizeof (tv_ms));

	RtlZeroMemory (&sa, sizeof (sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
	sa.sin_port = htons (port);

	if (connect (s, (const struct sockaddr *)&sa, (int)sizeof (sa)) != 0)
	{
		closesocket (s);
		return FALSE;
	}

	req_len = _snprintf_s (
		req,
		sizeof (req),
		_TRUNCATE,
		"%s %s HTTP/1.0\r\nHost: 127.0.0.1\r\nX-Token: %s\r\nConnection: close\r\n\r\n",
		method,
		path,
		tok
	);

	if (req_len <= 0 || send (s, req, req_len, 0) != req_len)
	{
		closesocket (s);
		return FALSE;
	}

	buf = (char *)_r_mem_allocate (cap);

	for (;;)
	{
		if (total + 2048 > cap)
		{
			if (cap >= 4u * 1024u * 1024u)
				break;
			cap *= 2u;
			buf = (char *)_r_mem_reallocate (buf, cap);
		}

		int n = recv (s, buf + total, (int)(cap - total - 1), 0);
		if (n <= 0)
			break;
		total += (size_t)n;
	}

	closesocket (s);
	buf[total] = '\0';

	// Verify HTTP 200 status and find body after \r\n\r\n
	char *hdr_end = strstr (buf, "\r\n\r\n");
	if (hdr_end && strncmp (buf, "HTTP/1.", 7) == 0 && strstr (buf, " 200 ") != NULL && strstr (buf, " 200 ") < hdr_end)
	{
		char *body_start = hdr_end + 4;
		size_t body_len = total - (size_t)(body_start - buf);

		if (out_body)
		{
			char *copy = (char *)_r_mem_allocate (body_len + 1);
			if (body_len > 0)
				memcpy (copy, body_start, body_len);
			copy[body_len] = '\0';
			*out_body = copy;
		}
		if (out_len)
			*out_len = body_len;

		ok = TRUE;
	}

	_r_mem_free (buf);
	return ok;
}

static BOOLEAN _app_ts_parse_ports_json (
	_In_ const char *line,
	_Out_ uint16_t *out_ctrl,
	_Out_ uint16_t *out_tcp,
	_Out_ uint16_t *out_udp
)
{
	const char *p_ctrl = strstr (line, "\"ctrl\":");
	const char *p_tcp = strstr (line, "\"tcp\":");
	const char *p_udp = strstr (line, "\"udp\":");

	if (!p_ctrl || !p_tcp || !p_udp)
		return FALSE;

	unsigned long c = strtoul (p_ctrl + 7, NULL, 10);
	unsigned long t = strtoul (p_tcp + 6, NULL, 10);
	unsigned long u = strtoul (p_udp + 6, NULL, 10);

	if (c == 0 || c > 65535 || t == 0 || t > 65535 || u == 0 || u > 65535)
		return FALSE;

	*out_ctrl = (uint16_t)c;
	*out_tcp = (uint16_t)t;
	*out_udp = (uint16_t)u;
	return TRUE;
}

BOOLEAN _app_ts_ensure_started ()
{
	BOOLEAN ok = FALSE;

	_r_queuedlock_acquireexclusive (&lock_ts_proc);

	if (ts_hproc != NULL)
	{
		if (WaitForSingleObject (ts_hproc, 0) == WAIT_TIMEOUT && ts_ctrl_port != 0)
		{
			_r_queuedlock_releaseexclusive (&lock_ts_proc);
			return TRUE;
		}

		// Old process died -> clean up handles before restarting
		CloseHandle (ts_hproc);
		ts_hproc = NULL;
		if (ts_hstdin_write)
		{
			CloseHandle (ts_hstdin_write);
			ts_hstdin_write = NULL;
		}
		_InterlockedExchange (&ts_bridge_pid, 0);
		ts_ctrl_port = 0;
		ts_tcp_port = 0;
		ts_udp_port = 0;
	}

	PR_STRING exe_path = _app_ts_resolve_bridge_exe ();

	if (!exe_path)
	{
		_r_str_copy (ts_last_error, RTL_NUMBER_OF (ts_last_error), L"tsnet_bridge.exe was not found next to simplewall.exe.");
		_r_queuedlock_releaseexclusive (&lock_ts_proc);
		return FALSE;
	}

	_r_obj_movereference ((PVOID_PTR)&ts_bridge_exe_path, _r_obj_reference (exe_path));

	// Generate fresh 16-byte random auth token
	wg_random_bytes (ts_token_raw, 16);
	static const char hex_digits[] = "0123456789abcdef";
	for (int i = 0; i < 16; i++)
	{
		ts_token_hex[i * 2] = hex_digits[(ts_token_raw[i] >> 4) & 0x0F];
		ts_token_hex[i * 2 + 1] = hex_digits[ts_token_raw[i] & 0x0F];
	}
	ts_token_hex[32] = '\0';

	// Always store tsnet state in local AppData profile directory (never on SMB/UNC)
	WCHAR state_dir_buf[MAX_PATH] = {0};
	PR_STRING prof_dir = _r_app_getprofiledirectory ();
	if (prof_dir && prof_dir->buffer[0] != L'\\')
	{
		_r_str_printf (state_dir_buf, RTL_NUMBER_OF (state_dir_buf), L"%s\\tsnet_state", prof_dir->buffer);
	}
	else
	{
		WCHAR appdata[MAX_PATH] = {0};
		DWORD len = GetEnvironmentVariableW (L"LOCALAPPDATA", appdata, RTL_NUMBER_OF (appdata) - 40);
		if (len == 0)
			len = GetTempPathW (RTL_NUMBER_OF (appdata) - 40, appdata);
		while (len > 0 && appdata[len - 1] == L'\\')
			appdata[--len] = UNICODE_NULL;
		_r_str_printf (state_dir_buf, RTL_NUMBER_OF (state_dir_buf), L"%s\\simplewall\\tsnet_state", appdata);
	}

	// Sanitized hostname simplewall-<pc>
	WCHAR host_wide[64] = L"simplewall";
	WCHAR comp_name[64] = {0};
	DWORD comp_len = RTL_NUMBER_OF (comp_name);

	if (GetComputerNameW (comp_name, &comp_len) && comp_len > 0)
	{
		size_t pos = 0;
		const WCHAR *prefix = L"simplewall-";
		while (prefix[pos] && pos + 1 < RTL_NUMBER_OF (host_wide))
		{
			host_wide[pos] = prefix[pos];
			pos++;
		}
		for (DWORD i = 0; i < comp_len && pos + 1 < RTL_NUMBER_OF (host_wide); i++)
		{
			WCHAR ch = comp_name[i];
			if (ch >= L'A' && ch <= L'Z')
				host_wide[pos++] = (WCHAR)(ch - L'A' + L'a');
			else if ((ch >= L'a' && ch <= L'z') || (ch >= L'0' && ch <= L'9') || ch == L'-')
				host_wide[pos++] = ch;
		}
		while (pos > 0 && host_wide[pos - 1] == L'-')
			pos--;
		host_wide[pos] = UNICODE_NULL;
	}

	WCHAR tok_wide[40] = {0};
	for (int i = 0; i < 32; i++)
		tok_wide[i] = (WCHAR)ts_token_hex[i];

	PR_STRING cmdline = _r_format_string (
		L"\"%s\" -dir \"%s\" -host \"%s\" -token %s",
		exe_path->buffer,
		state_dir_buf,
		host_wide,
		tok_wide
	);

	_r_obj_dereference (exe_path);

	if (!cmdline)
	{
		_r_queuedlock_releaseexclusive (&lock_ts_proc);
		return FALSE;
	}

	// Create Job Object so Windows kills tsnet_bridge.exe automatically when simplewall exits
	if (!ts_hjob)
	{
		ts_hjob = CreateJobObjectW (NULL, NULL);
		if (ts_hjob)
		{
			JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = {0};
			jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
			SetInformationJobObject (ts_hjob, JobObjectExtendedLimitInformation, &jeli, sizeof (jeli));
		}
	}

	SECURITY_ATTRIBUTES sa = {0};
	sa.nLength = sizeof (sa);
	sa.bInheritHandle = TRUE;

	HANDLE h_stdout_read = NULL, h_stdout_write = NULL;
	HANDLE h_stdin_read = NULL, h_stdin_write = NULL;

	if (!CreatePipe (&h_stdout_read, &h_stdout_write, &sa, 0) ||
		!CreatePipe (&h_stdin_read, &h_stdin_write, &sa, 0))
	{
		_r_str_printf (ts_last_error, RTL_NUMBER_OF (ts_last_error), L"Failed to create pipes (error %lu).", GetLastError ());
		goto cleanup_pipes;
	}

	SetHandleInformation (h_stdout_read, HANDLE_FLAG_INHERIT, 0);
	SetHandleInformation (h_stdin_write, HANDLE_FLAG_INHERIT, 0);

	STARTUPINFOW si = {0};
	PROCESS_INFORMATION pi = {0};
	si.cb = sizeof (si);
	si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
	si.wShowWindow = SW_HIDE;
	si.hStdInput = h_stdin_read;
	si.hStdOutput = h_stdout_write;
	si.hStdError = h_stdout_write;

	if (!CreateProcessW (NULL, cmdline->buffer, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
	{
		_r_str_printf (ts_last_error, RTL_NUMBER_OF (ts_last_error), L"Failed to launch tsnet_bridge.exe (error %lu).", GetLastError ());
		goto cleanup_pipes;
	}

	CloseHandle (h_stdout_write);
	h_stdout_write = NULL;
	CloseHandle (h_stdin_read);
	h_stdin_read = NULL;

	if (ts_hjob)
		AssignProcessToJobObject (ts_hjob, pi.hProcess);

	CloseHandle (pi.hThread);

	// Read JSON ready line {"ctrl":...,"tcp":...,"udp":...}\n with 15s timeout
	char line_buf[512] = {0};
	size_t line_len = 0;
	ULONG64 deadline = _r_sys_gettickcount64 () + 15000ULL;

	while (_r_sys_gettickcount64 () < deadline && line_len + 1 < sizeof (line_buf))
	{
		DWORD avail = 0;
		if (!PeekNamedPipe (h_stdout_read, NULL, 0, NULL, &avail, NULL))
			break;

		if (avail == 0)
		{
			if (WaitForSingleObject (pi.hProcess, 50) == WAIT_OBJECT_0)
				break;
			continue;
		}

		DWORD got = 0;
		if (!ReadFile (h_stdout_read, line_buf + line_len, (DWORD)(sizeof (line_buf) - 1 - line_len), &got, NULL) || got == 0)
			break;

		line_len += got;
		line_buf[line_len] = '\0';

		if (strchr (line_buf, '\n') != NULL)
			break;
	}

	CloseHandle (h_stdout_read);
	h_stdout_read = NULL;

	uint16_t cp = 0, tp = 0, up = 0;

	if (_app_ts_parse_ports_json (line_buf, &cp, &tp, &up))
	{
		ts_hproc = pi.hProcess;
		ts_hstdin_write = h_stdin_write;
		h_stdin_write = NULL;
		_InterlockedExchange (&ts_bridge_pid, (LONG)pi.dwProcessId);
		ts_ctrl_port = cp;
		ts_tcp_port = tp;
		ts_udp_port = up;
		ts_last_error[0] = UNICODE_NULL;
		ok = TRUE;
	}
	else
	{
		DWORD ec = 0;
		GetExitCodeProcess (pi.hProcess, &ec);
		_r_str_printf (ts_last_error, RTL_NUMBER_OF (ts_last_error), L"tsnet_bridge.exe did not initialize (exit code %lu).", ec);
		TerminateProcess (pi.hProcess, 1);
		CloseHandle (pi.hProcess);
	}

cleanup_pipes:
	if (h_stdout_read) CloseHandle (h_stdout_read);
	if (h_stdout_write) CloseHandle (h_stdout_write);
	if (h_stdin_read) CloseHandle (h_stdin_read);
	if (h_stdin_write) CloseHandle (h_stdin_write);
	_r_obj_dereference (cmdline);

	_r_queuedlock_releaseexclusive (&lock_ts_proc);

	// Ensure WFP allows tsnet_bridge.exe and simplewall.exe even if filters were already installed before this run
	if (ok && _wfp_isfiltersinstalled ())
		_wfp_createglobalfilters (_wfp_getenginehandle (), DBG_ARG, FALSE);

	return ok;
}

VOID _app_ts_shutdown ()
{
	_r_queuedlock_acquireexclusive (&lock_ts_proc);

	ts_ctrl_port = 0;
	ts_tcp_port = 0;
	ts_udp_port = 0;
	_InterlockedExchange (&ts_bridge_pid, 0);

	if (ts_hstdin_write)
	{
		CloseHandle (ts_hstdin_write);
		ts_hstdin_write = NULL;
	}

	if (ts_hproc)
	{
		if (WaitForSingleObject (ts_hproc, 1500) != WAIT_OBJECT_0)
			TerminateProcess (ts_hproc, 0);
		CloseHandle (ts_hproc);
		ts_hproc = NULL;
	}

	if (ts_hjob)
	{
		CloseHandle (ts_hjob);
		ts_hjob = NULL;
	}

	_r_obj_clearreference ((PVOID_PTR)&ts_bridge_exe_path);
	_r_queuedlock_releaseexclusive (&lock_ts_proc);
}

BOOLEAN _app_ts_is_available ()
{
	BOOLEAN avail;

	_r_queuedlock_acquireshared (&lock_ts_proc);
	avail = (ts_hproc != NULL && ts_ctrl_port != 0);
	_r_queuedlock_releaseshared (&lock_ts_proc);

	return avail;
}

ULONG _app_ts_get_bridge_pid ()
{
	return (ULONG)_InterlockedCompareExchange (&ts_bridge_pid, 0, 0);
}

BOOLEAN _app_ts_get_relay_endpoints (
	_Out_ uint16_t *out_tcp_port,
	_Out_ uint16_t *out_udp_port,
	_Out_writes_bytes_(16) uint8_t out_token[16]
)
{
	BOOLEAN ok = FALSE;

	_r_queuedlock_acquireshared (&lock_ts_proc);
	if (ts_hproc != NULL && ts_tcp_port != 0 && ts_udp_port != 0)
	{
		*out_tcp_port = ts_tcp_port;
		*out_udp_port = ts_udp_port;
		memcpy (out_token, ts_token_raw, 16);
		ok = TRUE;
	}
	_r_queuedlock_releaseshared (&lock_ts_proc);

	return ok;
}

BOOLEAN _app_ts_is_logged_in ()
{
	char *body = NULL;
	BOOLEAN running = FALSE;

	if (!_app_ts_is_available ())
		return FALSE;

	if (_app_ts_http_request ("GET", "/state", &body, NULL, 2000) && body)
	{
		if (strncmp (body, "Running", 7) == 0)
			running = TRUE;
		_r_mem_free (body);
	}

	return running;
}

BOOLEAN _app_ts_query_status (
	_Out_ PTS_STATUS out_status
)
{
	char *body = NULL;
	size_t body_len = 0;
	BOOLEAN ok = FALSE;

	RtlZeroMemory (out_status, sizeof (*out_status));

	if (!_app_ts_ensure_started ())
		return FALSE;

	if (_app_ts_http_request ("GET", "/status", &body, &body_len, 6000) && body)
	{
		if (body_len > 0)
			ok = ts_parse_status_json (body, body_len, out_status);
		_r_mem_free (body);
	}

	return ok;
}

BOOLEAN _app_ts_set_exit_node_cli (
	_In_opt_ LPCWSTR exit_node_ip
)
{
	char path_buf[192] = "/exit-node?ip=";

	if (!_app_ts_ensure_started ())
		return FALSE;

	if (exit_node_ip && exit_node_ip[0])
	{
		char ip_utf8[128] = {0};
		WideCharToMultiByte (CP_UTF8, 0, exit_node_ip, -1, ip_utf8, (int)sizeof (ip_utf8), NULL, NULL);
		_snprintf_s (path_buf, sizeof (path_buf), _TRUNCATE, "/exit-node?ip=%s", ip_utf8);
	}

	return _app_ts_http_request ("POST", path_buf, NULL, NULL, 10000);
}

BOOLEAN _app_ts_detect_adapters (
	_In_opt_ const TS_STATUS *ts_status,
	_Out_ PTS_ADAPTER_INFO out_info
)
{
	ULONG buf_len = 32768;
	PIP_ADAPTER_ADDRESSES addrs = NULL;
	ULONG rc;
	ULONG best_phys_metric = ULONG_MAX;

	UNREFERENCED_PARAMETER (ts_status);

	RtlZeroMemory (out_info, sizeof (*out_info));

	for (INT attempt = 0; attempt < 3; attempt++)
	{
		addrs = (PIP_ADAPTER_ADDRESSES)_r_mem_allocate (buf_len);
		rc = GetAdaptersAddresses (AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, NULL, addrs, &buf_len);

		if (rc == ERROR_SUCCESS)
			break;

		_r_mem_free (addrs);
		addrs = NULL;

		if (rc != ERROR_BUFFER_OVERFLOW)
			return FALSE;
	}

	if (!addrs)
		return FALSE;

	for (PIP_ADAPTER_ADDRESSES a = addrs; a != NULL; a = a->Next)
	{
		uint8_t v4[4] = {0}, v6[16] = {0};
		BOOLEAN has_v4 = FALSE, has_v6 = FALSE;

		if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
			continue;

		if ((a->FriendlyName && wcsstr (a->FriendlyName, L"Tailscale") != NULL) ||
			(a->Description && wcsstr (a->Description, L"Tailscale") != NULL))
		{
			continue;
		}

		for (PIP_ADAPTER_UNICAST_ADDRESS u = a->FirstUnicastAddress; u != NULL; u = u->Next)
		{
			if (!u->Address.lpSockaddr)
				continue;

			if (u->Address.lpSockaddr->sa_family == AF_INET)
			{
				struct sockaddr_in *sin = (struct sockaddr_in *)u->Address.lpSockaddr;
				if (!has_v4)
				{
					memcpy (v4, &sin->sin_addr, 4);
					has_v4 = TRUE;
				}
			}
			else if (u->Address.lpSockaddr->sa_family == AF_INET6)
			{
				struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)u->Address.lpSockaddr;
				uint8_t tmp[16];
				memcpy (tmp, &sin6->sin6_addr, 16);

				if (tmp[0] == 0xFE && (tmp[1] & 0xC0) == 0x80)
					continue;

				if (!has_v6)
				{
					memcpy (v6, tmp, 16);
					has_v6 = TRUE;
				}
			}
		}

		if (a->FirstGatewayAddress != NULL && (has_v4 || has_v6))
		{
			ULONG metric = a->Ipv4Metric;

			if (!out_info->has_phys_adapter || metric < best_phys_metric)
			{
				best_phys_metric = metric;
				out_info->phys_if_idx = a->IfIndex;
				out_info->has_phys_adapter = TRUE;

				if (has_v4)
				{
					memcpy (out_info->phys_ipv4, v4, 4);
					out_info->has_phys_ipv4 = TRUE;
				}

				if (has_v6)
				{
					memcpy (out_info->phys_ipv6, v6, 16);
					out_info->has_phys_ipv6 = TRUE;
				}
			}
		}
	}

	_r_mem_free (addrs);

	_r_queuedlock_acquireexclusive (&lock_ts_adapter);
	ts_adapter_cache = *out_info;
	_r_queuedlock_releaseexclusive (&lock_ts_adapter);

	return out_info->has_phys_adapter;
}

BOOLEAN _app_ts_get_adapter_info (
	_Out_ PTS_ADAPTER_INFO out_info
)
{
	_r_queuedlock_acquireshared (&lock_ts_adapter);
	*out_info = ts_adapter_cache;
	_r_queuedlock_releaseshared (&lock_ts_adapter);

	return out_info->has_phys_adapter;
}

BOOLEAN _app_ts_is_tailscale_app (
	_In_ ULONG app_hash
)
{
	PITEM_APP ptr_app;
	BOOLEAN is_ts = FALSE;

	if (app_hash == 0)
		return FALSE;

	ptr_app = _app_getappitem (app_hash);

	if (ptr_app)
	{
		if (ptr_app->real_path)
		{
			if (_r_str_isendsswith2 (&ptr_app->real_path->sr, L"\\tsnet_bridge.exe", TRUE) ||
				_r_str_isendsswith2 (&ptr_app->real_path->sr, L"\\tailscaled.exe", TRUE) ||
				_r_str_isendsswith2 (&ptr_app->real_path->sr, L"\\tailscale-ipn.exe", TRUE) ||
				_r_str_isendsswith2 (&ptr_app->real_path->sr, L"\\tailscale.exe", TRUE))
			{
				is_ts = TRUE;
			}
		}

		_r_obj_dereference (ptr_app);
	}

	return is_ts;
}

static VOID _app_ts_allow_app_wfp (
	_In_ HANDLE engine_handle,
	_Inout_ PR_ARRAY guids,
	_In_ PR_STRING exe_path,
	_In_ LPCWSTR label_out,
	_In_ LPCWSTR label_in
)
{
	FWP_BYTE_BLOB *byte_blob = NULL;
	FWPM_FILTER_CONDITION0 fwfc[1] = {0};

	if (!exe_path)
		return;

	if (NT_SUCCESS (_FwpmGetAppIdFromFileName1 ((PVOID_PTR)&byte_blob, exe_path, DATA_APP_REGULAR)) && byte_blob)
	{
		fwfc[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
		fwfc[0].matchType = FWP_MATCH_EQUAL;
		fwfc[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
		fwfc[0].conditionValue.byteBlob = byte_blob;

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, label_out, fwfc, 1, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, label_out, fwfc, 1, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, label_in, fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, label_in, fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);

		ByteBlobFree ((PVOID_PTR)&byte_blob);
	}
}

VOID _app_ts_createwfpfilters (
	_In_ HANDLE engine_handle,
	_Inout_ PR_ARRAY guids
)
{
	PR_STRING bridge_path = NULL;

	// Allow simplewall.exe local transparent TCP relay & localhost IPC
	if (config.my_path)
		_app_ts_allow_app_wfp (engine_handle, guids, config.my_path, L"AllowSimplewallRelayOut", L"AllowSimplewallRelayIn");

	// Allow tsnet_bridge.exe outbound (Tailscale control plane, DERP, WireGuard) & localhost IPC
	_r_queuedlock_acquireshared (&lock_ts_proc);
	if (ts_bridge_exe_path)
		bridge_path = _r_obj_reference (ts_bridge_exe_path);
	_r_queuedlock_releaseshared (&lock_ts_proc);

	if (!bridge_path)
		bridge_path = _app_ts_resolve_bridge_exe ();

	if (bridge_path)
	{
		_app_ts_allow_app_wfp (engine_handle, guids, bridge_path, L"AllowTsnetBridgeOut", L"AllowTsnetBridgeIn");
		_r_obj_dereference (bridge_path);
	}
}

BOOLEAN _app_ts_refresh_sync (
	_In_opt_ HWND hwnd
)
{
	TS_STATUS st;
	TS_ADAPTER_INFO ad;

	_app_ts_detect_adapters (NULL, &ad);

	if (!_app_ts_ensure_started ())
		return FALSE;

	if (!_app_ts_query_status (&st))
		return FALSE;

	_app_wg_sync_tailscale_nodes (hwnd, &st);
	return TRUE;
}

static NTSTATUS NTAPI _app_ts_refresh_thread (
	_In_ PVOID arglist
)
{
	HWND hwnd = (HWND)arglist;

	if (_app_ts_ensure_started ())
	{
		for (int i = 0; i < 8; i++)
		{
			if (_app_ts_is_logged_in ())
				break;
			Sleep (500);
		}
	}

	_app_ts_refresh_sync (hwnd);
	_InterlockedExchange (&ts_refresh_in_progress, 0);

	return STATUS_SUCCESS;
}

VOID _app_ts_refresh_async (
	_In_opt_ HWND hwnd
)
{
	R_ENVIRONMENT environment;

	if (_InterlockedCompareExchange (&ts_refresh_in_progress, 1, 0) != 0)
		return;

	_r_sys_setenvironment (&environment, THREAD_PRIORITY_BELOW_NORMAL, IoPriorityLow, MEMORY_PRIORITY_NORMAL);

	if (!NT_SUCCESS (_r_sys_createthread (NULL, NtCurrentProcess (), &_app_ts_refresh_thread, hwnd, &environment, L"TailscaleRefresh")))
		_InterlockedExchange (&ts_refresh_in_progress, 0);
}

static NTSTATUS NTAPI _app_ts_login_thread (
	_In_ PVOID arglist
)
{
	HWND hwnd = (HWND)arglist;
	char *body = NULL;

	if (!_app_ts_ensure_started ())
	{
		if (hwnd)
			_r_show_message (hwnd, MB_OK | MB_ICONERROR, L"Tailscale", ts_last_error[0] ? ts_last_error : L"Failed to start tsnet_bridge.exe.");
		_InterlockedExchange (&ts_login_in_progress, 0);
		return STATUS_SUCCESS;
	}

	if (_app_ts_http_request ("POST", "/login", &body, NULL, 15000) && body)
	{
		if (strncmp (body, "URL:", 4) == 0 && body[4] != '\0')
		{
			WCHAR url_wide[512] = {0};
			MultiByteToWideChar (CP_UTF8, 0, body + 4, -1, url_wide, (int)RTL_NUMBER_OF (url_wide));
			ShellExecuteW (hwnd, L"open", url_wide, NULL, NULL, SW_SHOWNORMAL);

			for (int i = 0; i < 180; i++)
			{
				if (_app_ts_is_logged_in ())
					break;
				Sleep (1000);
			}
		}

		_r_mem_free (body);

		if (_app_ts_is_logged_in ())
		{
			Sleep (800);
			_app_ts_refresh_sync (hwnd);
		}
	}
	else if (hwnd)
	{
		_r_show_message (hwnd, MB_OK | MB_ICONERROR, L"Tailscale", L"Could not start Tailscale login flow. Ensure simplewall allows tsnet_bridge.exe internet access.");
	}

	_InterlockedExchange (&ts_login_in_progress, 0);
	return STATUS_SUCCESS;
}

VOID _app_ts_login_async (
	_In_opt_ HWND hwnd
)
{
	R_ENVIRONMENT environment;

	if (_InterlockedCompareExchange (&ts_login_in_progress, 1, 0) != 0)
		return;

	_r_sys_setenvironment (&environment, THREAD_PRIORITY_NORMAL, IoPriorityNormal, MEMORY_PRIORITY_NORMAL);

	if (!NT_SUCCESS (_r_sys_createthread (NULL, NtCurrentProcess (), &_app_ts_login_thread, hwnd, &environment, L"TailscaleLogin")))
		_InterlockedExchange (&ts_login_in_progress, 0);
}

static NTSTATUS NTAPI _app_ts_logout_thread (
	_In_ PVOID arglist
)
{
	HWND hwnd = (HWND)arglist;

	_app_ts_set_exit_node_cli (NULL);
	_app_ts_http_request ("POST", "/logout", NULL, NULL, 6000);

	TS_STATUS empty_st;
	RtlZeroMemory (&empty_st, sizeof (empty_st));
	_app_wg_sync_tailscale_nodes (hwnd, &empty_st);

	return STATUS_SUCCESS;
}

VOID _app_ts_logout_async (
	_In_opt_ HWND hwnd
)
{
	R_ENVIRONMENT environment;
	_r_sys_setenvironment (&environment, THREAD_PRIORITY_NORMAL, IoPriorityNormal, MEMORY_PRIORITY_NORMAL);
	_r_sys_createthread (NULL, NtCurrentProcess (), &_app_ts_logout_thread, hwnd, &environment, L"TailscaleLogout");
}
