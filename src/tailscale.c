// simplewall
// Copyright (c) 2016-2026 Henry++
// Embedded userspace Tailscale client via tsnet_bridge.dll (zero OS routes / zero system Tailscale interference)

#include "global.h"
#include "tsnet_dyn.h"
#include <shellapi.h>

static TSNET_API ts_api = {0};
static R_QUEUED_LOCK lock_ts_api = PR_QUEUED_LOCK_INIT;
static BOOLEAN ts_started = FALSE;

static TS_ADAPTER_INFO ts_adapter_cache = {0};
static R_QUEUED_LOCK lock_ts_adapter = PR_QUEUED_LOCK_INIT;
static volatile LONG ts_refresh_in_progress = 0;
static volatile LONG ts_login_in_progress = 0;

static BOOLEAN _app_ts_load_dll_locked ()
{
	PR_STRING dll_path;
	HMODULE hmod = NULL;

	if (ts_api.hmodule && ts_api.Start)
		return TRUE;

	dll_path = _r_obj_concatstrings (2, _r_app_getdirectory ()->buffer, L"\\tsnet_bridge.dll");

	if (dll_path)
	{
		hmod = LoadLibraryW (dll_path->buffer);
		_r_obj_dereference (dll_path);
	}

	if (!hmod)
		hmod = LoadLibraryW (L"tsnet_bridge.dll");

	if (!hmod)
		return FALSE;

	ts_api.Start = (PFN_TSNET_START)GetProcAddress (hmod, "tsnet_start");
	ts_api.Stop = (PFN_TSNET_STOP)GetProcAddress (hmod, "tsnet_stop");
	ts_api.GetState = (PFN_TSNET_GET_STATE)GetProcAddress (hmod, "tsnet_get_state");
	ts_api.StartLogin = (PFN_TSNET_START_LOGIN)GetProcAddress (hmod, "tsnet_start_login");
	ts_api.Logout = (PFN_TSNET_LOGOUT)GetProcAddress (hmod, "tsnet_logout");
	ts_api.GetStatusJson = (PFN_TSNET_GET_STATUS_JSON)GetProcAddress (hmod, "tsnet_get_status_json");
	ts_api.SetExitNode = (PFN_TSNET_SET_EXIT_NODE)GetProcAddress (hmod, "tsnet_set_exit_node");
	ts_api.TcpDial = (PFN_TSNET_TCP_DIAL)GetProcAddress (hmod, "tsnet_tcp_dial");
	ts_api.TcpRead = (PFN_TSNET_TCP_READ)GetProcAddress (hmod, "tsnet_tcp_read");
	ts_api.TcpWrite = (PFN_TSNET_TCP_WRITE)GetProcAddress (hmod, "tsnet_tcp_write");
	ts_api.TcpClose = (PFN_TSNET_TCP_CLOSE)GetProcAddress (hmod, "tsnet_tcp_close");
	ts_api.UdpDial = (PFN_TSNET_UDP_DIAL)GetProcAddress (hmod, "tsnet_udp_dial");
	ts_api.UdpWrite = (PFN_TSNET_UDP_WRITE)GetProcAddress (hmod, "tsnet_udp_write");
	ts_api.UdpRead = (PFN_TSNET_UDP_READ)GetProcAddress (hmod, "tsnet_udp_read");
	ts_api.UdpClose = (PFN_TSNET_UDP_CLOSE)GetProcAddress (hmod, "tsnet_udp_close");

	if (!ts_api.Start || !ts_api.Stop || !ts_api.GetState || !ts_api.StartLogin ||
		!ts_api.GetStatusJson || !ts_api.SetExitNode || !ts_api.TcpDial || !ts_api.UdpDial)
	{
		FreeLibrary (hmod);
		RtlZeroMemory (&ts_api, sizeof (ts_api));
		return FALSE;
	}

	ts_api.hmodule = hmod;
	return TRUE;
}

BOOLEAN _app_ts_ensure_started ()
{
	BOOLEAN ok = FALSE;

	_r_queuedlock_acquireexclusive (&lock_ts_api);

	if (ts_started && ts_api.hmodule)
	{
		_r_queuedlock_releaseexclusive (&lock_ts_api);
		return TRUE;
	}

	if (!_app_ts_load_dll_locked ())
	{
		_r_queuedlock_releaseexclusive (&lock_ts_api);
		return FALSE;
	}

	// Persistent state directory next to simplewall's profile/config folder
	PR_STRING state_dir = _r_obj_concatstrings (2, _r_app_getprofiledirectory ()->buffer, L"\\tsnet_state");
	PR_BYTE state_dir_utf8 = NULL;
	char host_buf[64] = "simplewall";
	WCHAR comp_name[64] = {0};
	DWORD comp_len = RTL_NUMBER_OF (comp_name);

	if (GetComputerNameW (comp_name, &comp_len) && comp_len > 0)
	{
		size_t pos = 0;
		const char *prefix = "simplewall-";
		while (prefix[pos] && pos + 1 < sizeof (host_buf))
		{
			host_buf[pos] = prefix[pos];
			pos++;
		}
		for (DWORD i = 0; i < comp_len && pos + 1 < sizeof (host_buf); i++)
		{
			WCHAR ch = comp_name[i];
			if (ch >= L'A' && ch <= L'Z')
				host_buf[pos++] = (char)(ch - L'A' + 'a');
			else if ((ch >= L'a' && ch <= L'z') || (ch >= L'0' && ch <= L'9') || ch == L'-')
				host_buf[pos++] = (char)ch;
		}
		while (pos > 0 && host_buf[pos - 1] == '-')
			pos--;
		host_buf[pos] = '\0';
	}

	if (state_dir)
	{
		_r_str_utf16toutf8 (&state_dir->sr, &state_dir_utf8);
		_r_obj_dereference (state_dir);
	}

	if (ts_api.Start (state_dir_utf8 ? state_dir_utf8->buffer : "", host_buf) != 0)
	{
		ts_started = TRUE;
		ok = TRUE;
	}

	if (state_dir_utf8)
		_r_obj_dereference (state_dir_utf8);

	_r_queuedlock_releaseexclusive (&lock_ts_api);
	return ok;
}

VOID _app_ts_shutdown ()
{
	PFN_TSNET_STOP stop_fn = NULL;

	_r_queuedlock_acquireexclusive (&lock_ts_api);
	if (ts_started && ts_api.Stop)
		stop_fn = ts_api.Stop;
	ts_started = FALSE;
	_r_queuedlock_releaseexclusive (&lock_ts_api);

	if (stop_fn)
		stop_fn ();
}

BOOLEAN _app_ts_is_available ()
{
	BOOLEAN avail;

	_r_queuedlock_acquireshared (&lock_ts_api);
	avail = (ts_started && ts_api.hmodule != NULL);
	_r_queuedlock_releaseshared (&lock_ts_api);

	return avail;
}

BOOLEAN _app_ts_is_logged_in ()
{
	PFN_TSNET_GET_STATE get_state_fn = NULL;
	char state_buf[64] = {0};

	_r_queuedlock_acquireshared (&lock_ts_api);
	if (ts_started && ts_api.GetState)
		get_state_fn = ts_api.GetState;
	_r_queuedlock_releaseshared (&lock_ts_api);

	if (!get_state_fn)
		return FALSE;

	return (get_state_fn (state_buf, (int)sizeof (state_buf)) != 0);
}

BOOLEAN _app_ts_query_status (
	_Out_ PTS_STATUS out_status
)
{
	PFN_TSNET_GET_STATUS_JSON fn = NULL;
	char *json_buf;
	int json_len;
	BOOLEAN ok = FALSE;

	RtlZeroMemory (out_status, sizeof (*out_status));

	if (!_app_ts_ensure_started ())
		return FALSE;

	_r_queuedlock_acquireshared (&lock_ts_api);
	fn = ts_api.GetStatusJson;
	_r_queuedlock_releaseshared (&lock_ts_api);

	if (!fn)
		return FALSE;

	// Allocate 1 MB buffer for Tailscale status JSON
	json_buf = (char *)_r_mem_allocate (1024 * 1024);
	json_len = fn (json_buf, 1024 * 1024);

	if (json_len > 0)
		ok = ts_parse_status_json (json_buf, (size_t)json_len, out_status);

	_r_mem_free (json_buf);
	return ok;
}

BOOLEAN _app_ts_set_exit_node_cli (
	_In_opt_ LPCWSTR exit_node_ip
)
{
	PFN_TSNET_SET_EXIT_NODE fn = NULL;
	char ip_utf8[128] = {0};

	if (!_app_ts_ensure_started ())
		return FALSE;

	_r_queuedlock_acquireshared (&lock_ts_api);
	fn = ts_api.SetExitNode;
	_r_queuedlock_releaseshared (&lock_ts_api);

	if (!fn)
		return FALSE;

	if (exit_node_ip && exit_node_ip[0])
	{
		WideCharToMultiByte (CP_UTF8, 0, exit_node_ip, -1, ip_utf8, (int)sizeof (ip_utf8), NULL, NULL);
		return (fn (ip_utf8) != 0);
	}

	return (fn ("") != 0);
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

		// Skip any system Tailscale Wintun adapter when picking the physical internet NIC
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
			if (_r_str_isendsswith2 (&ptr_app->real_path->sr, L"\\tailscaled.exe", TRUE) ||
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

VOID _app_ts_createwfpfilters (
	_In_ HANDLE engine_handle,
	_Inout_ PR_ARRAY guids
)
{
	FWP_BYTE_BLOB *byte_blob = NULL;
	FWPM_FILTER_CONDITION0 fwfc[1] = {0};

	// Always allow simplewall.exe outbound (embedded tsnet control plane / DERP / WireGuard)
	// and inbound (local transparent TCP relay listener) when firewall is active!
	if (!config.my_path)
		return;

	if (NT_SUCCESS (_FwpmGetAppIdFromFileName1 ((PVOID_PTR)&byte_blob, config.my_path, DATA_APP_REGULAR)) && byte_blob)
	{
		fwfc[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
		fwfc[0].matchType = FWP_MATCH_EQUAL;
		fwfc[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
		fwfc[0].conditionValue.byteBlob = byte_blob;

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowSimplewallTsnetOut", fwfc, 1, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowSimplewallTsnetOut", fwfc, 1, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowSimplewallRelayIn", fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowSimplewallRelayIn", fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);

		ByteBlobFree ((PVOID_PTR)&byte_blob);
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

	// Give embedded tsnet up to 4 seconds on initial startup to transition from Starting -> Running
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
	PFN_TSNET_START_LOGIN login_fn = NULL;
	char url_utf8[512] = {0};

	if (!_app_ts_ensure_started ())
	{
		if (hwnd)
			_r_show_message (hwnd, MB_OK | MB_ICONERROR, L"Tailscale", L"tsnet_bridge.dll was not found next to simplewall.exe.");
		_InterlockedExchange (&ts_login_in_progress, 0);
		return STATUS_SUCCESS;
	}

	_r_queuedlock_acquireshared (&lock_ts_api);
	login_fn = ts_api.StartLogin;
	_r_queuedlock_releaseshared (&lock_ts_api);

	if (login_fn)
	{
		int res = login_fn (url_utf8, (int)sizeof (url_utf8), 10000);

		if (res == 1 && url_utf8[0])
		{
			WCHAR url_wide[512] = {0};
			MultiByteToWideChar (CP_UTF8, 0, url_utf8, -1, url_wide, (int)RTL_NUMBER_OF (url_wide));
			ShellExecuteW (hwnd, L"open", url_wide, NULL, NULL, SW_SHOWNORMAL);

			// Poll up to 3 minutes for browser authentication to complete
			for (int i = 0; i < 180; i++)
			{
				if (_app_ts_is_logged_in ())
					break;
				Sleep (1000);
			}
		}

		if (_app_ts_is_logged_in ())
		{
			// Brief pause for netmap/peers to populate
			Sleep (800);
			_app_ts_refresh_sync (hwnd);
		}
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
	PFN_TSNET_LOGOUT logout_fn = NULL;

	_app_ts_set_exit_node_cli (NULL);

	_r_queuedlock_acquireshared (&lock_ts_api);
	logout_fn = ts_api.Logout;
	_r_queuedlock_releaseshared (&lock_ts_api);

	if (logout_fn)
		logout_fn ();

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

//
// Embedded tsnet userspace TCP/UDP transport wrappers
//

int64_t _app_ts_tcp_dial (
	_In_ const char *dst_ip,
	_In_ uint16_t dst_port,
	_In_ int timeout_ms
)
{
	PFN_TSNET_TCP_DIAL fn;

	_r_queuedlock_acquireshared (&lock_ts_api);
	fn = ts_started ? ts_api.TcpDial : NULL;
	_r_queuedlock_releaseshared (&lock_ts_api);

	return fn ? fn (dst_ip, dst_port, timeout_ms) : 0;
}

int _app_ts_tcp_read (
	_In_ int64_t conn_id,
	_Out_ void *buf,
	_In_ int buf_len
)
{
	PFN_TSNET_TCP_READ fn;

	_r_queuedlock_acquireshared (&lock_ts_api);
	fn = ts_started ? ts_api.TcpRead : NULL;
	_r_queuedlock_releaseshared (&lock_ts_api);

	return fn ? fn (conn_id, buf, buf_len) : -1;
}

int _app_ts_tcp_write (
	_In_ int64_t conn_id,
	_In_ const void *buf,
	_In_ int buf_len
)
{
	PFN_TSNET_TCP_WRITE fn;

	_r_queuedlock_acquireshared (&lock_ts_api);
	fn = ts_started ? ts_api.TcpWrite : NULL;
	_r_queuedlock_releaseshared (&lock_ts_api);

	return fn ? fn (conn_id, buf, buf_len) : -1;
}

VOID _app_ts_tcp_close (
	_In_ int64_t conn_id
)
{
	PFN_TSNET_TCP_CLOSE fn;

	_r_queuedlock_acquireshared (&lock_ts_api);
	fn = ts_api.TcpClose;
	_r_queuedlock_releaseshared (&lock_ts_api);

	if (fn && conn_id > 0)
		fn (conn_id);
}

int64_t _app_ts_udp_dial (
	_In_ const char *dst_ip,
	_In_ uint16_t dst_port,
	_In_ int timeout_ms
)
{
	PFN_TSNET_UDP_DIAL fn;

	_r_queuedlock_acquireshared (&lock_ts_api);
	fn = ts_started ? ts_api.UdpDial : NULL;
	_r_queuedlock_releaseshared (&lock_ts_api);

	return fn ? fn (dst_ip, dst_port, timeout_ms) : 0;
}

int _app_ts_udp_write (
	_In_ int64_t udp_id,
	_In_ const void *buf,
	_In_ int buf_len
)
{
	PFN_TSNET_UDP_WRITE fn;

	_r_queuedlock_acquireshared (&lock_ts_api);
	fn = ts_started ? ts_api.UdpWrite : NULL;
	_r_queuedlock_releaseshared (&lock_ts_api);

	return fn ? fn (udp_id, buf, buf_len) : -1;
}

int _app_ts_udp_read (
	_In_ int64_t udp_id,
	_Out_ void *buf,
	_In_ int buf_cap,
	_In_ int timeout_ms
)
{
	PFN_TSNET_UDP_READ fn;

	_r_queuedlock_acquireshared (&lock_ts_api);
	fn = ts_started ? ts_api.UdpRead : NULL;
	_r_queuedlock_releaseshared (&lock_ts_api);

	return fn ? fn (udp_id, buf, buf_cap, timeout_ms) : -1;
}

VOID _app_ts_udp_close (
	_In_ int64_t udp_id
)
{
	PFN_TSNET_UDP_CLOSE fn;

	_r_queuedlock_acquireshared (&lock_ts_api);
	fn = ts_api.UdpClose;
	_r_queuedlock_releaseshared (&lock_ts_api);

	if (fn && udp_id > 0)
		fn (udp_id);
}
