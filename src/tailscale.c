// simplewall
// Copyright (c) 2016-2026 Henry++
// Windows Tailscale client integration (exit node discovery, CLI control, adapter detection)

#include "global.h"

static TS_ADAPTER_INFO ts_adapter_cache = {0};
static R_QUEUED_LOCK lock_ts_adapter = PR_QUEUED_LOCK_INIT;
static volatile LONG ts_refresh_in_progress = 0;

static BOOLEAN ts_saved_metric_v4 = FALSE;
static BOOLEAN ts_orig_auto_v4 = TRUE;
static ULONG ts_orig_metric_v4 = 0;
static BOOLEAN ts_saved_metric_v6 = FALSE;
static BOOLEAN ts_orig_auto_v6 = TRUE;
static ULONG ts_orig_metric_v6 = 0;

_Ret_maybenull_
PR_STRING _app_ts_find_executable ()
{
	WCHAR path_buf[MAX_PATH] = {0};
	PR_STRING candidate;

	// 1. Standard Program Files installation path
	if (ExpandEnvironmentStringsW (L"%ProgramFiles%\\Tailscale\\tailscale.exe", path_buf, RTL_NUMBER_OF (path_buf)))
	{
		candidate = _r_obj_createstring (path_buf);

		if (_r_fs_isexists (&candidate->sr))
			return candidate;

		_r_obj_dereference (candidate);
	}

	// 2. Program Files (x86) fallback
	if (ExpandEnvironmentStringsW (L"%ProgramFiles(x86)%\\Tailscale\\tailscale.exe", path_buf, RTL_NUMBER_OF (path_buf)))
	{
		candidate = _r_obj_createstring (path_buf);

		if (_r_fs_isexists (&candidate->sr))
			return candidate;

		_r_obj_dereference (candidate);
	}

	// 3. Search PATH
	if (SearchPathW (NULL, L"tailscale.exe", NULL, RTL_NUMBER_OF (path_buf), path_buf, NULL) > 0)
		return _r_obj_createstring (path_buf);

	return NULL;
}

static BOOLEAN _app_ts_run_cli (
	_In_ LPCWSTR args,
	_Outptr_opt_result_maybenull_ PR_BYTE *out_stdout,
	_In_ DWORD timeout_ms
)
{
	PR_STRING exe_path;
	PR_STRING cmdline;
	SECURITY_ATTRIBUTES sa = {0};
	HANDLE hread = NULL, hwrite = NULL;
	STARTUPINFOW si = {0};
	PROCESS_INFORMATION pi = {0};
	DWORD exit_code = 1;
	BOOLEAN ok = FALSE;

	if (out_stdout)
		*out_stdout = NULL;

	exe_path = _app_ts_find_executable ();

	if (!exe_path)
		return FALSE;

	sa.nLength = sizeof (sa);
	sa.bInheritHandle = TRUE;

	if (!CreatePipe (&hread, &hwrite, &sa, 0))
	{
		_r_obj_dereference (exe_path);
		return FALSE;
	}

	SetHandleInformation (hread, HANDLE_FLAG_INHERIT, 0);

	si.cb = sizeof (si);
	si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
	si.wShowWindow = SW_HIDE;
	si.hStdOutput = hwrite;
	si.hStdError = hwrite;
	si.hStdInput = GetStdHandle (STD_INPUT_HANDLE);

	cmdline = _r_format_string (L"\"%s\" %s", exe_path->buffer, args);

	if (CreateProcessW (exe_path->buffer, cmdline->buffer, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
	{
		CloseHandle (hwrite);
		hwrite = NULL;

		// Read stdout into dynamically growing buffer (cap at 4 MB)
		SIZE_T cap = 16384;
		SIZE_T len = 0;
		PUCHAR buf = (PUCHAR)_r_mem_allocate (cap);
		DWORD bytes_read = 0;
		ULONG64 deadline = _r_sys_gettickcount64 () + timeout_ms;

		while (ReadFile (hread, buf + len, (DWORD)(cap - len), &bytes_read, NULL) && bytes_read > 0)
		{
			len += bytes_read;

			if (len == cap)
			{
				if (cap >= 4u * 1024u * 1024u)
					break;

				cap *= 2u;
				buf = (PUCHAR)_r_mem_reallocate (buf, cap);
			}

			if (_r_sys_gettickcount64 () > deadline)
				break;
		}

		DWORD remaining = (_r_sys_gettickcount64 () < deadline) ? (DWORD)(deadline - _r_sys_gettickcount64 ()) : 100;

		if (WaitForSingleObject (pi.hProcess, remaining) == WAIT_OBJECT_0)
		{
			if (GetExitCodeProcess (pi.hProcess, &exit_code) && exit_code == 0)
				ok = TRUE;
		}
		else
		{
			TerminateProcess (pi.hProcess, 1);
		}

		CloseHandle (pi.hThread);
		CloseHandle (pi.hProcess);

		if (ok && out_stdout && len > 0)
			*out_stdout = _r_obj_createbyte_ex ((LPCSTR)buf, len);

		_r_mem_free (buf);
	}

	if (hwrite)
		CloseHandle (hwrite);

	if (hread)
		CloseHandle (hread);

	_r_obj_dereference (cmdline);
	_r_obj_dereference (exe_path);

	return ok;
}

BOOLEAN _app_ts_query_status (
	_Out_ PTS_STATUS out_status
)
{
	PR_BYTE json_bytes = NULL;
	BOOLEAN ok = FALSE;

	RtlZeroMemory (out_status, sizeof (*out_status));

	if (!_app_ts_run_cli (L"status --json", &json_bytes, 5000))
		return FALSE;

	if (json_bytes && json_bytes->length > 0)
		ok = ts_parse_status_json (json_bytes->buffer, json_bytes->length, out_status);

	if (json_bytes)
		_r_obj_dereference (json_bytes);

	return ok;
}

BOOLEAN _app_ts_set_exit_node_cli (
	_In_opt_ LPCWSTR exit_node_ip
)
{
	WCHAR args[0x100];

	if (exit_node_ip && exit_node_ip[0])
		_r_str_printf (args, RTL_NUMBER_OF (args), L"set --exit-node=%s --exit-node-allow-lan-access=true", exit_node_ip);
	else
		_r_str_copy (args, RTL_NUMBER_OF (args), L"set --exit-node=");

	return _app_ts_run_cli (args, NULL, 8000);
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
		BOOLEAN is_ts = FALSE;
		uint8_t v4[4] = {0}, v6[16] = {0};
		BOOLEAN has_v4 = FALSE, has_v6 = FALSE;

		if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
			continue;

		// Check FriendlyName / Description for Tailscale
		if ((a->FriendlyName && wcsstr (a->FriendlyName, L"Tailscale") != NULL) ||
			(a->Description && wcsstr (a->Description, L"Tailscale") != NULL))
		{
			is_ts = TRUE;
		}

		for (PIP_ADAPTER_UNICAST_ADDRESS u = a->FirstUnicastAddress; u != NULL; u = u->Next)
		{
			if (!u->Address.lpSockaddr)
				continue;

			if (u->Address.lpSockaddr->sa_family == AF_INET)
			{
				struct sockaddr_in *sin = (struct sockaddr_in *)u->Address.lpSockaddr;
				uint8_t tmp[4];
				memcpy (tmp, &sin->sin_addr, 4);

				if (ts_status && ts_status->has_self_ipv4 && memcmp (tmp, ts_status->self_ipv4, 4) == 0)
					is_ts = TRUE;

				if (!has_v4)
				{
					memcpy (v4, tmp, 4);
					has_v4 = TRUE;
				}
			}
			else if (u->Address.lpSockaddr->sa_family == AF_INET6)
			{
				struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)u->Address.lpSockaddr;
				uint8_t tmp[16];
				memcpy (tmp, &sin6->sin6_addr, 16);

				// Skip link-local fe80::
				if (tmp[0] == 0xFE && (tmp[1] & 0xC0) == 0x80)
					continue;

				if (ts_status && ts_status->has_self_ipv6 && memcmp (tmp, ts_status->self_ipv6, 16) == 0)
					is_ts = TRUE;

				if (!has_v6)
				{
					memcpy (v6, tmp, 16);
					has_v6 = TRUE;
				}
			}
		}

		if (is_ts)
		{
			out_info->ts_if_idx = a->IfIndex;
			out_info->has_ts_adapter = TRUE;

			if (has_v4)
			{
				memcpy (out_info->ts_ipv4, v4, 4);
				out_info->has_ts_ipv4 = TRUE;
			}

			if (has_v6)
			{
				memcpy (out_info->ts_ipv6, v6, 16);
				out_info->has_ts_ipv6 = TRUE;
			}
		}
		else if (a->FirstGatewayAddress != NULL && (has_v4 || has_v6))
		{
			// Pick physical/non-Tailscale adapter with default gateway & lowest metric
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

	return (out_info->has_ts_adapter || out_info->has_phys_adapter);
}

BOOLEAN _app_ts_get_adapter_info (
	_Out_ PTS_ADAPTER_INFO out_info
)
{
	_r_queuedlock_acquireshared (&lock_ts_adapter);
	*out_info = ts_adapter_cache;
	_r_queuedlock_releaseshared (&lock_ts_adapter);

	return (out_info->has_ts_adapter || out_info->has_phys_adapter);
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
	WCHAR path_buf[MAX_PATH] = {0};
	PR_STRING ts_daemon_path = NULL;
	FWP_BYTE_BLOB *byte_blob = NULL;
	FWPM_FILTER_CONDITION0 fwfc[1] = {0};

	if (ExpandEnvironmentStringsW (L"%ProgramFiles%\\Tailscale\\tailscaled.exe", path_buf, RTL_NUMBER_OF (path_buf)))
	{
		ts_daemon_path = _r_obj_createstring (path_buf);

		if (!_r_fs_isexists (&ts_daemon_path->sr))
			_r_obj_clearreference ((PVOID_PTR)&ts_daemon_path);
	}

	if (!ts_daemon_path)
		return;

	if (NT_SUCCESS (_FwpmGetAppIdFromFileName1 ((PVOID_PTR)&byte_blob, ts_daemon_path, DATA_APP_REGULAR)) && byte_blob)
	{
		fwfc[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
		fwfc[0].matchType = FWP_MATCH_EQUAL;
		fwfc[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
		fwfc[0].conditionValue.byteBlob = byte_blob;

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowTailscaleDaemon", fwfc, 1, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowTailscaleDaemon", fwfc, 1, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);

		ByteBlobFree ((PVOID_PTR)&byte_blob);
	}

	_r_obj_dereference (ts_daemon_path);

	// Allow simplewall's own transparent per-app Tailscale relay (local accept + upstream connect via Tailscale Wintun)
	if (config.my_path)
	{
		byte_blob = NULL;

		if (NT_SUCCESS (_FwpmGetAppIdFromFileName1 ((PVOID_PTR)&byte_blob, config.my_path, DATA_APP_REGULAR)) && byte_blob)
		{
			fwfc[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
			fwfc[0].matchType = FWP_MATCH_EQUAL;
			fwfc[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
			fwfc[0].conditionValue.byteBlob = byte_blob;

			_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowSimplewallRelayOut", fwfc, 1, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
			_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowSimplewallRelayOut", fwfc, 1, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
			_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowSimplewallRelayIn", fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
			_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowSimplewallRelayIn", fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);

			ByteBlobFree ((PVOID_PTR)&byte_blob);
		}
	}
}

static VOID _app_ts_deprioritize_family (
	_In_ ADDRESS_FAMILY family,
	_In_ ULONG ts_if_idx,
	_In_ BOOLEAN deprioritize
)
{
	MIB_IPINTERFACE_ROW if_row;
	PMIB_IPFORWARD_TABLE2 fwd_table = NULL;

	InitializeIpInterfaceEntry (&if_row);
	if_row.Family = family;
	if_row.InterfaceIndex = ts_if_idx;

	if (GetIpInterfaceEntry (&if_row) == NO_ERROR)
	{
		if (deprioritize)
		{
			_r_queuedlock_acquireexclusive (&lock_ts_adapter);
			if (family == AF_INET && !ts_saved_metric_v4)
			{
				ts_orig_auto_v4 = if_row.UseAutomaticMetric;
				ts_orig_metric_v4 = if_row.Metric;
				ts_saved_metric_v4 = TRUE;
			}
			else if (family == AF_INET6 && !ts_saved_metric_v6)
			{
				ts_orig_auto_v6 = if_row.UseAutomaticMetric;
				ts_orig_metric_v6 = if_row.Metric;
				ts_saved_metric_v6 = TRUE;
			}
			_r_queuedlock_releaseexclusive (&lock_ts_adapter);

			if (if_row.UseAutomaticMetric || if_row.Metric < 9000u)
			{
				if (family == AF_INET)
					if_row.SitePrefixLength = 0;

				if_row.UseAutomaticMetric = FALSE;
				if_row.Metric = 9000u;
				SetIpInterfaceEntry (&if_row);
			}
		}
		else
		{
			BOOLEAN have_saved = FALSE;
			BOOLEAN orig_auto = TRUE;
			ULONG orig_metric = 0;

			_r_queuedlock_acquireexclusive (&lock_ts_adapter);
			if (family == AF_INET && ts_saved_metric_v4)
			{
				have_saved = TRUE;
				orig_auto = ts_orig_auto_v4;
				orig_metric = ts_orig_metric_v4;
				ts_saved_metric_v4 = FALSE;
			}
			else if (family == AF_INET6 && ts_saved_metric_v6)
			{
				have_saved = TRUE;
				orig_auto = ts_orig_auto_v6;
				orig_metric = ts_orig_metric_v6;
				ts_saved_metric_v6 = FALSE;
			}
			_r_queuedlock_releaseexclusive (&lock_ts_adapter);

			if (have_saved)
			{
				if (family == AF_INET)
					if_row.SitePrefixLength = 0;

				if_row.UseAutomaticMetric = orig_auto;
				if_row.Metric = orig_auto ? 0u : orig_metric;
				SetIpInterfaceEntry (&if_row);
			}
		}
	}

	if (deprioritize && GetIpForwardTable2 (family, &fwd_table) == NO_ERROR && fwd_table)
	{
		for (ULONG i = 0; i < fwd_table->NumEntries; i++)
		{
			MIB_IPFORWARD_ROW2 row = fwd_table->Table[i];

			if (row.InterfaceIndex == ts_if_idx && row.DestinationPrefix.PrefixLength == 0 && row.Metric < 9000u)
			{
				row.Metric = 9000u;
				SetIpForwardEntry2 (&row);
			}
		}

		FreeMibTable (fwd_table);
	}
}

VOID _app_ts_set_route_deprioritized (
	_In_ BOOLEAN deprioritize
)
{
	TS_ADAPTER_INFO ad;

	if (!_app_ts_get_adapter_info (&ad) || !ad.has_ts_adapter)
	{
		if (!_app_ts_detect_adapters (NULL, &ad) || !ad.has_ts_adapter)
			return;
	}

	_app_ts_deprioritize_family (AF_INET, ad.ts_if_idx, deprioritize);
	_app_ts_deprioritize_family (AF_INET6, ad.ts_if_idx, deprioritize);
}

BOOLEAN _app_ts_refresh_sync (
	_In_opt_ HWND hwnd
)
{
	TS_STATUS st;
	TS_ADAPTER_INFO ad;

	if (!_app_ts_query_status (&st))
		return FALSE;

	_app_ts_detect_adapters (&st, &ad);
	_app_wg_sync_tailscale_nodes (hwnd, &st);

	return TRUE;
}

static NTSTATUS NTAPI _app_ts_refresh_thread (
	_In_ PVOID arglist
)
{
	HWND hwnd = (HWND)arglist;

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
