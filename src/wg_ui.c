// simplewall
// Copyright (c) 2016-2026 Henry++
// WireGuard multi-tunnel UI (tab listview, tunnel editor, .conf importer, app context menu & combobox)

#include "global.h"

typedef struct _WG_EDITOR_CONTEXT
{
	PITEM_WG_TUNNEL ptr_tunnel; // NULL when creating new tunnel
	HFONT hmono_font;
	BOOLEAN is_saved;
} WG_EDITOR_CONTEXT, *PWG_EDITOR_CONTEXT;

// Normalize LF -> CRLF for Win32 multiline EDIT control
static PR_STRING _app_wg_normalize_crlf (
	_In_ PR_STRING input
)
{
	R_STRINGBUILDER sb;
	LPCWSTR p = input->buffer;
	ULONG_PTR len = _r_str_getlength2 (&input->sr);

	_r_obj_initializestringbuilder (&sb, (len + 32) * sizeof (WCHAR));

	for (ULONG_PTR i = 0; i < len; i++)
	{
		if (p[i] == L'\n' && (i == 0 || p[i - 1] != L'\r'))
		{
			_r_obj_appendstringbuilder (&sb, L"\r\n");
		}
		else
		{
			WCHAR ch[2] = {p[i], UNICODE_NULL};
			_r_obj_appendstringbuilder (&sb, ch);
		}
	}

	return _r_obj_finalstringbuilder (&sb);
}

static PR_STRING _app_wg_read_conf_file (
	_In_ PR_STRING path
)
{
	HANDLE hfile = NULL;
	PR_BYTE bytes = NULL;
	PR_STRING text = NULL;
	NTSTATUS status;

	status = _r_fs_openfile (&hfile, &path->sr, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0, FALSE);

	if (!NT_SUCCESS (status))
		return NULL;

	status = _r_fs_readbytes (hfile, &bytes);
	NtClose (hfile);

	if (!NT_SUCCESS (status) || !bytes)
		return NULL;

	if (NT_SUCCESS (_r_str_utf8toutf16 (&bytes->sr, &text)) && text)
	{
		PR_STRING normalized = _app_wg_normalize_crlf (text);
		_r_obj_dereference (text);
		text = normalized;
	}

	_r_obj_dereference (bytes);

	return text;
}

static PR_STRING _app_wg_basename_no_ext (
	_In_ PR_STRING path
)
{
	LPCWSTR base = _r_path_getbasename (&path->sr);
	LPCWSTR dot;
	ULONG_PTR len;

	if (!base || !base[0])
		return _r_obj_createstring (L"Tunnel");

	len = _r_str_getlength (base);
	dot = wcsrchr (base, L'.');

	if (dot && dot > base)
		len = (ULONG_PTR)(dot - base);

	return _r_obj_createstring_ex (base, len * sizeof (WCHAR));
}

//
// WireGuard tab listview management
//

VOID _app_wg_listview_additem (
	_In_ HWND hwnd,
	_In_ PITEM_WG_TUNNEL ptr_tunnel
)
{
	INT item_id;

	if (!hwnd || !ptr_tunnel)
		return;

	item_id = _r_listview_getitemcount (hwnd, IDC_WIREGUARD);

	_app_listview_lock (hwnd, IDC_WIREGUARD);

	_r_listview_additem (
		hwnd,
		IDC_WIREGUARD,
		item_id,
		LPSTR_TEXTCALLBACK,
		I_IMAGECALLBACK,
		I_GROUPIDCALLBACK,
		_app_listview_createcontext (ptr_tunnel->tunnel_hash)
	);

	_r_listview_setitemcheck (hwnd, IDC_WIREGUARD, item_id, ptr_tunnel->is_enabled);

	_app_listview_unlock (hwnd, IDC_WIREGUARD);
}

VOID _app_wg_listview_populate (
	_In_ HWND hwnd
)
{
	PITEM_WG_TUNNEL ptr_tunnel;
	ULONG_PTR count;

	if (!hwnd || !GetDlgItem (hwnd, IDC_WIREGUARD))
		return;

	_app_listview_lock (hwnd, IDC_WIREGUARD);
	_r_listview_deleteallitems (hwnd, IDC_WIREGUARD);
	_app_listview_unlock (hwnd, IDC_WIREGUARD);

	count = _app_wg_gettunnelcount ();

	for (ULONG_PTR i = 0; i < count; i++)
	{
		ptr_tunnel = _app_wg_gettunnelbyindex (i);

		if (ptr_tunnel)
		{
			_app_wg_listview_additem (hwnd, ptr_tunnel);
			_r_obj_dereference (ptr_tunnel);
		}
	}

	_app_listview_updateby_id (hwnd, IDC_WIREGUARD, PR_UPDATE_FORCE);
}

VOID _app_wg_listview_refresh (
	_In_ HWND hwnd
)
{
	if (!hwnd || !GetDlgItem (hwnd, IDC_WIREGUARD))
		return;

	_r_listview_redraw (hwnd, IDC_WIREGUARD);
}

VOID _app_wg_displayinfo_callback (
	_In_ PITEM_WG_TUNNEL ptr_tunnel,
	_Inout_ LPNMLVDISPINFOW lpnmlv
)
{
	WCHAR bytes_str[0x40];
	PR_STRING string;
	ENUM_WG_TUNNEL_STATE state;
	LONG64 handshake_unix;
	ULONG def_hash;

	if (!ptr_tunnel)
		return;

	state = (ENUM_WG_TUNNEL_STATE)_InterlockedCompareExchange (&ptr_tunnel->state, 0, 0);
	def_hash = _app_wg_getdefaulttunnel ();

	if ((lpnmlv->item.mask & LVIF_TEXT) == LVIF_TEXT)
	{
		switch (lpnmlv->item.iSubItem)
		{
			case 0: // Name
			{
				if (ptr_tunnel->tunnel_hash == def_hash)
					_r_str_printf (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, L"%s [%s]", ptr_tunnel->name->buffer, _r_locale_getstring (IDS_WG_DEFAULT));
				else
					_r_str_copy (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, ptr_tunnel->name->buffer);
				break;
			}

			case 1: // Status
			{
				if (state == WG_STATE_ERROR)
				{
					PR_STRING err = NULL;

					_r_queuedlock_acquireshared (&ptr_tunnel->lock);
					if (ptr_tunnel->error_str)
						err = _r_obj_reference (ptr_tunnel->error_str);
					_r_queuedlock_releaseshared (&ptr_tunnel->lock);

					if (err)
					{
						_r_str_printf (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, L"%s: %s", _app_wg_getstatestring (state), err->buffer);
						_r_obj_dereference (err);
					}
					else
					{
						_r_str_copy (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, _app_wg_getstatestring (state));
					}
				}
				else if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE && !ptr_tunnel->is_enabled)
				{
					_r_str_copy (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, ptr_tunnel->ts_is_online ? L"Ready (Online)" : L"Offline");
				}
				else if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE && ptr_tunnel->is_enabled && state == WG_STATE_CONNECTED)
				{
					_r_str_copy (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, L"Active");
				}
				else
				{
					_r_str_copy (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, _app_wg_getstatestring (state));
				}

				break;
			}

			case 2: // Endpoint
			{
				if (ptr_tunnel->endpoint_str)
					_r_str_copy (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, ptr_tunnel->endpoint_str->buffer);
				break;
			}

			case 3: // Address
			{
				if (ptr_tunnel->address_str)
					_r_str_copy (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, ptr_tunnel->address_str->buffer);
				break;
			}

			case 4: // Last handshake
			{
				handshake_unix = _InterlockedCompareExchange64 (&ptr_tunnel->last_handshake_unix, 0, 0);

				if (handshake_unix > 0)
				{
					LONG64 ago = _r_unixtime_now () - handshake_unix;

					if (ago < 0)
						ago = 0;

					string = _r_format_interval (ago);

					if (string)
					{
						_r_str_printf (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, L"%s ago", string->buffer);
						_r_obj_dereference (string);
					}
				}
				else
				{
					_r_str_copy (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, L"\x2014");
				}

				break;
			}

			case 5: // RX
			{
				LONG64 rx = _InterlockedCompareExchange64 (&ptr_tunnel->rx_bytes, 0, 0);

				if (SUCCEEDED (_r_format_bytesize64 (bytes_str, RTL_NUMBER_OF (bytes_str), (ULONG64)rx)))
					_r_str_copy (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, bytes_str);
				break;
			}

			case 6: // TX
			{
				LONG64 tx = _InterlockedCompareExchange64 (&ptr_tunnel->tx_bytes, 0, 0);

				if (SUCCEEDED (_r_format_bytesize64 (bytes_str, RTL_NUMBER_OF (bytes_str), (ULONG64)tx)))
					_r_str_copy (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, bytes_str);
				break;
			}

			case 7: // Assigned apps / rules
			{
				ULONG apps_count = _app_wg_countassignedapps (ptr_tunnel->tunnel_hash);
				ULONG rules_count = _app_wg_countassignedrules (ptr_tunnel->tunnel_hash);

				if (ptr_tunnel->tunnel_hash == def_hash)
					_r_str_printf (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, L"%s (+%lu/%lu)", _r_locale_getstring (IDS_WG_DEFAULT), apps_count, rules_count);
				else if (rules_count > 0)
					_r_str_printf (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, L"%lu apps, %lu rules", apps_count, rules_count);
				else
					_r_str_printf (lpnmlv->item.pszText, lpnmlv->item.cchTextMax, L"%lu", apps_count);
				break;
			}
		}
	}

	if ((lpnmlv->item.mask & LVIF_IMAGE) == LVIF_IMAGE)
	{
		lpnmlv->item.iImage = (state == WG_STATE_CONNECTED || (ptr_tunnel->is_enabled && state == WG_STATE_CONNECTING)) ? 0 : 1;
	}

	if ((lpnmlv->item.mask & LVIF_GROUPID) == LVIF_GROUPID)
	{
		if (_app_listview_isitemhidden (lpnmlv->item.lParam))
			lpnmlv->item.iGroupId = LV_HIDDEN_GROUP_ID;
		else if (ptr_tunnel->is_enabled)
			lpnmlv->item.iGroupId = 0;
		else if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE)
			lpnmlv->item.iGroupId = 2;
		else
			lpnmlv->item.iGroupId = 1;
	}
}

_Ret_maybenull_
PR_STRING _app_wg_gettooltip (
	_In_ ULONG tunnel_hash
)
{
	PITEM_WG_TUNNEL ptr_tunnel;
	R_STRINGBUILDER sb;
	WCHAR rx_str[0x40] = {0}, tx_str[0x40] = {0};
	ENUM_WG_TUNNEL_STATE state;
	PR_STRING result;

	ptr_tunnel = _app_wg_gettunnelbyhash (tunnel_hash);

	if (!ptr_tunnel)
		return NULL;

	state = (ENUM_WG_TUNNEL_STATE)_InterlockedCompareExchange (&ptr_tunnel->state, 0, 0);

	_r_format_bytesize64 (rx_str, RTL_NUMBER_OF (rx_str), (ULONG64)_InterlockedCompareExchange64 (&ptr_tunnel->rx_bytes, 0, 0));
	_r_format_bytesize64 (tx_str, RTL_NUMBER_OF (tx_str), (ULONG64)_InterlockedCompareExchange64 (&ptr_tunnel->tx_bytes, 0, 0));

	_r_obj_initializestringbuilder (&sb, 0x200);

	_r_obj_appendstringbuilderformat (
		&sb,
		L"%s (%s)\r\n%s: %s\r\n%s: %s\r\n%s: %s\r\nKill-switch: %s | RX: %s | TX: %s",
		ptr_tunnel->name->buffer,
		(ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE) ? L"Tailscale Exit Node" : L"WireGuard",
		_r_locale_getstring (IDS_STATE),
		_app_wg_getstatestring (state),
		_r_locale_getstring (IDS_WG_ENDPOINT),
		_r_obj_getstringordefault (ptr_tunnel->endpoint_str, L"-"),
		_r_locale_getstring (IDS_ADDRESS),
		_r_obj_getstringordefault (ptr_tunnel->address_str, L"-"),
		ptr_tunnel->is_killswitch ? L"On" : L"Off",
		rx_str,
		tx_str
	);

	_r_queuedlock_acquireshared (&ptr_tunnel->lock);
	if (ptr_tunnel->error_str)
		_r_obj_appendstringbuilderformat (&sb, L"\r\nError: %s", ptr_tunnel->error_str->buffer);
	_r_queuedlock_releaseshared (&ptr_tunnel->lock);

	_r_obj_dereference (ptr_tunnel);

	result = _r_obj_finalstringbuilder (&sb);
	return result;
}

//
// Per-app context menu ("WireGuard Tunnel" submenu)
//

VOID _app_wg_generatemenu (
	_In_ HMENU hsubmenu,
	_In_ ULONG app_hash
)
{
	PITEM_APP ptr_app;
	PITEM_WG_TUNNEL ptr_tunnel;
	WCHAR buf[0x100];
	ENUM_WG_APP_MODE cur_mode = WG_APP_MODE_DEFAULT;
	ULONG cur_tunnel_hash = 0;
	ULONG def_hash;
	ULONG_PTR count;

	ptr_app = _app_getappitem (app_hash);

	if (ptr_app)
	{
		cur_mode = (ENUM_WG_APP_MODE)ptr_app->wg_mode;
		cur_tunnel_hash = ptr_app->wg_tunnel_hash;
		_r_obj_dereference (ptr_app);
	}

	def_hash = _app_wg_getdefaulttunnel ();

	if (def_hash != 0)
	{
		ptr_tunnel = _app_wg_gettunnelbyhash (def_hash);

		if (ptr_tunnel)
		{
			_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s (%s)", _r_locale_getstring (IDS_WG_DEFAULT), ptr_tunnel->name->buffer);
			_r_obj_dereference (ptr_tunnel);
		}
		else
		{
			_r_str_copy (buf, RTL_NUMBER_OF (buf), _r_locale_getstring (IDS_WG_DEFAULT));
		}
	}
	else
	{
		_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s (Direct)", _r_locale_getstring (IDS_WG_DEFAULT));
	}

	_r_menu_additem_ex (hsubmenu, IDM_WG_APP_DEFAULT, buf, (cur_mode == WG_APP_MODE_DEFAULT) ? MF_CHECKED : MF_UNCHECKED);
	_r_menu_additem_ex (hsubmenu, IDM_WG_APP_BYPASS, _r_locale_getstring (IDS_WG_BYPASS), (cur_mode == WG_APP_MODE_BYPASS) ? MF_CHECKED : MF_UNCHECKED);

	count = _app_wg_gettunnelcount ();

	_r_menu_addseparator (hsubmenu);

	if (count == 0)
	{
		_r_menu_additem_ex (hsubmenu, IDX_WG_TUNNEL, _r_locale_getstring (IDS_STATUS_EMPTY), MF_DISABLED);
	}
	else
	{
		for (ULONG_PTR i = 0; i < count && i < WG_TUNNELS_MAX; i++)
		{
			ptr_tunnel = _app_wg_gettunnelbyindex (i);

			if (!ptr_tunnel)
				continue;

			if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE)
			{
				if (ptr_tunnel->is_enabled)
					_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s  [Active]", ptr_tunnel->name->buffer);
				else if (ptr_tunnel->ts_is_online)
					_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s  [Online]", ptr_tunnel->name->buffer);
				else
					_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s  [Offline]", ptr_tunnel->name->buffer);
			}
			else
			{
				if (ptr_tunnel->is_enabled)
					_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s  [Connected]", ptr_tunnel->name->buffer);
				else
					_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s  [Off]", ptr_tunnel->name->buffer);
			}

			_r_menu_additem_ex (
				hsubmenu,
				(ULONG)(IDX_WG_TUNNEL + i),
				buf,
				(cur_mode == WG_APP_MODE_TUNNEL && cur_tunnel_hash == ptr_tunnel->tunnel_hash) ? MF_CHECKED : MF_UNCHECKED
			);

			_r_obj_dereference (ptr_tunnel);
		}
	}

	_r_menu_addseparator (hsubmenu);
	_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s...", _r_locale_getstring (IDS_WG_IMPORT));
	_r_menu_additem (hsubmenu, IDM_WG_IMPORT, buf);

	if (_app_ts_is_logged_in ())
		_r_menu_additem (hsubmenu, IDM_TS_REFRESH, _r_locale_getstring (IDS_TS_REFRESH));
	else
		_r_menu_additem (hsubmenu, IDM_TS_LOGIN, _r_locale_getstring (IDS_TS_LOGIN));
}

VOID _app_wg_generaterulemenu (
	_In_ HMENU hsubmenu,
	_In_ PITEM_RULE ptr_rule
)
{
	PITEM_WG_TUNNEL ptr_tunnel;
	WCHAR buf[0x100];
	ENUM_WG_APP_MODE cur_mode = WG_APP_MODE_DEFAULT;
	ULONG cur_tunnel_hash = 0;
	ULONG_PTR count;

	if (ptr_rule)
	{
		cur_mode = (ENUM_WG_APP_MODE)ptr_rule->wg_mode;
		cur_tunnel_hash = ptr_rule->wg_tunnel_hash;
	}

	_r_menu_additem_ex (hsubmenu, IDM_WG_RULE_DEFAULT, _r_locale_getstring (IDS_WG_DEFAULT), (cur_mode == WG_APP_MODE_DEFAULT) ? MF_CHECKED : MF_UNCHECKED);
	_r_menu_additem_ex (hsubmenu, IDM_WG_RULE_BYPASS, _r_locale_getstring (IDS_WG_BYPASS), (cur_mode == WG_APP_MODE_BYPASS) ? MF_CHECKED : MF_UNCHECKED);

	count = _app_wg_gettunnelcount ();

	_r_menu_addseparator (hsubmenu);

	if (count == 0)
	{
		_r_menu_additem_ex (hsubmenu, IDX_WG_RULE_TUNNEL, _r_locale_getstring (IDS_STATUS_EMPTY), MF_DISABLED);
	}
	else
	{
		for (ULONG_PTR i = 0; i < count && i < WG_TUNNELS_MAX; i++)
		{
			ptr_tunnel = _app_wg_gettunnelbyindex (i);

			if (!ptr_tunnel)
				continue;

			if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE)
			{
				if (ptr_tunnel->is_enabled)
					_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s  [Active]", ptr_tunnel->name->buffer);
				else if (ptr_tunnel->ts_is_online)
					_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s  [Online]", ptr_tunnel->name->buffer);
				else
					_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s  [Offline]", ptr_tunnel->name->buffer);
			}
			else
			{
				if (ptr_tunnel->is_enabled)
					_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s  [Connected]", ptr_tunnel->name->buffer);
				else
					_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s  [Off]", ptr_tunnel->name->buffer);
			}

			_r_menu_additem_ex (
				hsubmenu,
				(ULONG)(IDX_WG_RULE_TUNNEL + i),
				buf,
				(cur_mode == WG_APP_MODE_TUNNEL && cur_tunnel_hash == ptr_tunnel->tunnel_hash) ? MF_CHECKED : MF_UNCHECKED
			);

			_r_obj_dereference (ptr_tunnel);
		}
	}

	_r_menu_addseparator (hsubmenu);

	if (_app_ts_is_logged_in ())
		_r_menu_additem (hsubmenu, IDM_TS_REFRESH, _r_locale_getstring (IDS_TS_REFRESH));
	else
		_r_menu_additem (hsubmenu, IDM_TS_LOGIN, _r_locale_getstring (IDS_TS_LOGIN));
}

VOID _app_wg_command_ruletunnel (
	_In_ HWND hwnd,
	_In_ INT ctrl_id
)
{
	PITEM_TAB_CONTEXT tab_context;
	PITEM_WG_TUNNEL ptr_tunnel = NULL;
	PITEM_RULE ptr_rule;
	ENUM_WG_APP_MODE new_mode = WG_APP_MODE_DEFAULT;
	ULONG new_tunnel_hash = 0;
	ULONG_PTR rule_idx;
	INT item_id = INT_ERROR;
	BOOLEAN is_changed = FALSE;

	tab_context = _app_listview_getcontext (hwnd, INT_ERROR);

	if (!tab_context || tab_context->listview_id != IDC_RULES_CUSTOM || !_r_listview_getselectedcount (hwnd, tab_context->listview_id))
		return;

	if (ctrl_id == IDM_WG_RULE_DEFAULT)
	{
		new_mode = WG_APP_MODE_DEFAULT;
	}
	else if (ctrl_id == IDM_WG_RULE_BYPASS)
	{
		new_mode = WG_APP_MODE_BYPASS;
	}
	else if (ctrl_id >= IDX_WG_RULE_TUNNEL && ctrl_id < (IDX_WG_RULE_TUNNEL + WG_TUNNELS_MAX))
	{
		ptr_tunnel = _app_wg_gettunnelbyindex ((ULONG_PTR)(ctrl_id - IDX_WG_RULE_TUNNEL));

		if (!ptr_tunnel)
			return;

		if (!ptr_tunnel->is_enabled)
			_app_wg_settunnelenabled (hwnd, ptr_tunnel, TRUE);

		new_mode = WG_APP_MODE_TUNNEL;
		new_tunnel_hash = ptr_tunnel->tunnel_hash;
		_r_obj_dereference (ptr_tunnel);
	}
	else
	{
		return;
	}

	while ((item_id = _r_listview_getnextselected (hwnd, tab_context->listview_id, item_id)) != INT_ERROR)
	{
		rule_idx = _app_listview_getitemcontext (hwnd, tab_context->listview_id, item_id);
		ptr_rule = _app_getrulebyid (rule_idx);

		if (!ptr_rule)
			continue;

		_app_wg_setruletunnel (hwnd, ptr_rule, new_mode, new_tunnel_hash);
		_r_obj_dereference (ptr_rule);
		is_changed = TRUE;
	}

	if (is_changed)
	{
		_app_listview_updateby_id (hwnd, tab_context->listview_id, PR_UPDATE_FORCE);
		_r_listview_redraw (hwnd, tab_context->listview_id);
		_app_wg_listview_refresh (hwnd);
		_app_profile_save (hwnd);
	}
}

VOID _app_wg_command_apptunnel (
	_In_ HWND hwnd,
	_In_ INT ctrl_id
)
{
	PITEM_TAB_CONTEXT tab_context;
	PITEM_WG_TUNNEL ptr_tunnel = NULL;
	PITEM_APP ptr_app;
	ENUM_WG_APP_MODE new_mode = WG_APP_MODE_DEFAULT;
	ULONG new_tunnel_hash = 0;
	ULONG app_hash;
	INT item_id = INT_ERROR;
	BOOLEAN is_changed = FALSE;

	tab_context = _app_listview_getcontext (hwnd, INT_ERROR);

	if (!tab_context || !_r_listview_getselectedcount (hwnd, tab_context->listview_id))
		return;

	if (ctrl_id == IDM_WG_APP_DEFAULT)
	{
		new_mode = WG_APP_MODE_DEFAULT;
	}
	else if (ctrl_id == IDM_WG_APP_BYPASS)
	{
		new_mode = WG_APP_MODE_BYPASS;
	}
	else if (ctrl_id >= IDX_WG_TUNNEL && ctrl_id < (IDX_WG_TUNNEL + WG_TUNNELS_MAX))
	{
		ptr_tunnel = _app_wg_gettunnelbyindex ((ULONG_PTR)(ctrl_id - IDX_WG_TUNNEL));

		if (!ptr_tunnel)
			return;

		if (!ptr_tunnel->is_enabled)
			_app_wg_settunnelenabled (hwnd, ptr_tunnel, TRUE);

		new_mode = WG_APP_MODE_TUNNEL;
		new_tunnel_hash = ptr_tunnel->tunnel_hash;
		_r_obj_dereference (ptr_tunnel);
	}
	else
	{
		return;
	}

	while ((item_id = _r_listview_getnextselected (hwnd, tab_context->listview_id, item_id)) != INT_ERROR)
	{
		app_hash = _app_listview_getappcontext (hwnd, tab_context->listview_id, item_id);
		ptr_app = _app_getappitem (app_hash);

		if (!ptr_app)
			continue;

		_app_wg_setapptunnel (hwnd, ptr_app, new_mode, new_tunnel_hash);
		_r_obj_dereference (ptr_app);
		is_changed = TRUE;
	}

	if (is_changed)
	{
		_app_listview_updateby_id (hwnd, tab_context->listview_id, PR_UPDATE_FORCE);
		_r_listview_redraw (hwnd, tab_context->listview_id);
		_app_wg_listview_refresh (hwnd);
		_app_profile_save (hwnd);
	}
}

//
// .conf file import
//

BOOLEAN _app_wg_importfile (
	_In_ HWND hwnd,
	_In_ PR_STRING path
)
{
	PR_STRING config_text;
	PR_STRING base_name;
	PR_STRING name = NULL;
	PR_STRING err_str = NULL;
	PITEM_WG_TUNNEL ptr_tunnel;

	if (_r_obj_isstringempty (path))
		return FALSE;

	config_text = _app_wg_read_conf_file (path);

	if (!config_text)
	{
		_r_show_message (hwnd, MB_OK | MB_ICONERROR, _r_locale_getstring (IDS_TAB_WIREGUARD), L"Failed to read WireGuard configuration file.");
		return FALSE;
	}

	base_name = _app_wg_basename_no_ext (path);
	name = _r_obj_reference (base_name);

	// Deduplicate tunnel name if one with the same name already exists
	for (ULONG suffix = 2; suffix < 100; suffix++)
	{
		PITEM_WG_TUNNEL existing = _app_wg_gettunnelbyhash (_r_str_gethash (&name->sr, TRUE));

		if (!existing)
			break;

		_r_obj_dereference (existing);
		_r_obj_movereference ((PVOID_PTR)&name, _r_format_string (L"%s (%lu)", base_name->buffer, suffix));
	}

	ptr_tunnel = _app_wg_addtunnel (name, config_text, TRUE, TRUE, &err_str);

	_r_obj_dereference (base_name);
	_r_obj_dereference (name);
	_r_obj_dereference (config_text);

	if (!ptr_tunnel)
	{
		_r_show_message (
			hwnd,
			MB_OK | MB_ICONERROR,
			_r_locale_getstring (IDS_TAB_WIREGUARD),
			err_str ? err_str->buffer : L"Invalid WireGuard configuration file."
		);

		if (err_str)
			_r_obj_dereference (err_str);

		return FALSE;
	}

	_app_wg_settunnelenabled (hwnd, ptr_tunnel, TRUE);
	_app_wg_listview_additem (hwnd, ptr_tunnel);
	_r_obj_dereference (ptr_tunnel);

	_app_listview_updateby_id (hwnd, IDC_WIREGUARD, PR_UPDATE_FORCE);
	_app_profile_save (hwnd);

	return TRUE;
}

VOID _app_wg_importdialog (
	_In_ HWND hwnd
)
{
	COMDLG_FILTERSPEC filters[] = {
		{L"WireGuard configurations (*.conf)", L"*.conf"},
		{L"All files (*.*)", L"*.*"}
	};
	R_FILE_DIALOG file_dialog;
	PR_STRING path;
	HRESULT status;

	status = _r_filedialog_initialize (&file_dialog, PR_FILEDIALOG_OPENFILE);

	if (SUCCEEDED (status))
	{
		_r_filedialog_setfilter (&file_dialog, filters, RTL_NUMBER_OF (filters));

		status = _r_filedialog_show (hwnd, &file_dialog);

		if (SUCCEEDED (status))
		{
			status = _r_filedialog_getpath (&file_dialog, &path);

			if (SUCCEEDED (status) && path)
			{
				_app_wg_importfile (hwnd, path);
				_r_obj_dereference (path);
			}
		}

		_r_filedialog_destroy (&file_dialog);
	}
}

//
// WireGuard Tunnel Editor Dialog (IDD_EDITOR_WIREGUARD)
//

static INT_PTR CALLBACK _app_wg_editor_proc (
	_In_ HWND hwnd,
	_In_ UINT msg,
	_In_ WPARAM wparam,
	_In_ LPARAM lparam
)
{
	PWG_EDITOR_CONTEXT ctx;

	switch (msg)
	{
		case WM_INITDIALOG:
		{
			LOGFONTW lf = {0};

			ctx = (PWG_EDITOR_CONTEXT)lparam;
			_r_wnd_setcontext (hwnd, SHORT_MAX, ctx);

			_r_wnd_center (hwnd, GetParent (hwnd));

			_r_ctrl_setstring (hwnd, 0, _r_locale_getstring (IDS_TAB_WIREGUARD));
			_r_ctrl_setstringformat (hwnd, IDC_WG_NAME, L"%s:", _r_locale_getstring (IDS_NAME));
			_r_ctrl_setstringformat (hwnd, IDC_WG_CONFIG, L"%s (.conf):", _r_locale_getstring (IDS_WG_CONFIG));
			_r_ctrl_setstringformat (hwnd, IDC_WG_IMPORT_BTN, L"%s...", _r_locale_getstring (IDS_WG_IMPORT));
			_r_ctrl_setstring (hwnd, IDC_ENABLE_CHK, _r_locale_getstring (IDS_WG_ENABLE_CHK));
			_r_ctrl_setstring (hwnd, IDC_WG_DEFAULT_CHK, _r_locale_getstring (IDS_WG_SETDEFAULT));
			_r_ctrl_setstring (hwnd, IDC_WG_KILLSWITCH_CHK, _r_locale_getstring (IDS_WG_KILLSWITCH_CHK));
			_r_ctrl_setstring (hwnd, IDC_SAVE, _r_locale_getstring (IDS_SAVE));
			_r_ctrl_setstring (hwnd, IDC_CLOSE, _r_locale_getstring (IDS_CLOSE));

			// Use monospaced font for config editor
			lf.lfHeight = _r_dc_fontsizetoheight (9, _r_dc_getwindowdpi (hwnd));
			lf.lfPitchAndFamily = FIXED_PITCH | FF_MODERN;
			_r_str_copy (lf.lfFaceName, RTL_NUMBER_OF (lf.lfFaceName), L"Consolas");
			ctx->hmono_font = CreateFontIndirectW (&lf);

			if (ctx->hmono_font)
				_r_ctrl_setfont (hwnd, IDC_WG_CONFIG_ID, ctx->hmono_font);

			_r_edit_settextlimit (hwnd, IDC_WG_NAME_ID, 64);
			_r_edit_settextlimit (hwnd, IDC_WG_CONFIG_ID, 32768);

			if (ctx->ptr_tunnel)
			{
				_r_ctrl_setstring (hwnd, IDC_WG_NAME_ID, ctx->ptr_tunnel->name->buffer);
				_r_ctrl_setstring (hwnd, IDC_WG_CONFIG_ID, ctx->ptr_tunnel->config_text->buffer);
				_r_button_setcheck (hwnd, IDC_ENABLE_CHK, ctx->ptr_tunnel->is_enabled);
				_r_button_setcheck (hwnd, IDC_WG_DEFAULT_CHK, ctx->ptr_tunnel->tunnel_hash == _app_wg_getdefaulttunnel ());
				_r_button_setcheck (hwnd, IDC_WG_KILLSWITCH_CHK, ctx->ptr_tunnel->is_killswitch);
			}
			else
			{
				_r_edit_setcuebanner (hwnd, IDC_WG_NAME_ID, L"e.g. US-East");
				_r_ctrl_setstring (
					hwnd,
					IDC_WG_CONFIG_ID,
					L"[Interface]\r\nPrivateKey = \r\nAddress = 10.0.0.2/32\r\nDNS = 1.1.1.1\r\n\r\n[Peer]\r\nPublicKey = \r\nEndpoint = example.com:51820\r\nAllowedIPs = 0.0.0.0/0\r\nPersistentKeepalive = 25\r\n"
				);
				_r_button_setcheck (hwnd, IDC_ENABLE_CHK, TRUE);
				_r_button_setcheck (hwnd, IDC_WG_DEFAULT_CHK, FALSE);
				_r_button_setcheck (hwnd, IDC_WG_KILLSWITCH_CHK, TRUE);
			}

			_r_theme_initialize (hwnd);

			break;
		}

		case WM_DESTROY:
		{
			ctx = (PWG_EDITOR_CONTEXT)_r_wnd_getcontext (hwnd, SHORT_MAX);

			if (ctx && ctx->hmono_font)
				SAFE_DELETE_OBJECT (ctx->hmono_font);

			break;
		}

		case WM_CLOSE:
		{
			EndDialog (hwnd, 0);
			break;
		}

		case WM_PAINT:
		{
			PAINTSTRUCT ps;
			HDC hdc = BeginPaint (hwnd, &ps);

			if (hdc)
			{
				_r_dc_drawwindow (hdc, hwnd, TRUE);
				EndPaint (hwnd, &ps);
			}

			break;
		}

		case WM_DPICHANGED:
		{
			_r_wnd_message_dpichanged (hwnd, wparam, lparam);
			break;
		}

		case WM_SETTINGCHANGE:
		{
			_r_wnd_message_settingchange (hwnd, wparam, lparam);
			break;
		}

		case WM_COMMAND:
		{
			INT ctrl_id = LOWORD (wparam);

			switch (ctrl_id)
			{
				case IDC_WG_IMPORT_BTN:
				{
					COMDLG_FILTERSPEC filters[] = {
						{L"WireGuard configurations (*.conf)", L"*.conf"},
						{L"All files (*.*)", L"*.*"}
					};
					R_FILE_DIALOG file_dialog;
					PR_STRING path, text, base_name;

					if (SUCCEEDED (_r_filedialog_initialize (&file_dialog, PR_FILEDIALOG_OPENFILE)))
					{
						_r_filedialog_setfilter (&file_dialog, filters, RTL_NUMBER_OF (filters));

						if (SUCCEEDED (_r_filedialog_show (hwnd, &file_dialog)) && SUCCEEDED (_r_filedialog_getpath (&file_dialog, &path)) && path)
						{
							text = _app_wg_read_conf_file (path);

							if (text)
							{
								_r_ctrl_setstring (hwnd, IDC_WG_CONFIG_ID, text->buffer);
								_r_obj_dereference (text);
							}

							if (_r_ctrl_getstringlength (hwnd, IDC_WG_NAME_ID) == 0)
							{
								base_name = _app_wg_basename_no_ext (path);
								_r_ctrl_setstring (hwnd, IDC_WG_NAME_ID, base_name->buffer);
								_r_obj_dereference (base_name);
							}

							_r_obj_dereference (path);
						}

						_r_filedialog_destroy (&file_dialog);
					}

					break;
				}

				case IDOK:
				case IDC_SAVE:
				{
					PR_STRING name, config_text, err_str = NULL;
					BOOLEAN is_enabled, is_default, is_killswitch;
					HWND hmain;

					ctx = (PWG_EDITOR_CONTEXT)_r_wnd_getcontext (hwnd, SHORT_MAX);

					if (!ctx)
						break;

					name = _r_ctrl_getstring (hwnd, IDC_WG_NAME_ID);
					config_text = _r_ctrl_getstring (hwnd, IDC_WG_CONFIG_ID);

					if (name)
						_r_str_trimstring2 (&name->sr, DIVIDER_TRIM, 0);

					is_enabled = _r_button_ischecked (hwnd, IDC_ENABLE_CHK);
					is_default = _r_button_ischecked (hwnd, IDC_WG_DEFAULT_CHK);
					is_killswitch = _r_button_ischecked (hwnd, IDC_WG_KILLSWITCH_CHK);
					hmain = _r_app_gethwnd ();

					if (ctx->ptr_tunnel)
					{
						if (!_app_wg_updatetunnel (ctx->ptr_tunnel, name, config_text, is_enabled, is_killswitch, &err_str))
						{
							_r_show_message (hwnd, MB_OK | MB_ICONERROR, _r_locale_getstring (IDS_TAB_WIREGUARD), err_str ? err_str->buffer : L"Invalid configuration.");

							if (err_str)
								_r_obj_dereference (err_str);

							if (name)
								_r_obj_dereference (name);

							if (config_text)
								_r_obj_dereference (config_text);

							break;
						}

						if (is_default)
							_app_wg_setdefaulttunnel (hmain, ctx->ptr_tunnel->tunnel_hash);
						else if (_app_wg_getdefaulttunnel () == ctx->ptr_tunnel->tunnel_hash)
							_app_wg_setdefaulttunnel (hmain, 0);
					}
					else
					{
						PITEM_WG_TUNNEL new_tunnel = _app_wg_addtunnel (name, config_text, is_enabled, is_killswitch, &err_str);

						if (!new_tunnel)
						{
							_r_show_message (hwnd, MB_OK | MB_ICONERROR, _r_locale_getstring (IDS_TAB_WIREGUARD), err_str ? err_str->buffer : L"Invalid configuration.");

							if (err_str)
								_r_obj_dereference (err_str);

							if (name)
								_r_obj_dereference (name);

							if (config_text)
								_r_obj_dereference (config_text);

							break;
						}

						if (is_enabled)
							_app_wg_settunnelenabled (hmain, new_tunnel, TRUE);

						if (is_default)
							_app_wg_setdefaulttunnel (hmain, new_tunnel->tunnel_hash);

						_r_obj_dereference (new_tunnel);
					}

					if (name)
						_r_obj_dereference (name);

					if (config_text)
						_r_obj_dereference (config_text);

					ctx->is_saved = TRUE;
					EndDialog (hwnd, 1);

					break;
				}

				case IDCANCEL:
				case IDC_CLOSE:
				{
					EndDialog (hwnd, 0);
					break;
				}
			}

			break;
		}
	}

	return FALSE;
}

VOID _app_wg_showeditor (
	_In_ HWND hwnd,
	_In_opt_ PITEM_WG_TUNNEL ptr_tunnel
)
{
	WG_EDITOR_CONTEXT ctx = {0};

	if (ptr_tunnel && ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE)
	{
		PR_STRING tip = _app_wg_gettooltip (ptr_tunnel->tunnel_hash);
		_r_show_message (hwnd, MB_OK | MB_ICONINFORMATION, _r_locale_getstring (IDS_TAB_WIREGUARD), tip ? tip->buffer : ptr_tunnel->name->buffer);
		if (tip)
			_r_obj_dereference (tip);
		return;
	}

	ctx.ptr_tunnel = ptr_tunnel;

	if (_r_wnd_createmodalwindow (_r_sys_getimagebase (), MAKEINTRESOURCE (IDD_EDITOR_WIREGUARD), hwnd, &_app_wg_editor_proc, &ctx) && ctx.is_saved)
	{
		_app_wg_listview_populate (hwnd);
		_app_listview_updateby_id (hwnd, IDC_APPS_PROFILE, PR_UPDATE_FORCE);
		_app_listview_updateby_id (hwnd, IDC_APPS_SERVICE, PR_UPDATE_FORCE);
		_app_listview_updateby_id (hwnd, IDC_APPS_UWP, PR_UPDATE_FORCE);
		_app_profile_save (hwnd);

		if (_wfp_isfiltersinstalled ())
			_app_changefilters (hwnd, TRUE, FALSE);
	}
}

//
// App Editor combobox integration (IDD_EDITOR_APPINFO)
//

VOID _app_wg_populatecombobox (
	_In_ HWND hwnd,
	_In_ INT ctrl_id,
	_In_ PITEM_APP ptr_app
)
{
	PITEM_WG_TUNNEL ptr_tunnel;
	WCHAR buf[0x100];
	ULONG def_hash;
	ULONG_PTR count;
	INT select_idx = 0;

	if (!GetDlgItem (hwnd, ctrl_id))
		return;

	_r_combobox_clear (hwnd, ctrl_id);

	def_hash = _app_wg_getdefaulttunnel ();

	if (def_hash != 0)
	{
		ptr_tunnel = _app_wg_gettunnelbyhash (def_hash);

		if (ptr_tunnel)
		{
			_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s (%s)", _r_locale_getstring (IDS_WG_DEFAULT), ptr_tunnel->name->buffer);
			_r_obj_dereference (ptr_tunnel);
		}
		else
		{
			_r_str_copy (buf, RTL_NUMBER_OF (buf), _r_locale_getstring (IDS_WG_DEFAULT));
		}
	}
	else
	{
		_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s (Direct)", _r_locale_getstring (IDS_WG_DEFAULT));
	}

	_r_combobox_insertitem (hwnd, ctrl_id, 0, buf, 0);
	_r_combobox_insertitem (hwnd, ctrl_id, 1, _r_locale_getstring (IDS_WG_BYPASS), 0);

	if (ptr_app->wg_mode == WG_APP_MODE_BYPASS)
		select_idx = 1;

	count = _app_wg_gettunnelcount ();

	for (ULONG_PTR i = 0; i < count; i++)
	{
		ptr_tunnel = _app_wg_gettunnelbyindex (i);

		if (!ptr_tunnel)
			continue;

		INT idx = (INT)(2 + i);
		_r_combobox_insertitem (hwnd, ctrl_id, idx, ptr_tunnel->name->buffer, (LPARAM)ptr_tunnel->tunnel_hash);

		if (ptr_app->wg_mode == WG_APP_MODE_TUNNEL && ptr_app->wg_tunnel_hash == ptr_tunnel->tunnel_hash)
			select_idx = idx;

		_r_obj_dereference (ptr_tunnel);
	}

	_r_combobox_setcurrentitem (hwnd, ctrl_id, select_idx);
}

VOID _app_wg_applycombobox (
	_In_ HWND hwnd,
	_In_ INT ctrl_id,
	_Inout_ PITEM_APP ptr_app
)
{
	INT cur;

	if (!GetDlgItem (hwnd, ctrl_id))
		return;

	cur = _r_combobox_getcurrentitem (hwnd, ctrl_id);

	if (cur == 0)
	{
		_app_wg_setapptunnel (NULL, ptr_app, WG_APP_MODE_DEFAULT, 0);
	}
	else if (cur == 1)
	{
		_app_wg_setapptunnel (NULL, ptr_app, WG_APP_MODE_BYPASS, 0);
	}
	else if (cur >= 2)
	{
		ULONG tunnel_hash = (ULONG)_r_combobox_getitemlparam (hwnd, ctrl_id, cur);
		PITEM_WG_TUNNEL ptr_tunnel = _app_wg_gettunnelbyhash (tunnel_hash);

		if (ptr_tunnel)
		{
			if (!ptr_tunnel->is_enabled)
				_app_wg_settunnelenabled (_r_app_gethwnd (), ptr_tunnel, TRUE);

			_r_obj_dereference (ptr_tunnel);
		}

		_app_wg_setapptunnel (NULL, ptr_app, WG_APP_MODE_TUNNEL, tunnel_hash);
	}
}

VOID _app_wg_populate_rule_combobox (
	_In_ HWND hwnd,
	_In_ INT ctrl_id,
	_In_ PITEM_RULE ptr_rule
)
{
	PITEM_WG_TUNNEL ptr_tunnel;
	ULONG_PTR count;
	INT select_idx = 0;

	if (!GetDlgItem (hwnd, ctrl_id))
		return;

	_r_combobox_clear (hwnd, ctrl_id);

	_r_combobox_insertitem (hwnd, ctrl_id, 0, _r_locale_getstring (IDS_WG_DEFAULT), 0);
	_r_combobox_insertitem (hwnd, ctrl_id, 1, _r_locale_getstring (IDS_WG_BYPASS), 0);

	if (ptr_rule->wg_mode == WG_APP_MODE_BYPASS)
		select_idx = 1;

	count = _app_wg_gettunnelcount ();

	for (ULONG_PTR i = 0; i < count; i++)
	{
		ptr_tunnel = _app_wg_gettunnelbyindex (i);

		if (!ptr_tunnel)
			continue;

		INT idx = (INT)(2 + i);
		_r_combobox_insertitem (hwnd, ctrl_id, idx, ptr_tunnel->name->buffer, (LPARAM)ptr_tunnel->tunnel_hash);

		if (ptr_rule->wg_mode == WG_APP_MODE_TUNNEL && ptr_rule->wg_tunnel_hash == ptr_tunnel->tunnel_hash)
			select_idx = idx;

		_r_obj_dereference (ptr_tunnel);
	}

	_r_combobox_setcurrentitem (hwnd, ctrl_id, select_idx);
}

VOID _app_wg_apply_rule_combobox (
	_In_ HWND hwnd,
	_In_ INT ctrl_id,
	_Inout_ PITEM_RULE ptr_rule
)
{
	INT cur;

	if (!GetDlgItem (hwnd, ctrl_id))
		return;

	cur = _r_combobox_getcurrentitem (hwnd, ctrl_id);

	if (cur == 0)
	{
		_app_wg_setruletunnel (NULL, ptr_rule, WG_APP_MODE_DEFAULT, 0);
	}
	else if (cur == 1)
	{
		_app_wg_setruletunnel (NULL, ptr_rule, WG_APP_MODE_BYPASS, 0);
	}
	else if (cur >= 2)
	{
		ULONG tunnel_hash = (ULONG)_r_combobox_getitemlparam (hwnd, ctrl_id, cur);
		PITEM_WG_TUNNEL ptr_tunnel = _app_wg_gettunnelbyhash (tunnel_hash);

		if (ptr_tunnel)
		{
			if (!ptr_tunnel->is_enabled)
				_app_wg_settunnelenabled (_r_app_gethwnd (), ptr_tunnel, TRUE);

			_r_obj_dereference (ptr_tunnel);
		}

		_app_wg_setruletunnel (NULL, ptr_rule, WG_APP_MODE_TUNNEL, tunnel_hash);
	}
}
