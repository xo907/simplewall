// simplewall
// Compatibility shims when building against public henrypp/routine master

#pragma once

#if !defined(_r_obj_isbyteempty)

#define _r_obj_isbyteempty(byte_obj) \
	((byte_obj) == NULL || (byte_obj)->length == 0 || (byte_obj)->buffer == NULL)

#define _r_fs_isexists _r_fs_exists
#define _r_button_setcheck _r_ctrl_checkbutton
#define _r_button_ischecked _r_ctrl_isbuttonchecked
#define _r_button_checkradio _r_ctrl_checkradio
#define _r_button_isradiochecked _r_ctrl_isradiochecked
#define _r_button_setmargins _r_ctrl_setbuttonmargins
#define _r_edit_showballoontip _r_ctrl_showballoontip
#define _r_tooltip_create _r_ctrl_createtip
#define _r_tooltip_settext _r_ctrl_settiptext
#define _r_wnd_sendcommand _r_ctrl_sendcommand

FORCEINLINE VOID _r_button_seticon (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_opt_ HICON hicon
)
{
	_r_wnd_sendmessage (hwnd, ctrl_id, BM_SETIMAGE, IMAGE_ICON, (LPARAM)hicon);
}

FORCEINLINE BOOLEAN _r_config_invertboolean (
	_In_ LPCWSTR key_name,
	_In_ BOOLEAN def_value,
	_In_opt_ LPCWSTR section_name
)
{
	BOOLEAN new_val = !_r_config_getboolean (key_name, def_value, section_name);
	_r_config_setboolean (key_name, new_val, section_name);
	return new_val;
}

FORCEINLINE VOID _r_edit_setmargin (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ USHORT left_margin,
	_In_ USHORT right_margin
)
{
	_r_wnd_sendmessage (hwnd, ctrl_id, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM (left_margin, right_margin));
}

FORCEINLINE VOID _r_edit_setreadonly (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ BOOLEAN is_readonly
)
{
	_r_wnd_sendmessage (hwnd, ctrl_id, EM_SETREADONLY, is_readonly ? TRUE : FALSE, 0);
}

FORCEINLINE NTSTATUS _r_fs_createhardlink (
	_In_ PR_STRINGREF existing_file,
	_In_ PR_STRINGREF new_file
)
{
	if (CreateHardLinkW (new_file->buffer, existing_file->buffer, NULL))
		return STATUS_SUCCESS;

	return _r_sys_getlaststatus ();
}

FORCEINLINE HRESULT _r_imagelist_setimagecount (
	_In_ HIMAGELIST himg,
	_In_ UINT count
)
{
	return ImageList_SetImageCount (himg, count) ? S_OK : E_FAIL;
}

FORCEINLINE HRESULT _r_imagelist_replace (
	_In_ HIMAGELIST himg,
	_In_ HBITMAP hbitmap,
	_In_opt_ HBITMAP hmask,
	_In_ INT index
)
{
	return ImageList_Replace (himg, index, hbitmap, hmask) ? S_OK : E_FAIL;
}

FORCEINLINE VOID _r_listview_scroll (
	_In_ HWND hwnd,
	_In_ INT ctrl_id,
	_In_ LONG dy
)
{
	_r_wnd_sendmessage (hwnd, ctrl_id, LVM_SCROLL, 0, (LPARAM)dy);
}

FORCEINLINE VOID _r_menu_addseparator (
	_In_ HMENU hmenu
)
{
	_r_menu_additem_ex (hmenu, 0, NULL, MF_SEPARATOR);
}

FORCEINLINE LPCWSTR _r_path_getbasename2 (
	_In_ LPCWSTR path
)
{
	R_STRINGREF sr;
	_r_obj_initializestringref (&sr, (LPWSTR)path);
	return _r_path_getbasename (&sr);
}

FORCEINLINE INT _r_path_getdrivenumber (
	_In_ PR_STRINGREF path
)
{
	if (!path || path->length < 2 * sizeof (WCHAR) || path->buffer[1] != L':')
		return INT_ERROR;

	WCHAR ch = path->buffer[0];

	if (ch >= L'A' && ch <= L'Z')
		return (INT)(ch - L'A');

	if (ch >= L'a' && ch <= L'z')
		return (INT)(ch - L'a');

	return INT_ERROR;
}

FORCEINLINE BOOLEAN _r_path_isnetwork (
	_In_ PR_STRINGREF path
)
{
	if (!path || path->length < 2 * sizeof (WCHAR))
		return FALSE;

	return (path->buffer[0] == L'\\' && path->buffer[1] == L'\\');
}

FORCEINLINE BOOLEAN _r_rebar_getinfo (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ ULONG band_id,
	_Inout_ LPREBARBANDINFOW rbi
)
{
	return (_r_wnd_sendmessage (hwnd, ctrl_id, RB_GETBANDINFOW, (WPARAM)band_id, (LPARAM)rbi) != 0);
}

FORCEINLINE BOOLEAN _r_rebar_setinfo (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ ULONG band_id,
	_In_ LPREBARBANDINFOW rbi
)
{
	return (_r_wnd_sendmessage (hwnd, ctrl_id, RB_SETBANDINFOW, (WPARAM)band_id, (LPARAM)rbi) != 0);
}

FORCEINLINE PLARGE_INTEGER _r_sys_gettimestamp (
	_Out_ PLARGE_INTEGER out_time
)
{
	GetSystemTimeAsFileTime ((PFILETIME)out_time);
	return out_time;
}

FORCEINLINE UINT_PTR _r_sys_settimer (
	_In_opt_ HWND hwnd,
	_In_ UINT_PTR event_id,
	_In_ ULONG elapse_ms,
	_In_opt_ TIMERPROC timer_proc
)
{
	return SetTimer (hwnd, event_id, elapse_ms, timer_proc);
}

FORCEINLINE NTSTATUS _r_sys_terminatethread (
	_In_ HANDLE hthread,
	_In_ NTSTATUS exit_status
)
{
	return NtTerminateThread (hthread, exit_status);
}

FORCEINLINE BOOLEAN _r_toolbar_getidealsize (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ BOOLEAN is_height,
	_Out_ LPSIZE size
)
{
	return (_r_wnd_sendmessage (hwnd, ctrl_id, TB_GETIDEALSIZE, is_height ? TRUE : FALSE, (LPARAM)size) != 0);
}

FORCEINLINE BOOLEAN _r_toolbar_setbitmapsize (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ LONG cx,
	_In_ LONG cy
)
{
	return (_r_wnd_sendmessage (hwnd, ctrl_id, TB_SETBITMAPSIZE, 0, MAKELPARAM (cx, cy)) != 0);
}

FORCEINLINE BOOLEAN _r_toolbar_setbuttonsize (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ LONG cx,
	_In_ LONG cy
)
{
	return (_r_wnd_sendmessage (hwnd, ctrl_id, TB_SETBUTTONSIZE, 0, MAKELPARAM (cx, cy)) != 0);
}

FORCEINLINE VOID _r_toolbar_setpadding (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ LONG cx,
	_In_ LONG cy
)
{
	_r_wnd_sendmessage (hwnd, ctrl_id, TB_SETPADDING, 0, MAKELPARAM (cx, cy));
}

FORCEINLINE VOID _r_updown_setacceleration (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ ULONG inc
)
{
	UDACCEL accel = {0, inc};
	_r_wnd_sendmessage (hwnd, ctrl_id, UDM_SETACCEL, 1, (LPARAM)&accel);
}

FORCEINLINE BOOLEAN _r_wnd_getwindowrect (
	_In_ HWND hwnd,
	_Out_ LPRECT rect
)
{
	return (GetWindowRect (hwnd, rect) != 0);
}

FORCEINLINE VOID _r_wnd_topzoder (
	_In_ HWND hwnd,
	_In_ BOOLEAN is_top
)
{
	SetWindowPos (hwnd, is_top ? HWND_TOP : HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

#endif // !_r_obj_isbyteempty
