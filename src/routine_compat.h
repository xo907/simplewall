// simplewall
// Compatibility shims when building against public henrypp/routine master

#pragma once

#if !defined(_r_obj_isbyteempty)

#define _r_obj_isbyteempty(byte_obj) \
	((byte_obj) == NULL || (byte_obj)->length == 0 || (byte_obj)->buffer == NULL)

// Types & constants added in newer routine releases
typedef const R_STRINGREF *PCR_STRINGREF;
typedef const SID *PCSID;

#ifndef GENERAL_ID
#define GENERAL_ID 0x7FFF
#endif

#ifndef PR_SIZE_BUFFER_MINIMUM
#define PR_SIZE_BUFFER_MINIMUM (64 * 1024 * 1024)
#endif

#ifndef IN6_IS_ADDR_ULA
#define IN6_IS_ADDR_ULA(a) ((((const UCHAR *)(a))[0] & 0xFE) == 0xFC)
#endif

#ifndef PR_FILEDIALOG_MULTISELECT
#define PR_FILEDIALOG_MULTISELECT 0x0008
#endif

typedef BOOL (WINAPI *CCAAC2)(
	_Out_ HCATADMIN *phCatAdmin,
	_In_opt_ const GUID *pgSubsystem,
	_In_opt_ PCWSTR pwszHashAlgorithm,
	_In_opt_ PVOID pStrongHashPolicy,
	_In_ DWORD dwFlags
);

typedef BOOL (WINAPI *CCAHFFH2)(
	_In_ HCATADMIN hCatAdmin,
	_In_ HANDLE hFile,
	_Inout_ DWORD *pcbHash,
	_Out_writes_bytes_to_opt_(*pcbHash, *pcbHash) BYTE *pbHash,
	_In_ DWORD dwFlags
);

// Simple renames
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

// Config APIs: newer routine unified the _ex (section_name) signatures into the base names
#define _r_config_getboolean _r_config_getboolean_ex
#define _r_config_getlong _r_config_getlong_ex
#define _r_config_getlong64 _r_config_getlong64_ex
#define _r_config_getulong _r_config_getulong_ex
#define _r_config_getulong64 _r_config_getulong64_ex
#define _r_config_getfont _r_config_getfont_ex
#define _r_config_getstringexpand _r_config_getstringexpand_ex
#define _r_config_getstring _r_config_getstring_ex
#define _r_config_setboolean _r_config_setboolean_ex
#define _r_config_setlong _r_config_setlong_ex
#define _r_config_setlong64 _r_config_setlong64_ex
#define _r_config_setulong _r_config_setulong_ex
#define _r_config_setulong64 _r_config_setulong64_ex
#define _r_config_setfont _r_config_setfont_ex
#define _r_config_setstringexpand _r_config_setstringexpand_ex
#define _r_config_setstring _r_config_setstring_ex

// List additem unified _ex signature
#define _r_obj_addlistitem _r_obj_addlistitem_ex

// Const-qualifier & signature adapters for functions whose parameter order or types evolved
FORCEINLINE VOID _r_compat_obj_initializestringref (
	_Out_ PR_STRINGREF string,
	_In_ LPCWSTR buffer
)
{
	(_r_obj_initializestringref) (string, (LPWSTR)buffer);
}

FORCEINLINE ULONG _r_compat_str_gethash (
	_In_ PCR_STRINGREF string,
	_In_ BOOLEAN is_ignorecase
)
{
	return (_r_str_gethash2) ((PR_STRINGREF)string, is_ignorecase);
}

FORCEINLINE ULONG _r_compat_str_gethash2 (
	_In_ LPCWSTR string,
	_In_ BOOLEAN is_ignorecase
)
{
	return (_r_str_gethash) ((LPWSTR)string, is_ignorecase);
}

FORCEINLINE BOOLEAN _r_compat_obj_enumhashtablepointer (
	_In_ PR_HASHTABLE hashtable,
	_Out_opt_ PVOID_PTR entry_ptr,
	_Out_opt_ PULONG hash_code_ptr,
	_Inout_ PULONG_PTR enum_key
)
{
	ULONG_PTR hash_tmp = 0;
	BOOLEAN result;

	result = (_r_obj_enumhashtablepointer) (hashtable, entry_ptr, hash_code_ptr ? &hash_tmp : NULL, enum_key);

	if (result && hash_code_ptr)
		*hash_code_ptr = (ULONG)hash_tmp;

	return result;
}

FORCEINLINE BOOLEAN _r_compat_obj_enumhashtable (
	_In_ PR_HASHTABLE hashtable,
	_Out_opt_ PVOID_PTR entry_ptr,
	_Out_opt_ PULONG hash_code_ptr,
	_Inout_ PULONG_PTR enum_key
)
{
	ULONG_PTR hash_tmp = 0;
	BOOLEAN result;

	result = (_r_obj_enumhashtable) (hashtable, entry_ptr, hash_code_ptr ? &hash_tmp : NULL, enum_key);

	if (result && hash_code_ptr)
		*hash_code_ptr = (ULONG)hash_tmp;

	return result;
}

FORCEINLINE PR_STRING _r_compat_format_interval (
	_In_ LONG64 seconds
)
{
	return (_r_format_interval) (seconds, FALSE);
}

FORCEINLINE VOID _r_compat_theme_initialize (
	_In_ HWND hwnd
)
{
	(_r_theme_initialize) (hwnd, _r_theme_isenabled ());
}

FORCEINLINE VOID _r_compat_edit_setselection (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ INT start,
	_In_ INT end
)
{
	_r_wnd_sendmessage (hwnd, ctrl_id, EM_SETSEL, (WPARAM)start, (LPARAM)end);
}

FORCEINLINE INT _r_compat_tab_selectitem (
	_In_ HWND hwnd,
	_In_ INT ctrl_id,
	_In_ INT item_id
)
{
	(_r_tab_selectitem) (hwnd, ctrl_id, item_id);
	return item_id;
}

FORCEINLINE BOOLEAN _r_compat_toolbar_setbutton (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_ UINT_PTR command_id,
	_In_opt_ LPCWSTR string,
	_In_opt_ INT style,
	_In_opt_ INT state,
	_In_ INT image
)
{
	if (image == I_DEFAULT)
		image = I_IMAGENONE;

	return (_r_toolbar_setbutton) (hwnd, ctrl_id, command_id, (LPWSTR)string, style, state, image);
}

FORCEINLINE VOID _r_compat_menu_setitemtext (
	_In_ HMENU hmenu,
	_In_ UINT item_id,
	_In_ BOOLEAN is_byposition,
	_In_ LPCWSTR string
)
{
	(_r_menu_setitemtext) (hmenu, item_id, is_byposition, (LPWSTR)string);
}

FORCEINLINE INT _r_compat_menu_popup (
	_In_ HMENU hmenu,
	_In_ HWND hwnd,
	_In_opt_ PPOINT point,
	_In_ LPARAM param
)
{
	INT command_id = (_r_menu_popup) (hmenu, hwnd, point, FALSE);

	if (command_id)
		_r_ctrl_sendcommand (hwnd, command_id, param);

	return command_id;
}

FORCEINLINE BOOLEAN _r_compat_wnd_setcontext (
	_In_ HWND hwnd,
	_In_ ULONG property_id,
	_In_ PVOID context
)
{
	(_r_wnd_setcontext) (hwnd, property_id, context);
	return TRUE;
}

FORCEINLINE BOOLEAN _r_compat_wnd_removecontext (
	_In_ HWND hwnd,
	_In_ ULONG property_id
)
{
	(_r_wnd_removecontext) (hwnd, property_id);
	return TRUE;
}

FORCEINLINE BOOLEAN _r_compat_wnd_getwindowrect (
	_In_ HWND hwnd,
	_Out_ PR_RECTANGLE rectangle
)
{
	return _r_wnd_getposition (hwnd, rectangle);
}

FORCEINLINE VOID _r_compat_wnd_adjustrectangletoworkingarea (
	_In_opt_ HWND hwnd,
	_Inout_ PR_RECTANGLE rectangle
)
{
	(_r_wnd_adjustrectangletoworkingarea) (rectangle, hwnd);
}

FORCEINLINE HRESULT _r_compat_imagelist_create (
	_Out_ HIMAGELIST_PTR out_buffer,
	_In_ LONG width,
	_In_ LONG height,
	_In_ ULONG flags,
	_In_ LONG initial_count,
	_In_ LONG grow_count
)
{
	return (_r_imagelist_create) (width, height, flags, initial_count, grow_count, out_buffer);
}

FORCEINLINE HRESULT _r_compat_imagelist_setsize (
	_In_ HIMAGELIST himg,
	_In_ LONG width,
	_In_ LONG height
)
{
	UNREFERENCED_PARAMETER (height);
	return (_r_imagelist_setsize) (himg, width);
}

FORCEINLINE HRESULT _r_compat_imagelist_getsystem (
	_Out_ HIMAGELIST_PTR out_buffer,
	_In_ LONG icons_size
)
{
	return (_r_imagelist_getsystem) (icons_size, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_res_loadimage (
	_Out_ HBITMAP_PTR out_buffer,
	_In_ PVOID hinst,
	_In_ LPCWSTR type,
	_In_ LPCWSTR name,
	_In_ LPCGUID format,
	_In_ LONG width,
	_In_ LONG height
)
{
	return (_r_res_loadimage) (hinst, type, name, format, width, height, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_res_loadresource (
	_Out_ PR_STORAGE out_buffer,
	_In_ PVOID hinst,
	_In_ LPCWSTR type,
	_In_ LPCWSTR name,
	_In_opt_ ULONG lang_id
)
{
	return (_r_res_loadresource) (hinst, type, name, lang_id, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_fs_openfile (
	_Out_ PHANDLE out_buffer,
	_In_ PR_STRINGREF path,
	_In_ ACCESS_MASK desired_access,
	_In_opt_ ULONG share_access,
	_In_opt_ ULONG open_options,
	_In_ BOOLEAN is_directory
)
{
	return (_r_fs_openfile) (path, desired_access, share_access, open_options, is_directory, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_fs_createfile (
	_Out_ PHANDLE out_buffer,
	_In_ PR_STRINGREF path,
	_In_ ULONG create_disposition,
	_In_ ACCESS_MASK desired_access,
	_In_opt_ ULONG share_access,
	_In_opt_ ULONG file_attributes,
	_In_opt_ ULONG create_option,
	_In_ BOOLEAN is_directory,
	_In_opt_ PLARGE_INTEGER allocation_size
)
{
	return (_r_fs_createfile) (path, create_disposition, desired_access, share_access, file_attributes, create_option, is_directory, allocation_size, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_fs_getsize (
	_In_opt_ PR_STRINGREF path,
	_In_opt_ HANDLE hfile,
	_Out_ PLONG64 out_size
)
{
	LARGE_INTEGER li = {0};
	NTSTATUS status;

	status = (_r_fs_getsize) (path, hfile, &li);

	if (NT_SUCCESS (status))
		*out_size = li.QuadPart;

	return status;
}

FORCEINLINE NTSTATUS _r_compat_fs_setpos (
	_In_ HANDLE hfile,
	_In_ LONG64 new_pos
)
{
	LARGE_INTEGER li;
	li.QuadPart = new_pos;
	return (_r_fs_setpos) (hfile, &li);
}

FORCEINLINE VOID _r_compat_log (
	_In_ R_LOG_LEVEL log_level,
	_In_opt_ LPCGUID tray_guid,
	_In_ LPCWSTR title,
	_In_opt_ LPCWSTR description,
	_In_ LONG error_code
)
{
	(_r_log) (log_level, tray_guid, title, error_code, description);
}

FORCEINLINE NTSTATUS _r_compat_show_errormessage (
	_In_opt_ HWND hwnd,
	_In_opt_ LPCWSTR title,
	_In_opt_ LPCWSTR description,
	_In_ LONG error_code,
	_In_ R_ERROR_TYPE type
)
{
	return (_r_show_errormessage) (hwnd, title, error_code, description, type);
}

FORCEINLINE NTSTATUS _r_compat_reg_openkey (
	_Out_ PHANDLE out_buffer,
	_In_opt_ HANDLE hroot,
	_In_opt_ LPCWSTR path,
	_In_ ULONG flags,
	_In_ ACCESS_MASK desired_access
)
{
	return (_r_reg_openkey) (hroot, (LPWSTR)path, flags, desired_access, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_crypt_getfilehash (
	_Out_ PR_STRING_PTR out_buffer,
	_In_ LPCWSTR algorithm_id,
	_In_opt_ PR_STRINGREF path,
	_In_opt_ HANDLE hfile
)
{
	return (_r_crypt_getfilehash) (algorithm_id, path, hfile, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_str_environmentexpandstring (
	_Out_ PR_STRING_PTR out_buffer,
	_In_opt_ PVOID environment,
	_In_ PR_STRINGREF name
)
{
	return (_r_str_environmentexpandstring) (environment, name, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_str_fromguid (
	_Out_ PR_STRING_PTR out_buffer,
	_In_ LPCGUID guid,
	_In_ BOOLEAN is_uppercase
)
{
	return (_r_str_fromguid) ((LPGUID)guid, is_uppercase, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_sys_compressbuffer (
	_Out_ PR_BYTE_PTR out_buffer,
	_In_ USHORT format,
	_In_ PR_BYTEREF buffer
)
{
	return (_r_sys_compressbuffer) (format, buffer, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_sys_decompressbuffer (
	_Out_ PR_BYTE_PTR out_buffer,
	_In_ USHORT format,
	_In_ PR_BYTEREF buffer
)
{
	return (_r_sys_decompressbuffer) (format, buffer, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_sys_getservicesid (
	_Out_ PR_BYTE_PTR out_buffer,
	_In_ LPCWSTR name
)
{
	return (_r_sys_getservicesid) ((LPWSTR)name, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_sys_getusername (
	_Out_ PR_STRING_PTR out_buffer,
	_In_ PSID sid,
	_In_ BOOLEAN is_withdomain
)
{
	return (_r_sys_getusername) (sid, is_withdomain, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_sys_loadlibrary2 (
	_Out_ PVOID_PTR out_buffer,
	_In_ LPCWSTR lib_name,
	_In_opt_ ULONG lib_flags
)
{
	return (_r_sys_loadlibrary2) ((LPWSTR)lib_name, lib_flags, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_sys_loadlibraryasresource (
	_Out_ PVOID_PTR out_buffer,
	_In_ PR_STRINGREF lib_name
)
{
	return (_r_sys_loadlibraryasresource) (lib_name, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_sys_openprocess (
	_Out_ PHANDLE out_buffer,
	_In_ ULONG process_id,
	_In_ ACCESS_MASK desired_access
)
{
	return (_r_sys_openprocess) (ULongToHandle (process_id), desired_access, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_sys_queryprocessstring (
	_Out_ PR_STRING_PTR out_buffer,
	_In_ HANDLE process_handle,
	_In_ PROCESSINFOCLASS info_class
)
{
	return (_r_sys_queryprocessstring) (process_handle, info_class, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_sys_querytokeninformation (
	_Out_ PVOID_PTR token_info,
	_In_ HANDLE token_handle,
	_In_ TOKEN_INFORMATION_CLASS token_class
)
{
	return (_r_sys_querytokeninformation) (token_handle, token_class, token_info);
}

FORCEINLINE PR_STRING _r_compat_sys_querytaginformation (
	_In_ ULONG pid,
	_In_ LPCVOID tag
)
{
	return (_r_sys_querytaginformation) (ULongToHandle (pid), tag);
}

FORCEINLINE NTSTATUS _r_compat_sys_getprocessimagepathbyid (
	_Out_ PR_STRING_PTR out_buffer,
	_In_ ULONG pid,
	_In_ BOOLEAN is_ntpathtodos
)
{
	return (_r_sys_getprocessimagepathbyid) (ULongToHandle (pid), is_ntpathtodos, out_buffer);
}

FORCEINLINE BOOLEAN _r_compat_path_geticon (
	_In_ PR_STRINGREF path,
	_Out_opt_ HICON_PTR out_hicon,
	_Out_opt_ PLONG out_icon_id
)
{
	return (_r_path_geticon) (path, out_icon_id, out_hicon);
}

FORCEINLINE VOID _r_compat_unixtime_to_filetime (
	_Out_ PFILETIME file_time,
	_In_ LONG64 unixtime
)
{
	(_r_unixtime_to_filetime) (unixtime, file_time);
}

FORCEINLINE VOID _r_compat_calc_filetime2largeinteger (
	_Out_ PLARGE_INTEGER out_buffer,
	_In_ PFILETIME file_time
)
{
	(_r_calc_filetime2largeinteger) (file_time, out_buffer);
}

FORCEINLINE VOID _r_compat_str_copystring (
	_Out_writes_z_ (buffer_length) LPWSTR buffer,
	_In_ ULONG_PTR buffer_length,
	_In_ PCR_STRINGREF string
)
{
	(_r_str_copystring) (buffer, buffer_length, (PR_STRINGREF)string);
}

FORCEINLINE ULONG_PTR _r_compat_str_getlength2 (
	_In_ PCR_STRINGREF string
)
{
	return (_r_str_getlength2) ((PR_STRINGREF)string);
}

FORCEINLINE BOOLEAN _r_compat_str_splitatchar (
	_In_ PCR_STRINGREF string,
	_In_ WCHAR separator,
	_Out_ PR_STRINGREF first_part,
	_Out_ PR_STRINGREF second_part
)
{
	return (_r_str_splitatchar) ((PR_STRINGREF)string, separator, first_part, second_part);
}

FORCEINLINE ULONG _r_compat_str_toulong (
	_In_ PCR_STRINGREF string
)
{
	return (_r_str_toulong) ((PR_STRINGREF)string);
}

FORCEINLINE LONG _r_compat_str_versioncompare (
	_In_ PCR_STRINGREF v1,
	_In_ PCR_STRINGREF v2
)
{
	return (_r_str_versioncompare) ((PR_STRINGREF)v1, (PR_STRINGREF)v2);
}

FORCEINLINE VOID _r_compat_filedialog_setpath (
	_Inout_ PR_FILE_DIALOG file_dialog,
	_In_ PCR_STRINGREF path
)
{
	PR_STRING tmp;

	if (!path || !path->buffer || !path->length)
		return;

	tmp = _r_obj_createstring2 ((PR_STRINGREF)path);
	(_r_filedialog_setpath) (file_dialog, tmp->buffer);
	_r_obj_dereference (tmp);
}

FORCEINLINE VOID _r_compat_listview_setstyle (
	_In_ HWND hwnd,
	_In_opt_ INT ctrl_id,
	_In_opt_ LONG_PTR ex_style,
	_In_ BOOL is_groupview
)
{
	(_r_listview_setstyle) (hwnd, ctrl_id, (ULONG)ex_style, is_groupview);
}

FORCEINLINE NTSTATUS _r_compat_sys_setprocessprivilege (
	_In_opt_ HWND hwnd,
	_In_ HANDLE process_handle,
	_In_reads_ (count) PULONG privileges,
	_In_ ULONG count,
	_In_ BOOLEAN is_enable
)
{
	UNREFERENCED_PARAMETER (hwnd);
	return (_r_sys_setprocessprivilege) (process_handle, privileges, count, is_enable);
}

FORCEINLINE PR_STRINGREF _r_compat_sys_getimagepath ()
{
	static R_STRINGREF sr = {0};

	if (!sr.buffer)
		(_r_obj_initializestringref) (&sr, (_r_sys_getimagepath) ());

	return &sr;
}

FORCEINLINE VOID _r_compat_update_addcomponent (
	_In_ LPCWSTR full_name,
	_In_ LPCWSTR short_name,
	_In_ LPCWSTR version,
	_In_ PCR_STRINGREF target_path,
	_In_ BOOLEAN is_installer
)
{
	PR_STRING tmp = _r_obj_createstring2 ((PR_STRINGREF)target_path);
	(_r_update_addcomponent) (full_name, short_name, version, tmp, is_installer);
	_r_obj_dereference (tmp);
}

FORCEINLINE NTSTATUS _r_compat_path_makebackup (
	_In_ PCR_STRINGREF path,
	_In_ BOOLEAN is_removesourcefile
)
{
	PR_STRING tmp = _r_obj_createstring2 ((PR_STRINGREF)path);
	NTSTATUS status = (_r_path_makebackup) (tmp, is_removesourcefile);
	_r_obj_dereference (tmp);
	return status;
}

FORCEINLINE NTSTATUS _r_compat_sys_createprocess (
	_In_opt_ PCR_STRINGREF file_name,
	_In_opt_ PCR_STRINGREF command_line,
	_In_opt_ PCR_STRINGREF directory,
	_In_ BOOLEAN is_wait
)
{
	PR_STRING fn_s = file_name ? _r_obj_createstring2 ((PR_STRINGREF)file_name) : NULL;
	PR_STRING cl_s = command_line ? _r_obj_createstring2 ((PR_STRINGREF)command_line) : NULL;
	PR_STRING dr_s = directory ? _r_obj_createstring2 ((PR_STRINGREF)directory) : NULL;
	NTSTATUS status = (_r_sys_createprocess) (
		fn_s ? fn_s->buffer : NULL,
		cl_s ? cl_s->buffer : NULL,
		dr_s ? dr_s->buffer : NULL,
		is_wait
	);

	if (fn_s)
		_r_obj_dereference (fn_s);
	if (cl_s)
		_r_obj_dereference (cl_s);
	if (dr_s)
		_r_obj_dereference (dr_s);

	return status;
}

FORCEINLINE NTSTATUS _r_compat_str_fromsid (
	_Out_ PR_STRING_PTR out_buffer,
	_In_ PSID sid
)
{
	return (_r_str_fromsid) (sid, out_buffer);
}

FORCEINLINE BOOLEAN _r_compat_res_queryversion (
	_Out_ PVOID_PTR out_buffer,
	_In_ LPCVOID ver_block
)
{
	return (_r_res_queryversion) (ver_block, out_buffer);
}

FORCEINLINE NTSTATUS _r_compat_fs_setattributes (
	_In_opt_ PR_STRINGREF path,
	_In_opt_ HANDLE hfile,
	_In_ ULONG attributes
)
{
	return (_r_fs_setattributes) (hfile, path, attributes);
}

// Public henrypp/routine passes NULL for mandatory [out] ActualByteCount to RtlUTF8ToUnicodeN/RtlUnicodeToUTF8N,
// causing an instant 0xC0000005 access violation on Windows. Replace both with safe Win32 UTF-8/UTF-16 helpers.
FORCEINLINE NTSTATUS _r_compat_str_utf8toutf16 (
	_In_ PR_BYTEREF string,
	_Out_ PR_STRING_PTR out_buffer
)
{
	PR_STRING out_string;
	int chars_needed;

	*out_buffer = NULL;

	if (!string || !string->buffer || string->length == 0)
	{
		out_string = _r_obj_createstring_ex (NULL, 0);
		out_string->length = 0;
		out_string->buffer[0] = UNICODE_NULL;
		*out_buffer = out_string;
		return STATUS_SUCCESS;
	}

	chars_needed = MultiByteToWideChar (CP_UTF8, 0, string->buffer, (int)string->length, NULL, 0);

	if (chars_needed <= 0)
		return STATUS_UNSUCCESSFUL;

	out_string = _r_obj_createstring_ex (NULL, (ULONG_PTR)chars_needed * sizeof (WCHAR));

	if (MultiByteToWideChar (CP_UTF8, 0, string->buffer, (int)string->length, out_string->buffer, chars_needed) <= 0)
	{
		_r_obj_dereference (out_string);
		return STATUS_UNSUCCESSFUL;
	}

	out_string->buffer[chars_needed] = UNICODE_NULL;
	*out_buffer = out_string;

	return STATUS_SUCCESS;
}

FORCEINLINE NTSTATUS _r_compat_str_utf16toutf8 (
	_In_ PR_STRINGREF string,
	_Out_ PR_BYTE_PTR out_buffer
)
{
	PR_BYTE out_bytes;
	int wchars;
	int bytes_needed;

	*out_buffer = NULL;

	if (!string || !string->buffer || string->length == 0)
	{
		out_bytes = _r_obj_createbyte_ex (NULL, 0);
		out_bytes->length = 0;
		out_bytes->buffer[0] = ANSI_NULL;
		*out_buffer = out_bytes;
		return STATUS_SUCCESS;
	}

	wchars = (int)(string->length / sizeof (WCHAR));
	bytes_needed = WideCharToMultiByte (CP_UTF8, 0, string->buffer, wchars, NULL, 0, NULL, NULL);

	if (bytes_needed <= 0)
		return STATUS_UNSUCCESSFUL;

	out_bytes = _r_obj_createbyte_ex (NULL, (ULONG_PTR)bytes_needed);

	if (WideCharToMultiByte (CP_UTF8, 0, string->buffer, wchars, out_bytes->buffer, bytes_needed, NULL, NULL) <= 0)
	{
		_r_obj_dereference (out_bytes);
		return STATUS_UNSUCCESSFUL;
	}

	out_bytes->length = (ULONG_PTR)bytes_needed;
	out_bytes->buffer[bytes_needed] = ANSI_NULL;
	*out_buffer = out_bytes;

	return STATUS_SUCCESS;
}

// Redirect macros to the compatibility adapters
#define _r_obj_initializestringref _r_compat_obj_initializestringref
#define _r_str_gethash _r_compat_str_gethash
#define _r_str_gethash2 _r_compat_str_gethash2
#define _r_obj_enumhashtablepointer _r_compat_obj_enumhashtablepointer
#define _r_obj_enumhashtable _r_compat_obj_enumhashtable
#define _r_format_interval _r_compat_format_interval
#define _r_theme_initialize _r_compat_theme_initialize
#define _r_edit_setselection _r_compat_edit_setselection
#define _r_tab_selectitem _r_compat_tab_selectitem
#define _r_toolbar_setbutton _r_compat_toolbar_setbutton
#define _r_menu_setitemtext _r_compat_menu_setitemtext
#define _r_menu_popup _r_compat_menu_popup
#define _r_wnd_setcontext _r_compat_wnd_setcontext
#define _r_wnd_removecontext _r_compat_wnd_removecontext
#define _r_wnd_getwindowrect _r_compat_wnd_getwindowrect
#define _r_wnd_adjustrectangletoworkingarea _r_compat_wnd_adjustrectangletoworkingarea
#define _r_imagelist_create _r_compat_imagelist_create
#define _r_imagelist_setsize _r_compat_imagelist_setsize
#define _r_imagelist_getsystem _r_compat_imagelist_getsystem
#define _r_res_loadimage _r_compat_res_loadimage
#define _r_res_loadresource _r_compat_res_loadresource
#define _r_fs_openfile _r_compat_fs_openfile
#define _r_fs_createfile _r_compat_fs_createfile
#define _r_fs_getsize _r_compat_fs_getsize
#define _r_fs_setpos _r_compat_fs_setpos
#define _r_log _r_compat_log
#define _r_show_errormessage _r_compat_show_errormessage
#define _r_reg_openkey _r_compat_reg_openkey
#define _r_crypt_getfilehash _r_compat_crypt_getfilehash
#define _r_str_environmentexpandstring _r_compat_str_environmentexpandstring
#define _r_str_fromguid _r_compat_str_fromguid
#define _r_sys_compressbuffer _r_compat_sys_compressbuffer
#define _r_sys_decompressbuffer _r_compat_sys_decompressbuffer
#define _r_sys_getservicesid _r_compat_sys_getservicesid
#define _r_sys_getusername _r_compat_sys_getusername
#define _r_sys_loadlibrary2 _r_compat_sys_loadlibrary2
#define _r_sys_loadlibraryasresource _r_compat_sys_loadlibraryasresource
#define _r_sys_openprocess _r_compat_sys_openprocess
#define _r_sys_queryprocessstring _r_compat_sys_queryprocessstring
#define _r_sys_querytokeninformation _r_compat_sys_querytokeninformation
#define _r_sys_querytaginformation _r_compat_sys_querytaginformation
#define _r_sys_getprocessimagepathbyid _r_compat_sys_getprocessimagepathbyid
#define _r_path_geticon _r_compat_path_geticon
#define _r_unixtime_to_filetime _r_compat_unixtime_to_filetime
#define _r_calc_filetime2largeinteger _r_compat_calc_filetime2largeinteger
#define _r_str_copystring _r_compat_str_copystring
#define _r_str_getlength2 _r_compat_str_getlength2
#define _r_str_splitatchar _r_compat_str_splitatchar
#define _r_str_toulong _r_compat_str_toulong
#define _r_str_versioncompare _r_compat_str_versioncompare
#define _r_filedialog_setpath _r_compat_filedialog_setpath
#define _r_listview_setstyle _r_compat_listview_setstyle
#define _r_sys_setprocessprivilege _r_compat_sys_setprocessprivilege
#define _r_sys_getimagepath _r_compat_sys_getimagepath
#define _r_update_addcomponent _r_compat_update_addcomponent
#define _r_path_makebackup _r_compat_path_makebackup
#define _r_sys_createprocess _r_compat_sys_createprocess
#define _r_str_fromsid _r_compat_str_fromsid
#define _r_res_queryversion _r_compat_res_queryversion
#define _r_fs_setattributes _r_compat_fs_setattributes
#define _r_str_utf8toutf16 _r_compat_str_utf8toutf16
#define _r_str_utf16toutf8 _r_compat_str_utf16toutf8

#define _r_sys_createthread(thread_handle, hprocess, base_address, arglist, environment, thread_name) \
	(_r_sys_createthread) ((thread_handle), (hprocess), (PUSER_THREAD_START_ROUTINE)(PVOID)(base_address), (arglist), (environment), (thread_name))

// Newly introduced helper functions not present in older routine releases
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
	BOOLEAN new_val = !_r_config_getboolean_ex (key_name, def_value, section_name);
	_r_config_setboolean_ex (key_name, new_val, section_name);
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

	return NtCurrentTeb ()->LastStatusValue;
}

FORCEINLINE HRESULT _r_imagelist_setimagecount (
	_In_ HIMAGELIST himg,
	_In_ UINT count
)
{
	return IImageList2_SetImageCount ((IImageList2*)himg, count);
}

FORCEINLINE HRESULT _r_imagelist_replace (
	_In_ HIMAGELIST himg,
	_In_ HBITMAP hbitmap,
	_In_opt_ HBITMAP hmask,
	_In_ INT index
)
{
	return IImageList2_Replace ((IImageList2*)himg, index, hbitmap, hmask);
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
	_r_obj_initializestringref (&sr, path);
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

FORCEINLINE VOID _r_wnd_topzoder (
	_In_ HWND hwnd,
	_In_ BOOLEAN is_top
)
{
	SetWindowPos (hwnd, is_top ? HWND_TOP : HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

#endif // !_r_obj_isbyteempty
