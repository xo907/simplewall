// simplewall
// Copyright (c) 2016-2026 Henry++
// Multi-tunnel WireGuard & Tailscale Exit Node manager + WinDivert per-app/per-IP/domain routing engine

#include "global.h"
#include "windivert_dyn.h"
#include <wincrypt.h>

// Global state
static WINDIVERT_API wg_wd = {0};
static PR_LIST wg_tunnels_list = NULL;
static R_QUEUED_LOCK lock_wg_tunnels = PR_QUEUED_LOCK_INIT;
static volatile LONG wg_default_tunnel_hash = 0;

// WinDivert capture engine state
static R_QUEUED_LOCK lock_wg_engine = PR_QUEUED_LOCK_INIT;
static HANDLE wg_hnetwork = INVALID_HANDLE_VALUE;
static HANDLE wg_hflow = INVALID_HANDLE_VALUE;
static HANDLE wg_hnetwork_thread = NULL;
static HANDLE wg_hflow_thread = NULL;
static HANDLE wg_hts_tcp_v4_thread = NULL;
static HANDLE wg_hts_tcp_v6_thread = NULL;
static HANDLE wg_hts_udp_thread = NULL;
static volatile LONG wg_engine_running = 0;
static ULONG wg_my_pid = 0;

// Transparent per-app Tailscale TCP relay (uses embedded tsnet_bridge.exe userspace dialer)
#define WG_TS_TCP_FLOWS 4096

typedef struct _WG_TS_TCP_FLOW
{
	uint8_t orig_src_ip[16];
	uint8_t orig_dst_ip[16];
	uint16_t orig_src_port;
	uint16_t orig_dst_port;
	uint32_t if_idx;
	uint32_t sub_if_idx;
	ULONG tunnel_hash;
	uint64_t last_seen_sec;
	BOOLEAN is_ipv6;
	BOOLEAN in_use;
} WG_TS_TCP_FLOW, *PWG_TS_TCP_FLOW;

static PWG_TS_TCP_FLOW wg_ts_tcp_flows = NULL;
static R_QUEUED_LOCK lock_wg_ts_tcp = PR_QUEUED_LOCK_INIT;
static SOCKET wg_ts_tcp_v4_sock = INVALID_SOCKET;
static SOCKET wg_ts_tcp_v6_sock = INVALID_SOCKET;
static volatile LONG wg_ts_tcp_port_v4 = 0;
static volatile LONG wg_ts_tcp_port_v6 = 0;

// Transparent per-app Tailscale UDP relay (uses embedded tsnet_bridge.exe UDP proxy)
#define WG_TS_UDP_FLOWS 1024

typedef struct _WG_TS_UDP_FLOW
{
	uint32_t flow_id;
	uint8_t orig_src_ip[16];
	uint8_t orig_dst_ip[16];
	uint16_t orig_src_port;
	uint16_t orig_dst_port;
	uint32_t if_idx;
	uint32_t sub_if_idx;
	ULONG tunnel_hash;
	uint64_t last_seen_sec;
	BOOLEAN is_ipv6;
	BOOLEAN in_use;
} WG_TS_UDP_FLOW, *PWG_TS_UDP_FLOW;

static PWG_TS_UDP_FLOW wg_ts_udp_flows = NULL;
static R_QUEUED_LOCK lock_wg_ts_udp = PR_QUEUED_LOCK_INIT;
static SOCKET wg_ts_udp_sock = INVALID_SOCKET;
static volatile LONG wg_ts_next_udp_flow_id = 1;

// Fast PID -> app_hash cache (leaf lock)
#define WG_PID_CACHE_SLOTS 512

typedef struct _WG_PID_CACHE_ENTRY
{
	ULONG pid;
	ULONG app_hash;
	ULONG64 timestamp_ms;
} WG_PID_CACHE_ENTRY;

static WG_PID_CACHE_ENTRY wg_pid_cache[WG_PID_CACHE_SLOTS] = {0};
static R_QUEUED_LOCK lock_wg_pidcache = PR_QUEUED_LOCK_INIT;

// Fast Flow -> (pid, app_hash) table populated by WINDIVERT_LAYER_FLOW (leaf lock)
#define WG_FLOW_SLOTS 4096

typedef struct _WG_FLOW_ENTRY
{
	ULONG pid;
	ULONG app_hash;
	ULONG64 last_seen_ms;
	UINT16 local_port; // host byte order
	UINT8 proto;
	BOOLEAN is_ipv6;
	BOOLEAN in_use;
} WG_FLOW_ENTRY;

static WG_FLOW_ENTRY wg_flow_table[WG_FLOW_SLOTS] = {0};
static R_QUEUED_LOCK lock_wg_flows = PR_QUEUED_LOCK_INIT;

// Compiled IP/CIDR/Range/Port/Domain user routing rules snapshot (rebuilt on rule edits)
typedef struct _WG_COMPILED_RULE
{
	ULONG rule_hash;
	PR_BYTE remote_utf8;
	PR_BYTE local_utf8;
	PR_BYTE domains_utf8;
	PULONG app_hashes;
	ULONG app_count;
	UINT8 protocol;
	ADDRESS_FAMILY af;
	UINT8 wg_mode;
	ULONG wg_tunnel_hash;
	BOOLEAN is_app_scoped;
} WG_COMPILED_RULE, *PWG_COMPILED_RULE;

static PWG_COMPILED_RULE wg_compiled_rules = NULL;
static ULONG wg_compiled_rule_count = 0;
static R_QUEUED_LOCK lock_wg_rules = PR_QUEUED_LOCK_INIT;

// Dynamic DNS IP cache for domain-based tunnel routing (leaf lock)
#define WG_DNS_CACHE_SLOTS 2048

typedef struct _WG_DNS_CACHE_ENTRY
{
	uint8_t ip[16];
	ULONG rule_hash;
	uint64_t expire_sec;
	BOOLEAN is_ipv6;
	BOOLEAN in_use;
} WG_DNS_CACHE_ENTRY;

static WG_DNS_CACHE_ENTRY wg_dns_cache[WG_DNS_CACHE_SLOTS] = {0};
static R_QUEUED_LOCK lock_wg_dnscache = PR_QUEUED_LOCK_INIT;

typedef enum _WG_ROUTE_ACTION
{
	WG_ROUTE_DIRECT = 0,
	WG_ROUTE_TUNNEL = 1,
	WG_ROUTE_DROP_KILLSWITCH = 2,
} WG_ROUTE_ACTION;

// Forward declarations
static VOID _app_wg_start_tunnel_locked (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel
);

static VOID _app_wg_stop_tunnel (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel
);

static VOID _app_wg_ensure_engine_state ();

static ULONG64 _app_wg_monotonic_sec ()
{
	return _r_sys_gettickcount64 () / 1000ULL;
}

//
// WinDivert dynamic loader (MUST be pre-loaded in wWinMain BEFORE _r_app_initialize sets MicrosoftSignedOnly!)
// Also stages WinDivert.dll + WinDivert64.sys to local %ProgramData%\simplewall\runtime\ when run from a UNC share,
// because Windows SCM cannot load a .sys kernel driver from a UNC network path.
//

static VOID _app_wg_stage_file_if_needed (
	_In_ LPCWSTR src_path,
	_In_ LPCWSTR dst_path
)
{
	WIN32_FILE_ATTRIBUTE_DATA src_attr = {0}, dst_attr = {0};

	if (!GetFileAttributesExW (src_path, GetFileExInfoStandard, &src_attr))
		return;

	if (GetFileAttributesExW (dst_path, GetFileExInfoStandard, &dst_attr))
	{
		if (src_attr.nFileSizeLow == dst_attr.nFileSizeLow &&
			src_attr.nFileSizeHigh == dst_attr.nFileSizeHigh &&
			CompareFileTime (&src_attr.ftLastWriteTime, &dst_attr.ftLastWriteTime) == 0)
		{
			return;
		}
	}

	CopyFileW (src_path, dst_path, FALSE);
}

VOID _app_wg_preload_windivert ()
{
	WCHAR exe_path[MAX_PATH] = {0};
	WCHAR src_dll[MAX_PATH] = {0};
	WCHAR src_sys[MAX_PATH] = {0};
	WCHAR load_dll[MAX_PATH] = {0};
	WCHAR *slash;
	HMODULE hmod = NULL;

	if (wg_wd.is_loaded)
		return;

	if (!GetModuleFileNameW (NULL, exe_path, RTL_NUMBER_OF (exe_path)))
		return;

	slash = wcsrchr (exe_path, L'\\');
	if (!slash)
		return;

	*slash = UNICODE_NULL;

	swprintf_s (src_dll, RTL_NUMBER_OF (src_dll), L"%s\\WinDivert.dll", exe_path);
	swprintf_s (src_sys, RTL_NUMBER_OF (src_sys), L"%s\\WinDivert64.sys", exe_path);

	if (exe_path[0] == L'\\' && exe_path[1] == L'\\')
	{
		WCHAR local_dir[MAX_PATH] = {0};
		WCHAR dst_dll[MAX_PATH] = {0};
		WCHAR dst_sys[MAX_PATH] = {0};
		DWORD len = GetEnvironmentVariableW (L"ProgramData", local_dir, RTL_NUMBER_OF (local_dir) - 48);

		if (len == 0)
			len = GetTempPathW (RTL_NUMBER_OF (local_dir) - 48, local_dir);

		if (len > 0)
		{
			while (len > 0 && local_dir[len - 1] == L'\\')
				local_dir[--len] = UNICODE_NULL;

			wcscat_s (local_dir, RTL_NUMBER_OF (local_dir), L"\\simplewall");
			CreateDirectoryW (local_dir, NULL);
			wcscat_s (local_dir, RTL_NUMBER_OF (local_dir), L"\\runtime");
			CreateDirectoryW (local_dir, NULL);

			swprintf_s (dst_dll, RTL_NUMBER_OF (dst_dll), L"%s\\WinDivert.dll", local_dir);
			swprintf_s (dst_sys, RTL_NUMBER_OF (dst_sys), L"%s\\WinDivert64.sys", local_dir);

			_app_wg_stage_file_if_needed (src_dll, dst_dll);
			_app_wg_stage_file_if_needed (src_sys, dst_sys);

			wcscpy_s (load_dll, RTL_NUMBER_OF (load_dll), dst_dll);
		}
	}

	if (load_dll[0] == UNICODE_NULL)
		wcscpy_s (load_dll, RTL_NUMBER_OF (load_dll), src_dll);

	hmod = LoadLibraryExW (load_dll, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);

	if (!hmod)
		hmod = LoadLibraryW (L"WinDivert.dll");

	if (!hmod)
		return;

	wg_wd.Open = (PFN_WINDIVERT_OPEN)GetProcAddress (hmod, "WinDivertOpen");
	wg_wd.Recv = (PFN_WINDIVERT_RECV)GetProcAddress (hmod, "WinDivertRecv");
	wg_wd.Send = (PFN_WINDIVERT_SEND)GetProcAddress (hmod, "WinDivertSend");
	wg_wd.Shutdown = (PFN_WINDIVERT_SHUTDOWN)GetProcAddress (hmod, "WinDivertShutdown");
	wg_wd.Close = (PFN_WINDIVERT_CLOSE)GetProcAddress (hmod, "WinDivertClose");
	wg_wd.SetParam = (PFN_WINDIVERT_SETPARAM)GetProcAddress (hmod, "WinDivertSetParam");
	wg_wd.HelperCalcChecksums = (PFN_WINDIVERT_HELPER_CALC_CHECKSUMS)GetProcAddress (hmod, "WinDivertHelperCalcChecksums");

	if (!wg_wd.Open || !wg_wd.Recv || !wg_wd.Send || !wg_wd.Shutdown || !wg_wd.Close)
	{
		FreeLibrary (hmod);
		RtlZeroMemory (&wg_wd, sizeof (wg_wd));
		return;
	}

	wg_wd.hmodule = hmod;
	wg_wd.is_loaded = TRUE;
}

static BOOLEAN _app_wg_load_windivert ()
{
	if (wg_wd.is_loaded)
		return TRUE;

	_app_wg_preload_windivert ();
	return wg_wd.is_loaded;
}

BOOLEAN _app_wg_iswindivertavailable ()
{
	return _app_wg_load_windivert ();
}

//
// Base64 helpers for arbitrary UTF-8 config text (used for XML profile persistence)
//

_Ret_maybenull_
PR_STRING _app_wg_b64encode_string (
	_In_ PR_STRING text
)
{
	PR_BYTE utf8 = NULL;
	PR_STRING result = NULL;
	DWORD b64_len = 0;

	if (_r_obj_isstringempty (text))
		return NULL;

	if (!NT_SUCCESS (_r_str_utf16toutf8 (&text->sr, &utf8)) || !utf8)
		return NULL;

	if (CryptBinaryToStringW ((const BYTE *)utf8->buffer, (DWORD)utf8->length, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, NULL, &b64_len) && b64_len > 1)
	{
		result = _r_obj_createstring_ex (NULL, (SIZE_T)(b64_len - 1) * sizeof (WCHAR));

		if (!CryptBinaryToStringW ((const BYTE *)utf8->buffer, (DWORD)utf8->length, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, result->buffer, &b64_len))
			_r_obj_clearreference ((PVOID_PTR)&result);
	}

	_r_obj_dereference (utf8);

	return result;
}

_Ret_maybenull_
PR_STRING _app_wg_b64decode_string (
	_In_ PR_STRING b64_text
)
{
	PR_BYTE raw = NULL;
	PR_STRING result = NULL;
	DWORD raw_len = 0;

	if (_r_obj_isstringempty (b64_text))
		return NULL;

	if (!CryptStringToBinaryW (b64_text->buffer, (DWORD)_r_str_getlength2 (&b64_text->sr), CRYPT_STRING_BASE64, NULL, &raw_len, NULL, NULL) || raw_len == 0)
		return NULL;

	raw = _r_obj_createbyte_ex (NULL, raw_len);

	if (CryptStringToBinaryW (b64_text->buffer, (DWORD)_r_str_getlength2 (&b64_text->sr), CRYPT_STRING_BASE64, (BYTE *)raw->buffer, &raw_len, NULL, NULL))
	{
		raw->length = raw_len;

		if (!NT_SUCCESS (_r_str_utf8toutf16 (&raw->sr, &result)))
			result = NULL;
	}

	_r_obj_dereference (raw);

	return result;
}

//
// Dynamic DNS IP Cache for Domain-Based Routing Rules
//

static VOID _app_wg_dnscache_put (
	_In_ BOOLEAN is_ipv6,
	_In_ const uint8_t *ip,
	_In_ ULONG rule_hash,
	_In_ uint32_t ttl
)
{
	size_t ip_len = is_ipv6 ? 16u : 4u;
	uint64_t now_sec = _app_wg_monotonic_sec ();
	uint64_t exp_sec = now_sec + (ttl < 60u ? 60ULL : (ttl > 86400u ? 86400ULL : (uint64_t)ttl));
	ULONG h = 2166136261UL;

	for (size_t i = 0; i < ip_len; i++)
		h = (h ^ ip[i]) * 16777619UL;

	h ^= rule_hash;
	ULONG base = h & (WG_DNS_CACHE_SLOTS - 1);
	ULONG free_slot = base;
	uint64_t oldest_exp = UINT64_MAX;

	_r_queuedlock_acquireexclusive (&lock_wg_dnscache);

	for (ULONG probe = 0; probe < 16; probe++)
	{
		ULONG idx = (base + probe) & (WG_DNS_CACHE_SLOTS - 1);
		WG_DNS_CACHE_ENTRY *e = &wg_dns_cache[idx];

		if (e->in_use && e->is_ipv6 == is_ipv6 && e->rule_hash == rule_hash && memcmp (e->ip, ip, ip_len) == 0)
		{
			e->expire_sec = exp_sec;
			_r_queuedlock_releaseexclusive (&lock_wg_dnscache);
			return;
		}

		if (!e->in_use || e->expire_sec <= now_sec)
		{
			free_slot = idx;
			oldest_exp = 0;
			break;
		}

		if (e->expire_sec < oldest_exp)
		{
			oldest_exp = e->expire_sec;
			free_slot = idx;
		}
	}

	wg_dns_cache[free_slot].is_ipv6 = is_ipv6;
	memcpy (wg_dns_cache[free_slot].ip, ip, ip_len);
	wg_dns_cache[free_slot].rule_hash = rule_hash;
	wg_dns_cache[free_slot].expire_sec = exp_sec;
	wg_dns_cache[free_slot].in_use = TRUE;

	_r_queuedlock_releaseexclusive (&lock_wg_dnscache);
}

static BOOLEAN _app_wg_dnscache_matches (
	_In_ BOOLEAN is_ipv6,
	_In_ const uint8_t *ip,
	_In_ ULONG rule_hash,
	_In_ uint64_t now_sec
)
{
	size_t ip_len = is_ipv6 ? 16u : 4u;
	ULONG h = 2166136261UL;

	for (size_t i = 0; i < ip_len; i++)
		h = (h ^ ip[i]) * 16777619UL;

	h ^= rule_hash;
	ULONG base = h & (WG_DNS_CACHE_SLOTS - 1);
	BOOLEAN found = FALSE;

	_r_queuedlock_acquireshared (&lock_wg_dnscache);

	for (ULONG probe = 0; probe < 16; probe++)
	{
		ULONG idx = (base + probe) & (WG_DNS_CACHE_SLOTS - 1);
		WG_DNS_CACHE_ENTRY *e = &wg_dns_cache[idx];

		if (e->in_use && e->expire_sec > now_sec && e->is_ipv6 == is_ipv6 && e->rule_hash == rule_hash && memcmp (e->ip, ip, ip_len) == 0)
		{
			found = TRUE;
			break;
		}
	}

	_r_queuedlock_releaseshared (&lock_wg_dnscache);

	return found;
}

static VOID _app_wg_dns_ingest_udp_packet (
	_In_ const uint8_t *pkt,
	_In_ size_t pkt_len
)
{
	uint8_t ver, proto;
	size_t ip_hdr_len;
	uint16_t src_port;
	WG_DNS_PARSED dns;

	if (pkt_len < 40)
		return;

	ver = (pkt[0] >> 4) & 0x0Fu;

	if (ver == 4)
	{
		ip_hdr_len = (size_t)(pkt[0] & 0x0Fu) * 4u;
		if (ip_hdr_len < 20u || ip_hdr_len + 20u > pkt_len)
			return;
		proto = pkt[9];
	}
	else if (ver == 6)
	{
		if (pkt_len < 60u)
			return;
		ip_hdr_len = 40u;
		proto = pkt[6];
	}
	else
	{
		return;
	}

	if (proto != IPPROTO_UDP)
		return;

	src_port = (uint16_t)(((uint16_t)pkt[ip_hdr_len] << 8) | pkt[ip_hdr_len + 1]);

	if (src_port != 53u)
		return;

	if (!wg_dns_parse_response (pkt + ip_hdr_len + 8u, pkt_len - ip_hdr_len - 8u, &dns))
		return;

	_r_queuedlock_acquireshared (&lock_wg_rules);

	for (ULONG i = 0; i < wg_compiled_rule_count; i++)
	{
		PWG_COMPILED_RULE r = &wg_compiled_rules[i];

		if (r->domains_utf8 && wg_domain_match_list (r->domains_utf8->buffer, r->domains_utf8->length, dns.qname))
		{
			for (size_t a = 0; a < dns.answer_count; a++)
			{
				_app_wg_dnscache_put (dns.answers[a].is_ipv6 ? TRUE : FALSE, dns.answers[a].ip, r->rule_hash, dns.answers[a].ttl);
			}
		}
	}

	_r_queuedlock_releaseshared (&lock_wg_rules);
}

// Background resolver for non-wildcard domain entries in user rules
static NTSTATUS NTAPI _app_wg_resolve_rule_domains_thread (
	_In_ PVOID arglist
)
{
	typedef struct _DOMAIN_JOB
	{
		ULONG rule_hash;
		char host[256];
	} DOMAIN_JOB;

	DOMAIN_JOB *jobs = NULL;
	ULONG job_count = 0;
	ULONG job_cap = 0;

	UNREFERENCED_PARAMETER (arglist);

	_r_queuedlock_acquireshared (&lock_wg_rules);

	for (ULONG i = 0; i < wg_compiled_rule_count; i++)
	{
		PWG_COMPILED_RULE r = &wg_compiled_rules[i];

		if (!r->domains_utf8 || r->domains_utf8->length == 0)
			continue;

		const char *s = r->domains_utf8->buffer;
		size_t slen = r->domains_utf8->length;
		size_t pos = 0;

		while (pos < slen)
		{
			size_t end = pos;
			while (end < slen && s[end] != ';' && s[end] != ',')
				end++;

			const char *tok = s + pos;
			size_t tlen = end - pos;

			while (tlen > 0 && (*tok == ' ' || *tok == '\t' || *tok == '\r' || *tok == '\n'))
			{
				tok++;
				tlen--;
			}
			while (tlen > 0 && (tok[tlen - 1] == ' ' || tok[tlen - 1] == '\t' || tok[tlen - 1] == '\r' || tok[tlen - 1] == '\n'))
				tlen--;

			// Strip leading "*." or "." so base domain is also pre-resolved
			if (tlen >= 2 && tok[0] == '*' && tok[1] == '.')
			{
				tok += 2;
				tlen -= 2;
			}
			else if (tlen >= 1 && tok[0] == '.')
			{
				tok += 1;
				tlen -= 1;
			}

			if (tlen > 0 && tlen < 255)
			{
				if (job_count == job_cap)
				{
					job_cap = job_cap ? (job_cap * 2) : 16;
					jobs = (DOMAIN_JOB *)(jobs ? _r_mem_reallocate (jobs, sizeof (DOMAIN_JOB) * job_cap) : _r_mem_allocate (sizeof (DOMAIN_JOB) * job_cap));
				}

				jobs[job_count].rule_hash = r->rule_hash;
				memcpy (jobs[job_count].host, tok, tlen);
				jobs[job_count].host[tlen] = '\0';
				job_count++;
			}

			pos = (end < slen) ? (end + 1) : slen;
		}
	}

	_r_queuedlock_releaseshared (&lock_wg_rules);

	for (ULONG i = 0; i < job_count; i++)
	{
		struct addrinfo hints = {0};
		struct addrinfo *res = NULL;

		hints.ai_family = AF_UNSPEC;
		hints.ai_socktype = SOCK_STREAM;

		if (getaddrinfo (jobs[i].host, NULL, &hints, &res) == 0 && res)
		{
			for (struct addrinfo *p = res; p != NULL; p = p->ai_next)
			{
				if (p->ai_family == AF_INET)
				{
					struct sockaddr_in *sin = (struct sockaddr_in *)p->ai_addr;
					_app_wg_dnscache_put (FALSE, (const uint8_t *)&sin->sin_addr, jobs[i].rule_hash, 600u);
				}
				else if (p->ai_family == AF_INET6)
				{
					struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)p->ai_addr;
					_app_wg_dnscache_put (TRUE, (const uint8_t *)&sin6->sin6_addr, jobs[i].rule_hash, 600u);
				}
			}

			freeaddrinfo (res);
		}
	}

	SAFE_DELETE_MEMORY (jobs);

	return STATUS_SUCCESS;
}

static VOID _app_wg_free_compiled_rules_locked ()
{
	if (wg_compiled_rules)
	{
		for (ULONG i = 0; i < wg_compiled_rule_count; i++)
		{
			if (wg_compiled_rules[i].remote_utf8)
				_r_obj_dereference (wg_compiled_rules[i].remote_utf8);

			if (wg_compiled_rules[i].local_utf8)
				_r_obj_dereference (wg_compiled_rules[i].local_utf8);

			if (wg_compiled_rules[i].domains_utf8)
				_r_obj_dereference (wg_compiled_rules[i].domains_utf8);

			SAFE_DELETE_MEMORY (wg_compiled_rules[i].app_hashes);
		}

		SAFE_DELETE_MEMORY (wg_compiled_rules);
		wg_compiled_rule_count = 0;
	}
}

VOID _app_wg_rebuild_rules ()
{
	PWG_COMPILED_RULE new_rules = NULL;
	ULONG new_count = 0;
	ULONG capacity = 0;
	BOOLEAN has_domains = FALSE;

	if (!rules_list)
		return;

	// Two passes: pass 0 = app-scoped rules (higher specificity), pass 1 = global rules
	_r_queuedlock_acquireshared (&lock_rules);

	for (INT pass = 0; pass < 2; pass++)
	{
		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (rules_list); i++)
		{
			PITEM_RULE ptr_rule = (PITEM_RULE)_r_obj_getlistitem (rules_list, i);
			BOOLEAN is_app_scoped;

			if (!ptr_rule || ptr_rule->type != DATA_RULE_USER || !ptr_rule->is_enabled || ptr_rule->wg_mode == WG_APP_MODE_DEFAULT)
				continue;

			is_app_scoped = !_r_obj_isempty (ptr_rule->apps);

			if ((pass == 0 && !is_app_scoped) || (pass == 1 && is_app_scoped))
				continue;

			if (new_count == capacity)
			{
				capacity = capacity ? (capacity * 2) : 16;
				new_rules = (PWG_COMPILED_RULE)(new_rules ? _r_mem_reallocate (new_rules, sizeof (WG_COMPILED_RULE) * capacity) : _r_mem_allocate (sizeof (WG_COMPILED_RULE) * capacity));
			}

			PWG_COMPILED_RULE dst = &new_rules[new_count++];
			RtlZeroMemory (dst, sizeof (*dst));

			dst->rule_hash = ptr_rule->rule_hash;
			dst->protocol = ptr_rule->protocol;
			dst->af = ptr_rule->af;
			dst->wg_mode = ptr_rule->wg_mode;
			dst->wg_tunnel_hash = ptr_rule->wg_tunnel_hash;
			dst->is_app_scoped = is_app_scoped;

			if (!_r_obj_isstringempty (ptr_rule->rule_remote))
				_r_str_utf16toutf8 (&ptr_rule->rule_remote->sr, &dst->remote_utf8);

			if (!_r_obj_isstringempty (ptr_rule->rule_local))
				_r_str_utf16toutf8 (&ptr_rule->rule_local->sr, &dst->local_utf8);

			if (!_r_obj_isstringempty (ptr_rule->rule_domains))
			{
				_r_str_utf16toutf8 (&ptr_rule->rule_domains->sr, &dst->domains_utf8);
				has_domains = TRUE;
			}

			if (is_app_scoped)
			{
				ULONG_PTR enum_key = 0;
				ULONG app_h = 0;
				ULONG acount = 0;

				while (_r_obj_enumhashtable (ptr_rule->apps, NULL, &app_h, &enum_key))
					acount++;

				if (acount > 0)
				{
					dst->app_hashes = (PULONG)_r_mem_allocate (sizeof (ULONG) * acount);
					enum_key = 0;
					ULONG idx = 0;

					while (_r_obj_enumhashtable (ptr_rule->apps, NULL, &app_h, &enum_key) && idx < acount)
						dst->app_hashes[idx++] = app_h;

					dst->app_count = idx;
				}
			}
		}
	}

	_r_queuedlock_releaseshared (&lock_rules);

	_r_queuedlock_acquireexclusive (&lock_wg_rules);
	_app_wg_free_compiled_rules_locked ();
	wg_compiled_rules = new_rules;
	wg_compiled_rule_count = new_count;
	_r_queuedlock_releaseexclusive (&lock_wg_rules);

	if (has_domains)
	{
		R_ENVIRONMENT env;
		_r_sys_setenvironment (&env, THREAD_PRIORITY_BELOW_NORMAL, IoPriorityLow, MEMORY_PRIORITY_NORMAL);
		_r_sys_createthread (NULL, NtCurrentProcess (), &_app_wg_resolve_rule_domains_thread, NULL, &env, L"WgDomainResolve");
	}
}

//
// PID -> app_hash resolution (matches simplewall's apps_table hashes!)
//

static ULONG _app_wg_resolve_pid_hash (
	_In_ ULONG pid
)
{
	PTOKEN_APPCONTAINER_INFORMATION app_container = NULL;
	PR_STRING process_name = NULL;
	HANDLE hprocess, htoken;
	ULONG64 now_ms;
	ULONG slot, app_hash = 0;
	NTSTATUS status;

	if (pid == 0)
		return 0;

	if (pid == PROC_SYSTEM_PID)
		return config.ntoskrnl_hash;

	if (pid == wg_my_pid)
		return config.my_hash;

	now_ms = _r_sys_gettickcount64 ();
	slot = (pid * 2654435761UL) & (WG_PID_CACHE_SLOTS - 1);

	_r_queuedlock_acquireshared (&lock_wg_pidcache);

	if (wg_pid_cache[slot].pid == pid && (now_ms - wg_pid_cache[slot].timestamp_ms) < 5000ULL)
	{
		app_hash = wg_pid_cache[slot].app_hash;
		_r_queuedlock_releaseshared (&lock_wg_pidcache);
		return app_hash;
	}

	_r_queuedlock_releaseshared (&lock_wg_pidcache);

	status = _r_sys_openprocess (&hprocess, pid, PROCESS_QUERY_LIMITED_INFORMATION);

	if (NT_SUCCESS (status))
	{
		if (_r_sys_isprocessimmersive (hprocess))
		{
			status = NtOpenProcessTokenEx (hprocess, TOKEN_QUERY, 0, &htoken);

			if (NT_SUCCESS (status))
			{
				status = _r_sys_querytokeninformation ((PVOID_PTR)&app_container, htoken, TokenAppContainerSid);

				if (NT_SUCCESS (status))
				{
					_r_str_fromsid (&process_name, app_container->TokenAppContainer);
					_r_mem_free (app_container);
				}

				NtClose (htoken);
			}
		}

		if (!process_name)
		{
			status = _r_sys_queryprocessstring (&process_name, hprocess, ProcessImageFileNameWin32);

			if (status == STATUS_UNSUCCESSFUL)
				status = _r_sys_queryprocessstring (&process_name, hprocess, ProcessImageFileName);
		}

		NtClose (hprocess);
	}

	if (process_name)
	{
		app_hash = _r_str_gethash (&process_name->sr, TRUE);
		_r_obj_dereference (process_name);
	}

	_r_queuedlock_acquireexclusive (&lock_wg_pidcache);
	wg_pid_cache[slot].pid = pid;
	wg_pid_cache[slot].app_hash = app_hash;
	wg_pid_cache[slot].timestamp_ms = now_ms;
	_r_queuedlock_releaseexclusive (&lock_wg_pidcache);

	return app_hash;
}

//
// Flow table (WINDIVERT_LAYER_FLOW -> fast O(1) lookup by proto/af/local_port)
//

static ULONG _app_wg_flow_slot (
	_In_ UINT8 proto,
	_In_ BOOLEAN is_ipv6,
	_In_ UINT16 local_port
)
{
	ULONG key = ((ULONG)local_port << 9) ^ ((ULONG)proto << 1) ^ (is_ipv6 ? 1UL : 0UL);
	return (key * 2654435761UL) & (WG_FLOW_SLOTS - 1);
}

static VOID _app_wg_flow_put (
	_In_ UINT8 proto,
	_In_ BOOLEAN is_ipv6,
	_In_ UINT16 local_port,
	_In_ ULONG pid,
	_In_ ULONG app_hash
)
{
	ULONG base = _app_wg_flow_slot (proto, is_ipv6, local_port);
	ULONG64 now_ms = _r_sys_gettickcount64 ();
	ULONG oldest_slot = base;
	ULONG64 oldest_ms = UINT64_MAX;

	_r_queuedlock_acquireexclusive (&lock_wg_flows);

	for (ULONG probe = 0; probe < 8; probe++)
	{
		ULONG idx = (base + probe) & (WG_FLOW_SLOTS - 1);
		WG_FLOW_ENTRY *e = &wg_flow_table[idx];

		if (!e->in_use || (e->proto == proto && e->is_ipv6 == is_ipv6 && e->local_port == local_port))
		{
			e->proto = proto;
			e->is_ipv6 = is_ipv6;
			e->local_port = local_port;
			e->pid = pid;
			e->app_hash = app_hash;
			e->last_seen_ms = now_ms;
			e->in_use = TRUE;
			_r_queuedlock_releaseexclusive (&lock_wg_flows);
			return;
		}

		if (e->last_seen_ms < oldest_ms)
		{
			oldest_ms = e->last_seen_ms;
			oldest_slot = idx;
		}
	}

	wg_flow_table[oldest_slot].proto = proto;
	wg_flow_table[oldest_slot].is_ipv6 = is_ipv6;
	wg_flow_table[oldest_slot].local_port = local_port;
	wg_flow_table[oldest_slot].pid = pid;
	wg_flow_table[oldest_slot].app_hash = app_hash;
	wg_flow_table[oldest_slot].last_seen_ms = now_ms;
	wg_flow_table[oldest_slot].in_use = TRUE;

	_r_queuedlock_releaseexclusive (&lock_wg_flows);
}

static VOID _app_wg_flow_remove (
	_In_ UINT8 proto,
	_In_ BOOLEAN is_ipv6,
	_In_ UINT16 local_port,
	_In_ ULONG pid
)
{
	ULONG base = _app_wg_flow_slot (proto, is_ipv6, local_port);

	_r_queuedlock_acquireexclusive (&lock_wg_flows);

	for (ULONG probe = 0; probe < 8; probe++)
	{
		ULONG idx = (base + probe) & (WG_FLOW_SLOTS - 1);
		WG_FLOW_ENTRY *e = &wg_flow_table[idx];

		if (e->in_use && e->proto == proto && e->is_ipv6 == is_ipv6 && e->local_port == local_port && e->pid == pid)
		{
			e->in_use = FALSE;
			break;
		}
	}

	_r_queuedlock_releaseexclusive (&lock_wg_flows);
}

static ULONG _app_wg_lookup_pid_iphlp (
	_In_ UINT8 proto,
	_In_ BOOLEAN is_ipv6,
	_In_ UINT16 local_port
)
{
	PVOID buf = NULL;
	ULONG size = 0;
	ULONG af = is_ipv6 ? AF_INET6 : AF_INET;
	ULONG pid = 0;

	if (proto == IPPROTO_TCP)
	{
		if (GetExtendedTcpTable (NULL, &size, FALSE, af, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER && size > 0)
		{
			buf = _r_mem_allocate (size);

			if (GetExtendedTcpTable (buf, &size, FALSE, af, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR)
			{
				if (!is_ipv6)
				{
					PMIB_TCPTABLE_OWNER_PID tbl = (PMIB_TCPTABLE_OWNER_PID)buf;

					for (ULONG i = 0; i < tbl->dwNumEntries; i++)
					{
						if (_r_byteswap_ushort ((USHORT)tbl->table[i].dwLocalPort) == local_port)
						{
							pid = tbl->table[i].dwOwningPid;
							break;
						}
					}
				}
				else
				{
					PMIB_TCP6TABLE_OWNER_PID tbl = (PMIB_TCP6TABLE_OWNER_PID)buf;

					for (ULONG i = 0; i < tbl->dwNumEntries; i++)
					{
						if (_r_byteswap_ushort ((USHORT)tbl->table[i].dwLocalPort) == local_port)
						{
							pid = tbl->table[i].dwOwningPid;
							break;
						}
					}
				}
			}

			_r_mem_free (buf);
		}
	}
	else if (proto == IPPROTO_UDP)
	{
		if (GetExtendedUdpTable (NULL, &size, FALSE, af, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER && size > 0)
		{
			buf = _r_mem_allocate (size);

			if (GetExtendedUdpTable (buf, &size, FALSE, af, UDP_TABLE_OWNER_PID, 0) == NO_ERROR)
			{
				if (!is_ipv6)
				{
					PMIB_UDPTABLE_OWNER_PID tbl = (PMIB_UDPTABLE_OWNER_PID)buf;

					for (ULONG i = 0; i < tbl->dwNumEntries; i++)
					{
						if (_r_byteswap_ushort ((USHORT)tbl->table[i].dwLocalPort) == local_port)
						{
							pid = tbl->table[i].dwOwningPid;
							break;
						}
					}
				}
				else
				{
					PMIB_UDP6TABLE_OWNER_PID tbl = (PMIB_UDP6TABLE_OWNER_PID)buf;

					for (ULONG i = 0; i < tbl->dwNumEntries; i++)
					{
						if (_r_byteswap_ushort ((USHORT)tbl->table[i].dwLocalPort) == local_port)
						{
							pid = tbl->table[i].dwOwningPid;
							break;
						}
					}
				}
			}

			_r_mem_free (buf);
		}
	}

	return pid;
}

static BOOLEAN _app_wg_flow_lookup (
	_In_ UINT8 proto,
	_In_ BOOLEAN is_ipv6,
	_In_ UINT16 local_port,
	_Out_ PULONG out_pid,
	_Out_ PULONG out_app_hash
)
{
	ULONG base = _app_wg_flow_slot (proto, is_ipv6, local_port);

	*out_pid = 0;
	*out_app_hash = 0;

	_r_queuedlock_acquireshared (&lock_wg_flows);

	for (ULONG probe = 0; probe < 8; probe++)
	{
		ULONG idx = (base + probe) & (WG_FLOW_SLOTS - 1);
		WG_FLOW_ENTRY *e = &wg_flow_table[idx];

		if (e->in_use && e->proto == proto && e->is_ipv6 == is_ipv6 && e->local_port == local_port)
		{
			*out_pid = e->pid;
			*out_app_hash = e->app_hash;
			_r_queuedlock_releaseshared (&lock_wg_flows);
			return TRUE;
		}
	}

	_r_queuedlock_releaseshared (&lock_wg_flows);

	if (proto == IPPROTO_TCP || proto == IPPROTO_UDP)
	{
		ULONG pid = _app_wg_lookup_pid_iphlp (proto, is_ipv6, local_port);

		if (pid != 0)
		{
			ULONG hash = _app_wg_resolve_pid_hash (pid);
			_app_wg_flow_put (proto, is_ipv6, local_port, pid, hash);
			*out_pid = pid;
			*out_app_hash = hash;
			return TRUE;
		}
	}

	return FALSE;
}

//
// Generic NAT table helpers (used by WireGuard tunnels, Tailscale adapter steering, and Bypass steering)
//

static PWG_NAT_ENTRY _app_wg_nat_find_or_alloc_tbl (
	_Inout_ PWG_NAT_ENTRY nat_table,
	_Inout_ uint16_t *next_port,
	_In_ UINT8 proto,
	_In_ BOOLEAN is_ipv6,
	_In_ const uint8_t *orig_local_ip,
	_In_ uint16_t orig_local_port,
	_In_ const uint8_t *remote_ip,
	_In_ uint16_t remote_port,
	_In_ uint32_t if_idx,
	_In_ uint32_t sub_if_idx,
	_In_ uint64_t now_sec
)
{
	size_t ip_len = is_ipv6 ? 16u : 4u;
	PWG_NAT_ENTRY free_slot = NULL;
	PWG_NAT_ENTRY oldest_slot = NULL;
	uint64_t oldest_sec = UINT64_MAX;

	if (!nat_table)
		return NULL;

	for (size_t i = 0; i < WG_NAT_SLOTS; i++)
	{
		PWG_NAT_ENTRY e = &nat_table[i];

		if (e->in_use)
		{
			if (e->proto == proto &&
				e->is_ipv6 == is_ipv6 &&
				e->orig_local_port == orig_local_port &&
				e->remote_port == remote_port &&
				memcmp (e->orig_local_ip, orig_local_ip, ip_len) == 0 &&
				memcmp (e->remote_ip, remote_ip, ip_len) == 0)
			{
				e->last_used_sec = now_sec;
				e->if_idx = if_idx;
				e->sub_if_idx = sub_if_idx;
				return e;
			}

			if (now_sec >= e->last_used_sec && (now_sec - e->last_used_sec) > 300ULL)
			{
				e->in_use = FALSE;

				if (!free_slot)
					free_slot = e;
			}
			else if (e->last_used_sec < oldest_sec)
			{
				oldest_sec = e->last_used_sec;
				oldest_slot = e;
			}
		}
		else if (!free_slot)
		{
			free_slot = e;
		}
	}

	PWG_NAT_ENTRY target = free_slot ? free_slot : oldest_slot;

	if (!target)
		return NULL;

	uint16_t mapped = *next_port;

	if (mapped < 40000u || mapped > 64999u)
		mapped = 40000u;

	*next_port = (mapped >= 64999u) ? 40000u : (uint16_t)(mapped + 1u);

	RtlZeroMemory (target, sizeof (*target));
	memcpy (target->orig_local_ip, orig_local_ip, ip_len);
	memcpy (target->remote_ip, remote_ip, ip_len);
	target->orig_local_port = orig_local_port;
	target->mapped_port = mapped;
	target->remote_port = remote_port;
	target->if_idx = if_idx;
	target->sub_if_idx = sub_if_idx;
	target->proto = proto;
	target->is_ipv6 = is_ipv6;
	target->last_used_sec = now_sec;
	target->in_use = TRUE;

	return target;
}

static PWG_NAT_ENTRY _app_wg_nat_find_inbound_tbl (
	_Inout_ PWG_NAT_ENTRY nat_table,
	_In_ UINT8 proto,
	_In_ BOOLEAN is_ipv6,
	_In_ uint16_t mapped_port,
	_In_ uint64_t now_sec
)
{
	if (!nat_table)
		return NULL;

	for (size_t i = 0; i < WG_NAT_SLOTS; i++)
	{
		PWG_NAT_ENTRY e = &nat_table[i];

		if (e->in_use && e->proto == proto && e->is_ipv6 == is_ipv6 && e->mapped_port == mapped_port)
		{
			e->last_used_sec = now_sec;
			return e;
		}
	}

	return NULL;
}

//
// Tunnel object management
//

static VOID _app_wg_clear_tx_queue_locked (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel
)
{
	for (size_t i = 0; i < ptr_tunnel->tx_queue_count; i++)
	{
		SAFE_DELETE_MEMORY (ptr_tunnel->tx_queue[i].data);
		ptr_tunnel->tx_queue[i].len = 0;
	}

	ptr_tunnel->tx_queue_count = 0;
}

static VOID NTAPI _app_wg_dereferencetunnel (
	_In_ PVOID entry
)
{
	PITEM_WG_TUNNEL ptr_tunnel = (PITEM_WG_TUNNEL)entry;

	if (ptr_tunnel->kind == TUNNEL_KIND_WIREGUARD)
		_app_wg_stop_tunnel (ptr_tunnel);

	wg_session_destroy (&ptr_tunnel->session);
	wg_memzero (&ptr_tunnel->parsed, sizeof (ptr_tunnel->parsed));

	_app_wg_clear_tx_queue_locked (ptr_tunnel);

	SAFE_DELETE_MEMORY (ptr_tunnel->nat_table);

	if (ptr_tunnel->name)
		_r_obj_dereference (ptr_tunnel->name);

	if (ptr_tunnel->config_text)
		_r_obj_dereference (ptr_tunnel->config_text);

	if (ptr_tunnel->endpoint_str)
		_r_obj_dereference (ptr_tunnel->endpoint_str);

	if (ptr_tunnel->address_str)
		_r_obj_dereference (ptr_tunnel->address_str);

	if (ptr_tunnel->error_str)
		_r_obj_dereference (ptr_tunnel->error_str);

	if (ptr_tunnel->ts_exit_node_ip)
		_r_obj_dereference (ptr_tunnel->ts_exit_node_ip);
}

static VOID _app_wg_format_parsed_strings (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel
)
{
	WCHAR buf[0x120];
	WCHAR host_w[WG_MAX_HOST_LEN];
	R_STRINGBUILDER sb;

	MultiByteToWideChar (CP_UTF8, 0, ptr_tunnel->parsed.endpoint_host, -1, host_w, WG_MAX_HOST_LEN);

	if (wcschr (host_w, L':') != NULL)
		_r_str_printf (buf, RTL_NUMBER_OF (buf), L"[%s]:%u", host_w, (UINT)ptr_tunnel->parsed.endpoint_port);
	else
		_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s:%u", host_w, (UINT)ptr_tunnel->parsed.endpoint_port);

	_r_obj_movereference ((PVOID_PTR)&ptr_tunnel->endpoint_str, _r_obj_createstring (buf));

	_r_obj_initializestringbuilder (&sb, 0x40);

	if (ptr_tunnel->parsed.has_ipv4)
	{
		_r_str_printf (
			buf,
			RTL_NUMBER_OF (buf),
			L"%u.%u.%u.%u/%u",
			ptr_tunnel->parsed.ipv4_addr[0],
			ptr_tunnel->parsed.ipv4_addr[1],
			ptr_tunnel->parsed.ipv4_addr[2],
			ptr_tunnel->parsed.ipv4_addr[3],
			(UINT)ptr_tunnel->parsed.ipv4_prefix
		);
		_r_obj_appendstringbuilder (&sb, buf);
	}

	if (ptr_tunnel->parsed.has_ipv6)
	{
		WCHAR v6buf[64] = {0};

		if (ptr_tunnel->parsed.has_ipv4)
			_r_obj_appendstringbuilder (&sb, L", ");

		if (InetNtopW (AF_INET6, ptr_tunnel->parsed.ipv6_addr, v6buf, RTL_NUMBER_OF (v6buf)))
		{
			_r_str_printf (buf, RTL_NUMBER_OF (buf), L"%s/%u", v6buf, (UINT)ptr_tunnel->parsed.ipv6_prefix);
			_r_obj_appendstringbuilder (&sb, buf);
		}
	}

	_r_obj_movereference ((PVOID_PTR)&ptr_tunnel->address_str, _r_obj_finalstringbuilder (&sb));
}

static BOOLEAN _app_wg_parse_wide_config (
	_In_ PR_STRING config_text,
	_Out_ PWG_PARSED_CONFIG out_cfg,
	_Out_opt_ PR_STRING_PTR out_error
)
{
	PR_BYTE utf8 = NULL;
	char err_a[256] = {0};
	BOOLEAN ok;

	if (out_error)
		*out_error = NULL;

	if (_r_obj_isstringempty (config_text))
	{
		if (out_error)
			*out_error = _r_obj_createstring (L"Configuration is empty.");
		return FALSE;
	}

	if (!NT_SUCCESS (_r_str_utf16toutf8 (&config_text->sr, &utf8)) || !utf8)
	{
		if (out_error)
			*out_error = _r_obj_createstring (L"Failed to encode configuration as UTF-8.");
		return FALSE;
	}

	ok = wg_config_parse ((const char *)utf8->buffer, utf8->length, out_cfg, err_a, sizeof (err_a));

	_r_obj_dereference (utf8);

	if (!ok && out_error)
	{
		WCHAR err_w[256] = {0};
		MultiByteToWideChar (CP_UTF8, 0, err_a, -1, err_w, RTL_NUMBER_OF (err_w));
		*out_error = _r_obj_createstring (err_w[0] ? err_w : L"Invalid WireGuard configuration.");
	}

	return ok;
}

//
// WireGuard tunnel transport send & worker thread
//

static VOID _app_wg_send_udp_raw_locked (
	_In_ PITEM_WG_TUNNEL ptr_tunnel,
	_In_ const uint8_t *buf,
	_In_ size_t len
)
{
	if (ptr_tunnel->udp_socket == INVALID_SOCKET || !ptr_tunnel->endpoint_resolved)
		return;

	int sent = sendto (
		ptr_tunnel->udp_socket,
		(const char *)buf,
		(int)len,
		0,
		(const struct sockaddr *)&ptr_tunnel->endpoint_addr,
		ptr_tunnel->endpoint_addr_len
	);

	if (sent > 0)
		_InterlockedExchangeAdd64 (&ptr_tunnel->tx_bytes, (LONG64)sent);
}

static VOID _app_wg_send_handshake_init_locked (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel,
	_In_ uint64_t now_sec
)
{
	uint8_t init_msg[WG_HANDSHAKE_INIT_LEN];

	if (!wg_session_needs_handshake (&ptr_tunnel->session, now_sec))
		return;

	if (wg_session_create_initiation (&ptr_tunnel->session, init_msg, now_sec))
		_app_wg_send_udp_raw_locked (ptr_tunnel, init_msg, sizeof (init_msg));
}

static VOID _app_wg_tunnel_send_ip (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel,
	_In_ const uint8_t *ip_pkt,
	_In_ size_t ip_len,
	_Out_writes_bytes_(wire_cap) uint8_t *wire_buf,
	_In_ size_t wire_cap
)
{
	uint64_t now_sec = _app_wg_monotonic_sec ();

	if (!wire_buf || wire_cap < ip_len + WG_TRANSPORT_OVERHEAD + 32u)
		return;

	_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);

	if (!ptr_tunnel->is_running || ptr_tunnel->udp_socket == INVALID_SOCKET)
	{
		_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
		return;
	}

	if (wg_session_is_established (&ptr_tunnel->session, now_sec))
	{
		size_t wire_len = wg_session_encrypt_transport (&ptr_tunnel->session, wire_buf, wire_cap, ip_pkt, ip_len, now_sec);

		if (wire_len > 0)
			_app_wg_send_udp_raw_locked (ptr_tunnel, wire_buf, wire_len);

		if (wg_session_needs_handshake (&ptr_tunnel->session, now_sec))
			_app_wg_send_handshake_init_locked (ptr_tunnel, now_sec);
	}
	else
	{
		if (ptr_tunnel->tx_queue_count < WG_TX_QUEUE_MAX)
		{
			uint8_t *copy = (uint8_t *)_r_mem_allocate (ip_len);
			memcpy (copy, ip_pkt, ip_len);
			ptr_tunnel->tx_queue[ptr_tunnel->tx_queue_count].data = copy;
			ptr_tunnel->tx_queue[ptr_tunnel->tx_queue_count].len = ip_len;
			ptr_tunnel->tx_queue_count++;
		}

		_app_wg_send_handshake_init_locked (ptr_tunnel, now_sec);
	}

	_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
}

static VOID _app_wg_flush_tx_queue_locked (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel,
	_In_ uint64_t now_sec
)
{
	if (!wg_session_is_established (&ptr_tunnel->session, now_sec))
		return;

	for (size_t i = 0; i < ptr_tunnel->tx_queue_count; i++)
	{
		uint8_t *pkt = ptr_tunnel->tx_queue[i].data;
		size_t len = ptr_tunnel->tx_queue[i].len;

		if (pkt && len > 0)
		{
			size_t wire_cap = len + WG_TRANSPORT_OVERHEAD + 32u;
			uint8_t *wire = (uint8_t *)_r_mem_allocate (wire_cap);
			size_t wire_len = wg_session_encrypt_transport (&ptr_tunnel->session, wire, wire_cap, pkt, len, now_sec);

			if (wire_len > 0)
				_app_wg_send_udp_raw_locked (ptr_tunnel, wire, wire_len);

			_r_mem_free (wire);
		}

		SAFE_DELETE_MEMORY (ptr_tunnel->tx_queue[i].data);
		ptr_tunnel->tx_queue[i].len = 0;
	}

	ptr_tunnel->tx_queue_count = 0;
}

static BOOLEAN _app_wg_resolve_endpoint (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel
)
{
	struct addrinfo hints = {0};
	struct addrinfo *res = NULL;
	char port_str[16];
	int rc;

	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_protocol = IPPROTO_UDP;

	_snprintf_s (port_str, sizeof (port_str), _TRUNCATE, "%u", (UINT)ptr_tunnel->parsed.endpoint_port);

	rc = getaddrinfo (ptr_tunnel->parsed.endpoint_host, port_str, &hints, &res);

	if (rc != 0 || !res)
		return FALSE;

	_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);

	RtlZeroMemory (&ptr_tunnel->endpoint_addr, sizeof (ptr_tunnel->endpoint_addr));
	memcpy (&ptr_tunnel->endpoint_addr, res->ai_addr, res->ai_addrlen);
	ptr_tunnel->endpoint_addr_len = (INT)res->ai_addrlen;
	ptr_tunnel->endpoint_resolved = TRUE;

	_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);

	freeaddrinfo (res);

	return TRUE;
}

static VOID _app_wg_inject_inbound_packet (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel,
	_Inout_ uint8_t *plain,
	_In_ size_t plain_len,
	_In_ uint64_t now_sec
)
{
	uint8_t ver, proto;
	size_t ip_hdr_len;
	uint16_t dst_port = 0;
	BOOLEAN is_ipv6;
	WG_NAT_ENTRY nat_copy;
	BOOLEAN found = FALSE;
	WINDIVERT_ADDRESS in_addr;

	if (plain_len < 20 || !wg_wd.is_loaded || wg_hnetwork == INVALID_HANDLE_VALUE)
		return;

	// Feed DNS responses returning inside WireGuard tunnels into the domain routing cache too!
	_app_wg_dns_ingest_udp_packet (plain, plain_len);

	ver = (plain[0] >> 4) & 0x0Fu;

	if (ver == 4)
	{
		is_ipv6 = FALSE;
		ip_hdr_len = (size_t)(plain[0] & 0x0Fu) * 4u;

		if (ip_hdr_len < 20u || ip_hdr_len > plain_len)
			return;

		proto = plain[9];
	}
	else if (ver == 6)
	{
		if (plain_len < 40u)
			return;

		is_ipv6 = TRUE;
		ip_hdr_len = 40u;
		proto = plain[6];
	}
	else
	{
		return;
	}

	if ((proto == IPPROTO_TCP && plain_len >= ip_hdr_len + 20u) || (proto == IPPROTO_UDP && plain_len >= ip_hdr_len + 8u))
	{
		dst_port = (uint16_t)(((uint16_t)plain[ip_hdr_len + 2] << 8) | (uint16_t)plain[ip_hdr_len + 3]);
	}
	else if ((proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6) && plain_len >= ip_hdr_len + 8u)
	{
		dst_port = (uint16_t)(((uint16_t)plain[ip_hdr_len + 4] << 8) | (uint16_t)plain[ip_hdr_len + 5]);
	}
	else
	{
		return;
	}

	_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);

	PWG_NAT_ENTRY nat = _app_wg_nat_find_inbound_tbl (ptr_tunnel->nat_table, proto, is_ipv6, dst_port, now_sec);

	if (nat)
	{
		nat_copy = *nat;
		found = TRUE;
	}

	_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);

	if (!found)
		return;

	if (!wg_nat_rewrite_inbound (
		plain,
		plain_len,
		nat_copy.orig_local_ip,
		nat_copy.orig_local_port,
		nat_copy.is_dns_rewritten ? nat_copy.dns_orig_ip : NULL,
		ptr_tunnel->parsed.mtu))
	{
		return;
	}

	RtlZeroMemory (&in_addr, sizeof (in_addr));
	in_addr.Layer = WINDIVERT_LAYER_NETWORK;
	in_addr.Event = WINDIVERT_EVENT_NETWORK_PACKET;
	in_addr.Outbound = 0;
	in_addr.Loopback = 0;
	in_addr.Impostor = 0;
	in_addr.IPv6 = is_ipv6 ? 1u : 0u;
	in_addr.IPChecksum = 1u;
	in_addr.TCPChecksum = 1u;
	in_addr.UDPChecksum = 1u;
	in_addr.Network.IfIdx = nat_copy.if_idx;
	in_addr.Network.SubIfIdx = nat_copy.sub_if_idx;

	wg_wd.Send (wg_hnetwork, plain, (UINT)plain_len, NULL, &in_addr);
}

static NTSTATUS NTAPI _app_wg_tunnel_worker (
	_In_ PVOID arglist
)
{
	PITEM_WG_TUNNEL ptr_tunnel = (PITEM_WG_TUNNEL)arglist;
	uint8_t *recv_buf = NULL;
	uint8_t *plain_buf = NULL;
	SOCKET sock = INVALID_SOCKET;
	SOCKADDR_STORAGE bind_addr = {0};
	INT bind_len = 0;
	uint64_t last_resolve_try = 0;
	TS_ADAPTER_INFO ad = {0};

	recv_buf = (uint8_t *)_r_mem_allocate (WG_MAX_PACKET_SIZE);
	plain_buf = (uint8_t *)_r_mem_allocate (WG_MAX_PACKET_SIZE);

	_InterlockedExchange (&ptr_tunnel->state, WG_STATE_CONNECTING);

	while (WaitForSingleObject (ptr_tunnel->hstop_event, 0) == WAIT_TIMEOUT)
	{
		if (_app_wg_resolve_endpoint (ptr_tunnel))
			break;

		_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
		_r_obj_movereference ((PVOID_PTR)&ptr_tunnel->error_str, _r_obj_createstring (L"DNS resolution failed"));
		_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
		_InterlockedExchange (&ptr_tunnel->state, WG_STATE_ERROR);

		if (WaitForSingleObject (ptr_tunnel->hstop_event, 3000) != WAIT_TIMEOUT)
			goto CleanupExit;
	}

	sock = socket (ptr_tunnel->endpoint_addr.ss_family, SOCK_DGRAM, IPPROTO_UDP);

	if (sock == INVALID_SOCKET)
	{
		_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
		_r_obj_movereference ((PVOID_PTR)&ptr_tunnel->error_str, _r_obj_createstring (L"Failed to create UDP socket"));
		_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
		_InterlockedExchange (&ptr_tunnel->state, WG_STATE_ERROR);
		goto CleanupExit;
	}

	{
		int sockbuf = 4 * 1024 * 1024;
		DWORD rcv_to = 250;
		setsockopt (sock, SOL_SOCKET, SO_RCVBUF, (const char *)&sockbuf, (int)sizeof (sockbuf));
		setsockopt (sock, SOL_SOCKET, SO_SNDBUF, (const char *)&sockbuf, (int)sizeof (sockbuf));
		setsockopt (sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rcv_to, (int)sizeof (rcv_to));
	}

	// Pin WireGuard's outer UDP socket to physical NIC when known so it never double-tunnels through Tailscale!
	if (_app_ts_get_adapter_info (&ad) && ad.has_phys_adapter)
	{
		if (ptr_tunnel->endpoint_addr.ss_family == AF_INET)
		{
			DWORD if_idx_net = htonl (ad.phys_if_idx);
			setsockopt (sock, IPPROTO_IP, IP_UNICAST_IF, (const char *)&if_idx_net, sizeof (if_idx_net));
		}
		else if (ptr_tunnel->endpoint_addr.ss_family == AF_INET6)
		{
			DWORD if_idx_host = ad.phys_if_idx;
			setsockopt (sock, IPPROTO_IPV6, IPV6_UNICAST_IF, (const char *)&if_idx_host, sizeof (if_idx_host));
		}
	}

	if (ptr_tunnel->endpoint_addr.ss_family == AF_INET)
	{
		struct sockaddr_in *sin = (struct sockaddr_in *)&bind_addr;
		sin->sin_family = AF_INET;
		sin->sin_addr.s_addr = INADDR_ANY;
		sin->sin_port = htons (ptr_tunnel->parsed.listen_port);
		bind_len = sizeof (struct sockaddr_in);
	}
	else
	{
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&bind_addr;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_addr = in6addr_any;
		sin6->sin6_port = htons (ptr_tunnel->parsed.listen_port);
		bind_len = sizeof (struct sockaddr_in6);
	}

	if (bind (sock, (const struct sockaddr *)&bind_addr, bind_len) == SOCKET_ERROR)
	{
		_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
		_r_obj_movereference ((PVOID_PTR)&ptr_tunnel->error_str, _r_obj_createstring (L"Failed to bind UDP socket"));
		_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
		_InterlockedExchange (&ptr_tunnel->state, WG_STATE_ERROR);
		goto CleanupExit;
	}

	{
		SOCKADDR_STORAGE bound = {0};
		INT bound_len = sizeof (bound);
		uint16_t local_port = 0;

		if (getsockname (sock, (struct sockaddr *)&bound, &bound_len) == 0)
		{
			if (bound.ss_family == AF_INET)
				local_port = ntohs (((struct sockaddr_in *)&bound)->sin_port);
			else if (bound.ss_family == AF_INET6)
				local_port = ntohs (((struct sockaddr_in6 *)&bound)->sin6_port);
		}

		_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
		ptr_tunnel->udp_socket = sock;
		ptr_tunnel->local_udp_port = local_port;
		_r_obj_clearreference ((PVOID_PTR)&ptr_tunnel->error_str);

		_app_wg_send_handshake_init_locked (ptr_tunnel, _app_wg_monotonic_sec ());
		_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
	}

	if (_wfp_isfiltersinstalled ())
		_wfp_createglobalfilters (_wfp_getenginehandle (), DBG_ARG, FALSE);

	ULONG64 last_timer_ms = _r_sys_gettickcount64 ();

	while (WaitForSingleObject (ptr_tunnel->hstop_event, 0) == WAIT_TIMEOUT)
	{
		SOCKADDR_STORAGE from_addr;
		INT from_len = sizeof (from_addr);
		int n = recvfrom (sock, (char *)recv_buf, (int)WG_MAX_PACKET_SIZE, 0, (struct sockaddr *)&from_addr, &from_len);

		if (n > 0)
		{
			uint64_t now_sec = _app_wg_monotonic_sec ();
			uint8_t msg_type = recv_buf[0];

			_InterlockedExchangeAdd64 (&ptr_tunnel->rx_bytes, (LONG64)n);

			if (msg_type == WG_MSG_TRANSPORT_DATA && n >= (int)WG_TRANSPORT_OVERHEAD)
			{
				size_t plain_len = 0;
				bool decrypted = false;

				_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
				decrypted = wg_session_decrypt_transport (&ptr_tunnel->session, plain_buf, WG_MAX_PACKET_SIZE, &plain_len, recv_buf, (size_t)n, now_sec);
				_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);

				if (decrypted && plain_len > 0)
					_app_wg_inject_inbound_packet (ptr_tunnel, plain_buf, plain_len, now_sec);
			}
			else if (msg_type == WG_MSG_HANDSHAKE_RESP && n == (int)WG_HANDSHAKE_RESP_LEN)
			{
				_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);

				if (wg_session_consume_response (&ptr_tunnel->session, recv_buf, now_sec))
				{
					_InterlockedExchange (&ptr_tunnel->state, WG_STATE_CONNECTED);
					_InterlockedExchange64 (&ptr_tunnel->last_handshake_unix, _r_unixtime_now ());
					_r_obj_clearreference ((PVOID_PTR)&ptr_tunnel->error_str);

					_app_wg_flush_tx_queue_locked (ptr_tunnel, now_sec);
				}

				_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
			}
			else if (msg_type == WG_MSG_COOKIE_REPLY && n == (int)WG_COOKIE_REPLY_LEN)
			{
				_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
				wg_session_consume_cookie (&ptr_tunnel->session, recv_buf, now_sec);
				_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
			}
		}

		ULONG64 cur_ms = _r_sys_gettickcount64 ();
		if (cur_ms - last_timer_ms >= 250ULL)
		{
			last_timer_ms = cur_ms;
			uint64_t now_sec = cur_ms / 1000ULL;
			BOOLEAN need_re_resolve = FALSE;

			_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);

			if (!wg_session_is_established (&ptr_tunnel->session, now_sec))
			{
				if (_InterlockedCompareExchange (&ptr_tunnel->state, WG_STATE_CONNECTING, WG_STATE_CONNECTED) == WG_STATE_CONNECTED)
					_app_wg_clear_tx_queue_locked (ptr_tunnel);

				if (wg_session_needs_handshake (&ptr_tunnel->session, now_sec))
				{
					_app_wg_send_handshake_init_locked (ptr_tunnel, now_sec);

					if (now_sec >= last_resolve_try + 30ULL)
					{
						last_resolve_try = now_sec;
						need_re_resolve = TRUE;
					}
				}
			}
			else
			{
				if (wg_session_needs_handshake (&ptr_tunnel->session, now_sec))
					_app_wg_send_handshake_init_locked (ptr_tunnel, now_sec);

				if (ptr_tunnel->parsed.persistent_keepalive > 0 &&
					now_sec >= ptr_tunnel->session.last_tx_sec &&
					(now_sec - ptr_tunnel->session.last_tx_sec) >= (uint64_t)ptr_tunnel->parsed.persistent_keepalive)
				{
					uint8_t ka_buf[WG_TRANSPORT_OVERHEAD];
					size_t ka_len = wg_session_encrypt_transport (&ptr_tunnel->session, ka_buf, sizeof (ka_buf), NULL, 0, now_sec);

					if (ka_len > 0)
						_app_wg_send_udp_raw_locked (ptr_tunnel, ka_buf, ka_len);
				}
				else if (ptr_tunnel->session.last_rx_sec > ptr_tunnel->session.last_tx_sec &&
					now_sec >= ptr_tunnel->session.last_rx_sec &&
					(now_sec - ptr_tunnel->session.last_rx_sec) >= WG_KEEPALIVE_TIMEOUT)
				{
					uint8_t ka_buf[WG_TRANSPORT_OVERHEAD];
					size_t ka_len = wg_session_encrypt_transport (&ptr_tunnel->session, ka_buf, sizeof (ka_buf), NULL, 0, now_sec);

					if (ka_len > 0)
						_app_wg_send_udp_raw_locked (ptr_tunnel, ka_buf, ka_len);
				}
			}

			_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);

			if (need_re_resolve)
				_app_wg_resolve_endpoint (ptr_tunnel);
		}
	}

CleanupExit:

	_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);

	if (ptr_tunnel->udp_socket != INVALID_SOCKET)
	{
		closesocket (ptr_tunnel->udp_socket);
		ptr_tunnel->udp_socket = INVALID_SOCKET;
	}
	else if (sock != INVALID_SOCKET)
	{
		closesocket (sock);
	}

	ptr_tunnel->local_udp_port = 0;
	ptr_tunnel->is_running = FALSE;
	_app_wg_clear_tx_queue_locked (ptr_tunnel);

	if (!ptr_tunnel->is_enabled)
		_InterlockedExchange (&ptr_tunnel->state, WG_STATE_DISABLED);

	_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);

	SAFE_DELETE_MEMORY (recv_buf);
	SAFE_DELETE_MEMORY (plain_buf);

	_r_obj_dereference (ptr_tunnel);

	return STATUS_SUCCESS;
}

static VOID _app_wg_start_tunnel_locked (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel
)
{
	R_ENVIRONMENT environment;

	if (ptr_tunnel->kind != TUNNEL_KIND_WIREGUARD || ptr_tunnel->is_running)
		return;

	if (!_app_wg_load_windivert ())
	{
		_r_obj_movereference ((PVOID_PTR)&ptr_tunnel->error_str, _r_obj_createstring (L"WinDivert.dll not found in application folder"));
		_InterlockedExchange (&ptr_tunnel->state, WG_STATE_ERROR);
		return;
	}

	if (!ptr_tunnel->nat_table)
		ptr_tunnel->nat_table = (PWG_NAT_ENTRY)_r_mem_allocate (sizeof (WG_NAT_ENTRY) * WG_NAT_SLOTS);
	else
		RtlZeroMemory (ptr_tunnel->nat_table, sizeof (WG_NAT_ENTRY) * WG_NAT_SLOTS);

	wg_session_init (
		&ptr_tunnel->session,
		ptr_tunnel->parsed.private_key,
		ptr_tunnel->parsed.peer_public_key,
		ptr_tunnel->parsed.has_preshared_key ? ptr_tunnel->parsed.preshared_key : NULL
	);

	if (!ptr_tunnel->hstop_event)
		ptr_tunnel->hstop_event = CreateEventW (NULL, TRUE, FALSE, NULL);
	else
		ResetEvent (ptr_tunnel->hstop_event);

	ptr_tunnel->is_running = TRUE;
	_InterlockedExchange (&ptr_tunnel->state, WG_STATE_CONNECTING);

	_r_sys_setenvironment (&environment, THREAD_PRIORITY_ABOVE_NORMAL, IoPriorityHigh, MEMORY_PRIORITY_NORMAL);

	if (!NT_SUCCESS (_r_sys_createthread (
		&ptr_tunnel->hworker_thread,
		NtCurrentProcess (),
		&_app_wg_tunnel_worker,
		_r_obj_reference (ptr_tunnel),
		&environment,
		L"WgTunnelWorker")))
	{
		ptr_tunnel->is_running = FALSE;
		_r_obj_dereference (ptr_tunnel);
		_InterlockedExchange (&ptr_tunnel->state, WG_STATE_ERROR);
	}
	else if (ptr_tunnel->hworker_thread)
	{
		NtResumeThread (ptr_tunnel->hworker_thread, NULL);
	}
}

static VOID _app_wg_stop_tunnel (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel
)
{
	HANDLE hthread = NULL;

	if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE)
	{
		_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
		ptr_tunnel->is_running = FALSE;
		_InterlockedExchange (&ptr_tunnel->state, WG_STATE_DISABLED);
		_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
		return;
	}

	_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);

	if (ptr_tunnel->hstop_event)
		SetEvent (ptr_tunnel->hstop_event);

	if (ptr_tunnel->udp_socket != INVALID_SOCKET)
	{
		closesocket (ptr_tunnel->udp_socket);
		ptr_tunnel->udp_socket = INVALID_SOCKET;
	}

	hthread = ptr_tunnel->hworker_thread;
	ptr_tunnel->hworker_thread = NULL;

	_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);

	if (hthread)
	{
		WaitForSingleObject (hthread, 3000);
		NtClose (hthread);
	}

	_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);

	if (ptr_tunnel->hstop_event)
	{
		CloseHandle (ptr_tunnel->hstop_event);
		ptr_tunnel->hstop_event = NULL;
	}

	ptr_tunnel->is_running = FALSE;
	ptr_tunnel->local_udp_port = 0;
	_InterlockedExchange (&ptr_tunnel->state, WG_STATE_DISABLED);

	_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
}

//
// Unified Precedence Router:
//   1. Compiled User Rules (app-scoped first, then global) matching IP / CIDR / Range / Port / Domain
//   2. Per-App assignment
//   3. Global Default Tunnel
//

static BOOLEAN _app_wg_is_own_tunnel_port (
	_In_ UINT16 src_port
)
{
	PITEM_WG_TUNNEL ptr_tunnel;
	BOOLEAN found = FALSE;

	if (!wg_tunnels_list || src_port == 0)
		return FALSE;

	_r_queuedlock_acquireshared (&lock_wg_tunnels);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (wg_tunnels_list); i++)
	{
		ptr_tunnel = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, i);

		if (ptr_tunnel && ptr_tunnel->kind == TUNNEL_KIND_WIREGUARD && ptr_tunnel->is_running && ptr_tunnel->local_udp_port == src_port)
		{
			found = TRUE;
			break;
		}
	}

	_r_queuedlock_releaseshared (&lock_wg_tunnels);

	return found;
}

static BOOLEAN _app_wg_match_compiled_rules (
	_In_ ULONG app_hash,
	_In_ UINT8 proto,
	_In_ BOOLEAN is_ipv6,
	_In_ const uint8_t *src_ip,
	_In_ uint16_t src_port,
	_In_ const uint8_t *dst_ip,
	_In_ uint16_t dst_port,
	_In_ uint64_t now_sec,
	_Out_ ENUM_WG_APP_MODE *out_mode,
	_Out_ PULONG out_tunnel_hash
)
{
	BOOLEAN matched = FALSE;

	*out_mode = WG_APP_MODE_DEFAULT;
	*out_tunnel_hash = 0;

	_r_queuedlock_acquireshared (&lock_wg_rules);

	for (ULONG i = 0; i < wg_compiled_rule_count; i++)
	{
		PWG_COMPILED_RULE r = &wg_compiled_rules[i];

		// Protocol check
		if (r->protocol != 0 && r->protocol != proto)
			continue;

		// Address family check
		if (r->af == AF_INET && is_ipv6)
			continue;
		if (r->af == AF_INET6 && !is_ipv6)
			continue;

		// Optional app scope check
		if (r->is_app_scoped)
		{
			BOOLEAN app_ok = FALSE;

			if (app_hash != 0 && r->app_hashes)
			{
				for (ULONG j = 0; j < r->app_count; j++)
				{
					if (r->app_hashes[j] == app_hash)
					{
						app_ok = TRUE;
						break;
					}
				}
			}

			if (!app_ok)
				continue;
		}

		// Local IP/Port spec check (if specified)
		if (r->local_utf8 && r->local_utf8->length > 0)
		{
			if (!wg_rule_match_spec (r->local_utf8->buffer, r->local_utf8->length, is_ipv6 ? true : false, src_ip, src_port))
				continue;
		}

		// Remote IP/Port OR Domain match
		{
			BOOLEAN has_remote = (r->remote_utf8 && r->remote_utf8->length > 0);
			BOOLEAN has_domains = (r->domains_utf8 && r->domains_utf8->length > 0);
			BOOLEAN remote_ok = FALSE;

			if (!has_remote && !has_domains)
			{
				remote_ok = TRUE;
			}
			else
			{
				if (has_remote && wg_rule_match_spec (r->remote_utf8->buffer, r->remote_utf8->length, is_ipv6 ? true : false, dst_ip, dst_port))
					remote_ok = TRUE;

				if (!remote_ok && has_domains && _app_wg_dnscache_matches (is_ipv6, dst_ip, r->rule_hash, now_sec))
					remote_ok = TRUE;
			}

			if (!remote_ok)
				continue;
		}

		*out_mode = (ENUM_WG_APP_MODE)r->wg_mode;
		*out_tunnel_hash = r->wg_tunnel_hash;
		matched = TRUE;
		break;
	}

	_r_queuedlock_releaseshared (&lock_wg_rules);

	return matched;
}

static WG_ROUTE_ACTION _app_wg_resolve_packet_route (
	_In_ ULONG app_hash,
	_In_ UINT8 proto,
	_In_ BOOLEAN is_ipv6,
	_In_ const uint8_t *src_ip,
	_In_ uint16_t src_port,
	_In_ const uint8_t *dst_ip,
	_In_ uint16_t dst_port,
	_In_ uint64_t now_sec,
	_Outptr_opt_result_maybenull_ PITEM_WG_TUNNEL *out_tunnel
)
{
	PITEM_APP ptr_app = NULL;
	PITEM_WG_TUNNEL ptr_tunnel = NULL;
	ENUM_WG_APP_MODE mode = WG_APP_MODE_DEFAULT;
	ULONG target_hash = 0;

	if (out_tunnel)
		*out_tunnel = NULL;

	// Never tunnel simplewall itself
	if (app_hash == config.my_hash)
		return WG_ROUTE_DIRECT;

	// Single _app_getappitem lookup for both Tailscale-binary bypass and per-app assignment
	if (app_hash != 0)
	{
		ptr_app = _app_getappitem (app_hash);

		if (ptr_app)
		{
			if (ptr_app->real_path &&
				(_r_str_isendsswith2 (&ptr_app->real_path->sr, L"\\tsnet_bridge.exe", TRUE) ||
				_r_str_isendsswith2 (&ptr_app->real_path->sr, L"\\tailscaled.exe", TRUE) ||
				_r_str_isendsswith2 (&ptr_app->real_path->sr, L"\\tailscale-ipn.exe", TRUE) ||
				_r_str_isendsswith2 (&ptr_app->real_path->sr, L"\\tailscale.exe", TRUE)))
			{
				_r_obj_dereference (ptr_app);
				return WG_ROUTE_DIRECT;
			}
		}
	}

	// Precedence 1: Specific User Rule (IP / CIDR / Range / Port / Domain, app-scoped before global)
	BOOLEAN rule_matched = (wg_compiled_rule_count > 0) &&
		_app_wg_match_compiled_rules (app_hash, proto, is_ipv6, src_ip, src_port, dst_ip, dst_port, now_sec, &mode, &target_hash);

	if (!rule_matched && ptr_app)
	{
		// Precedence 2: Per-App assignment
		mode = (ENUM_WG_APP_MODE)ptr_app->wg_mode;
		target_hash = ptr_app->wg_tunnel_hash;
	}

	if (ptr_app)
		_r_obj_dereference (ptr_app);

	if (mode == WG_APP_MODE_BYPASS)
		return WG_ROUTE_DIRECT;

	// Precedence 3: Global Default Tunnel
	if (mode == WG_APP_MODE_DEFAULT)
	{
		target_hash = (ULONG)_InterlockedCompareExchange (&wg_default_tunnel_hash, 0, 0);

		if (target_hash == 0)
			return WG_ROUTE_DIRECT;
	}

	if (target_hash == 0)
		return WG_ROUTE_DIRECT;

	ptr_tunnel = _app_wg_gettunnelbyhash (target_hash);

	if (!ptr_tunnel)
		return (mode == WG_APP_MODE_TUNNEL) ? WG_ROUTE_DROP_KILLSWITCH : WG_ROUTE_DIRECT;

	if (!ptr_tunnel->is_enabled || !ptr_tunnel->is_running)
	{
		BOOLEAN ks = ptr_tunnel->is_killswitch;
		_r_obj_dereference (ptr_tunnel);
		return ks ? WG_ROUTE_DROP_KILLSWITCH : WG_ROUTE_DIRECT;
	}

	if (out_tunnel)
		*out_tunnel = ptr_tunnel;
	else
		_r_obj_dereference (ptr_tunnel);

	return WG_ROUTE_TUNNEL;
}

//
// WinDivert Flow & Network Capture Threads
//

static NTSTATUS NTAPI _app_wg_flow_thread (
	_In_ PVOID arglist
)
{
	WINDIVERT_ADDRESS addr;

	UNREFERENCED_PARAMETER (arglist);

	while (_InterlockedCompareExchange (&wg_engine_running, 0, 0))
	{
		if (!wg_wd.Recv (wg_hflow, NULL, 0, NULL, &addr))
		{
			if (GetLastError () == ERROR_NO_DATA || !_InterlockedCompareExchange (&wg_engine_running, 0, 0))
				break;

			continue;
		}

		if (addr.Event == WINDIVERT_EVENT_FLOW_ESTABLISHED)
		{
			ULONG pid = addr.Flow.ProcessId;
			ULONG app_hash = _app_wg_resolve_pid_hash (pid);
			_app_wg_flow_put (addr.Flow.Protocol, addr.IPv6 ? TRUE : FALSE, addr.Flow.LocalPort, pid, app_hash);
		}
		else if (addr.Event == WINDIVERT_EVENT_FLOW_DELETED)
		{
			_app_wg_flow_remove (addr.Flow.Protocol, addr.IPv6 ? TRUE : FALSE, addr.Flow.LocalPort, addr.Flow.ProcessId);
		}
	}

	return STATUS_SUCCESS;
}

//
// Transparent per-app Tailscale TCP & UDP Relay (O(1) hash tables + full-duplex 256 KB TCP pump)
//

static ULONG _app_wg_ts_tcp_hash (
	_In_ BOOLEAN is_ipv6,
	_In_ uint16_t src_port,
	_In_ const uint8_t *dst_ip
)
{
	ULONG h = 2166136261UL ^ (ULONG)src_port ^ (is_ipv6 ? 0x9E3779B9UL : 0UL);
	size_t ip_len = is_ipv6 ? 16u : 4u;

	for (size_t i = 0; i < ip_len; i++)
		h = (h ^ dst_ip[i]) * 16777619UL;

	return h & (WG_TS_TCP_FLOWS - 1);
}

static BOOLEAN _app_wg_ts_tcp_flow_upsert (
	_In_ BOOLEAN is_ipv6,
	_In_ const uint8_t *orig_src_ip,
	_In_ uint16_t orig_src_port,
	_In_ const uint8_t *orig_dst_ip,
	_In_ uint16_t orig_dst_port,
	_In_ uint32_t if_idx,
	_In_ uint32_t sub_if_idx,
	_In_ ULONG tunnel_hash,
	_In_ uint64_t now_sec,
	_In_ BOOLEAN create_if_missing
)
{
	size_t ip_len = is_ipv6 ? 16u : 4u;
	ULONG base = _app_wg_ts_tcp_hash (is_ipv6, orig_src_port, orig_dst_ip);
	ULONG empty_idx = WG_TS_TCP_FLOWS;
	ULONG oldest_idx = base;
	uint64_t oldest_ts = UINT64_MAX;
	BOOLEAN ok = FALSE;

	if (!wg_ts_tcp_flows)
		return FALSE;

	_r_queuedlock_acquireexclusive (&lock_wg_ts_tcp);

	for (ULONG probe = 0; probe < 32; probe++)
	{
		ULONG idx = (base + probe) & (WG_TS_TCP_FLOWS - 1);
		PWG_TS_TCP_FLOW f = &wg_ts_tcp_flows[idx];

		if (f->in_use)
		{
			if (f->is_ipv6 == is_ipv6 &&
				f->orig_src_port == orig_src_port &&
				memcmp (f->orig_dst_ip, orig_dst_ip, ip_len) == 0)
			{
				if (create_if_missing)
				{
					memcpy (f->orig_src_ip, orig_src_ip, ip_len);
					f->orig_dst_port = orig_dst_port;
					f->if_idx = if_idx;
					f->sub_if_idx = sub_if_idx;
					f->tunnel_hash = tunnel_hash;
				}
				f->last_seen_sec = now_sec;
				ok = TRUE;
				goto done;
			}

			if (f->last_seen_sec < oldest_ts)
			{
				oldest_ts = f->last_seen_sec;
				oldest_idx = idx;
			}
		}
		else if (empty_idx == WG_TS_TCP_FLOWS)
		{
			empty_idx = idx;
		}
	}

	if (create_if_missing)
	{
		ULONG slot = (empty_idx < WG_TS_TCP_FLOWS) ? empty_idx : oldest_idx;
		PWG_TS_TCP_FLOW f = &wg_ts_tcp_flows[slot];

		RtlZeroMemory (f, sizeof (*f));
		f->is_ipv6 = is_ipv6;
		memcpy (f->orig_src_ip, orig_src_ip, ip_len);
		memcpy (f->orig_dst_ip, orig_dst_ip, ip_len);
		f->orig_src_port = orig_src_port;
		f->orig_dst_port = orig_dst_port;
		f->if_idx = if_idx;
		f->sub_if_idx = sub_if_idx;
		f->tunnel_hash = tunnel_hash;
		f->last_seen_sec = now_sec;
		f->in_use = TRUE;
		ok = TRUE;
	}

done:
	_r_queuedlock_releaseexclusive (&lock_wg_ts_tcp);
	return ok;
}

static BOOLEAN _app_wg_ts_tcp_flow_lookup (
	_In_ BOOLEAN is_ipv6,
	_In_ const uint8_t *peer_ip,
	_In_ uint16_t peer_port,
	_In_ uint64_t now_sec,
	_Out_ PWG_TS_TCP_FLOW out_flow
)
{
	size_t ip_len = is_ipv6 ? 16u : 4u;
	ULONG base = _app_wg_ts_tcp_hash (is_ipv6, peer_port, peer_ip);
	BOOLEAN found = FALSE;

	if (!wg_ts_tcp_flows)
		return FALSE;

	_r_queuedlock_acquireshared (&lock_wg_ts_tcp);

	for (ULONG probe = 0; probe < 32; probe++)
	{
		ULONG idx = (base + probe) & (WG_TS_TCP_FLOWS - 1);
		PWG_TS_TCP_FLOW f = &wg_ts_tcp_flows[idx];

		if (f->in_use &&
			f->is_ipv6 == is_ipv6 &&
			f->orig_src_port == peer_port &&
			memcmp (f->orig_dst_ip, peer_ip, ip_len) == 0)
		{
			f->last_seen_sec = now_sec;
			*out_flow = *f;
			found = TRUE;
			break;
		}
	}

	_r_queuedlock_releaseshared (&lock_wg_ts_tcp);
	return found;
}

typedef struct _WG_TS_TCP_CONN_CTX
{
	SOCKET client_sock;
	WG_TS_TCP_FLOW flow;
} WG_TS_TCP_CONN_CTX, *PWG_TS_TCP_CONN_CTX;

typedef struct _WG_TS_TCP_HALF_CTX
{
	SOCKET src_sock;
	SOCKET dst_sock;
	PITEM_WG_TUNNEL ptr_tunnel;
} WG_TS_TCP_HALF_CTX, *PWG_TS_TCP_HALF_CTX;

static NTSTATUS NTAPI _app_wg_ts_tcp_c2b_thread (
	_In_ PVOID arglist
)
{
	PWG_TS_TCP_HALF_CTX h = (PWG_TS_TCP_HALF_CTX)arglist;
	char *buf = (char *)_r_mem_allocate (262144);

	while (_InterlockedCompareExchange (&wg_engine_running, 0, 0))
	{
		int n = recv (h->src_sock, buf, 262144, 0);
		if (n <= 0)
			break;

		int off = 0;
		while (off < n)
		{
			int sent = send (h->dst_sock, buf + off, n - off, 0);
			if (sent <= 0)
				goto done;
			off += sent;
		}

		if (h->ptr_tunnel)
			_InterlockedExchangeAdd64 (&h->ptr_tunnel->tx_bytes, (LONG64)n);
	}

done:
	shutdown (h->dst_sock, SD_SEND);
	_r_mem_free (buf);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI _app_wg_ts_tcp_pump_thread (
	_In_ PVOID arglist
)
{
	PWG_TS_TCP_CONN_CTX ctx = (PWG_TS_TCP_CONN_CTX)arglist;
	SOCKET client_sock = ctx->client_sock;
	WG_TS_TCP_FLOW flow = ctx->flow;
	SOCKET bridge_sock = INVALID_SOCKET;
	HANDLE h_c2b = NULL;
	uint16_t ts_tcp_port = 0, ts_udp_port = 0;
	uint8_t tok[16] = {0};
	uint8_t hdr[35] = {0};
	uint8_t status_byte = 1;
	struct sockaddr_in bsa;
	PITEM_WG_TUNNEL ptr_tunnel = NULL;
	char *buf = NULL;
	int nodelay = 1;
	int sockbuf = 1024 * 1024;
	BOOLEAN dial_ok = FALSE;

	_r_mem_free (ctx);

	if (!_app_ts_get_relay_endpoints (&ts_tcp_port, &ts_udp_port, tok))
		goto cleanup;

	bridge_sock = socket (AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (bridge_sock == INVALID_SOCKET)
		goto cleanup;

	setsockopt (client_sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, (int)sizeof (nodelay));
	setsockopt (bridge_sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, (int)sizeof (nodelay));
	setsockopt (client_sock, SOL_SOCKET, SO_RCVBUF, (const char *)&sockbuf, (int)sizeof (sockbuf));
	setsockopt (client_sock, SOL_SOCKET, SO_SNDBUF, (const char *)&sockbuf, (int)sizeof (sockbuf));
	setsockopt (bridge_sock, SOL_SOCKET, SO_RCVBUF, (const char *)&sockbuf, (int)sizeof (sockbuf));
	setsockopt (bridge_sock, SOL_SOCKET, SO_SNDBUF, (const char *)&sockbuf, (int)sizeof (sockbuf));

	RtlZeroMemory (&bsa, sizeof (bsa));
	bsa.sin_family = AF_INET;
	bsa.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
	bsa.sin_port = htons (ts_tcp_port);

	if (connect (bridge_sock, (const struct sockaddr *)&bsa, (int)sizeof (bsa)) != 0)
		goto cleanup;

	// Send 35-byte binary header: [16B token][1B af (4|6)][16B dst_ip][2B dst_port BE]
	memcpy (hdr, tok, 16);
	hdr[16] = flow.is_ipv6 ? 6u : 4u;
	memcpy (hdr + 17, flow.orig_dst_ip, flow.is_ipv6 ? 16u : 4u);
	hdr[33] = (uint8_t)(flow.orig_dst_port >> 8);
	hdr[34] = (uint8_t)(flow.orig_dst_port & 0xFFu);

	if (send (bridge_sock, (const char *)hdr, (int)sizeof (hdr), 0) != (int)sizeof (hdr))
		goto cleanup;

	if (recv (bridge_sock, (char *)&status_byte, 1, MSG_WAITALL) != 1 || status_byte != 0)
		goto cleanup;

	dial_ok = TRUE;
	ptr_tunnel = _app_wg_gettunnelbyhash (flow.tunnel_hash);

	// Full-duplex 2-thread pump (client->bridge on companion thread, bridge->client here)
	WG_TS_TCP_HALF_CTX c2b_ctx;
	c2b_ctx.src_sock = client_sock;
	c2b_ctx.dst_sock = bridge_sock;
	c2b_ctx.ptr_tunnel = ptr_tunnel;

	if (NT_SUCCESS (_r_sys_createthread (&h_c2b, NtCurrentProcess (), &_app_wg_ts_tcp_c2b_thread, &c2b_ctx, NULL, L"WgTsTcpC2B")) && h_c2b)
		NtResumeThread (h_c2b, NULL);
	else
		goto cleanup;

	buf = (char *)_r_mem_allocate (262144);

	while (_InterlockedCompareExchange (&wg_engine_running, 0, 0))
	{
		int n = recv (bridge_sock, buf, 262144, 0);
		if (n <= 0)
			break;

		int off = 0;
		while (off < n)
		{
			int sent = send (client_sock, buf + off, n - off, 0);
			if (sent <= 0)
				goto b2c_done;
			off += sent;
		}

		if (ptr_tunnel)
			_InterlockedExchangeAdd64 (&ptr_tunnel->rx_bytes, (LONG64)n);
	}

b2c_done:
	shutdown (client_sock, SD_SEND);

	// Wait for companion client->bridge thread before freeing stack c2b_ctx & closing sockets
	if (h_c2b)
	{
		if (WaitForSingleObject (h_c2b, 5000) == WAIT_TIMEOUT)
		{
			shutdown (client_sock, SD_BOTH);
			shutdown (bridge_sock, SD_BOTH);
			WaitForSingleObject (h_c2b, 2000);
		}
		NtClose (h_c2b);
		h_c2b = NULL;
	}

cleanup:
	if (buf)
		_r_mem_free (buf);

	if (ptr_tunnel)
		_r_obj_dereference (ptr_tunnel);

	if (bridge_sock != INVALID_SOCKET)
		closesocket (bridge_sock);

	if (client_sock != INVALID_SOCKET)
	{
		if (!dial_ok)
		{
			// Send instant TCP RST on dial failure so browser Happy Eyeballs switches to IPv4 in <1ms
			struct linger lg;
			lg.l_onoff = 1;
			lg.l_linger = 0;
			setsockopt (client_sock, SOL_SOCKET, SO_LINGER, (const char *)&lg, (int)sizeof (lg));
		}
		closesocket (client_sock);
	}

	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI _app_wg_ts_tcp_accept_thread (
	_In_ PVOID arglist
)
{
	BOOLEAN is_ipv6 = (arglist != NULL);
	SOCKET lsock = is_ipv6 ? wg_ts_tcp_v6_sock : wg_ts_tcp_v4_sock;

	while (_InterlockedCompareExchange (&wg_engine_running, 0, 0) && lsock != INVALID_SOCKET)
	{
		struct sockaddr_storage peer_sa;
		int peer_len = (int)sizeof (peer_sa);
		SOCKET csock = accept (lsock, (struct sockaddr *)&peer_sa, &peer_len);

		if (csock == INVALID_SOCKET)
		{
			if (!_InterlockedCompareExchange (&wg_engine_running, 0, 0))
				break;
			Sleep (10);
			continue;
		}

		uint8_t peer_ip[16] = {0};
		uint16_t peer_port = 0;

		if (!is_ipv6 && peer_sa.ss_family == AF_INET)
		{
			struct sockaddr_in *s4 = (struct sockaddr_in *)&peer_sa;
			memcpy (peer_ip, &s4->sin_addr, 4);
			peer_port = ntohs (s4->sin_port);
		}
		else if (is_ipv6 && peer_sa.ss_family == AF_INET6)
		{
			struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&peer_sa;
			memcpy (peer_ip, &s6->sin6_addr, 16);
			peer_port = ntohs (s6->sin6_port);
		}
		else
		{
			closesocket (csock);
			continue;
		}

		WG_TS_TCP_FLOW flow;

		if (!_app_wg_ts_tcp_flow_lookup (is_ipv6, peer_ip, peer_port, _app_wg_monotonic_sec (), &flow))
		{
			closesocket (csock);
			continue;
		}

		PWG_TS_TCP_CONN_CTX ctx = (PWG_TS_TCP_CONN_CTX)_r_mem_allocate (sizeof (WG_TS_TCP_CONN_CTX));
		ctx->client_sock = csock;
		ctx->flow = flow;

		if (!NT_SUCCESS (_r_sys_createthread (NULL, NtCurrentProcess (), &_app_wg_ts_tcp_pump_thread, ctx, NULL, L"WgTsTcpPump")))
		{
			closesocket (csock);
			_r_mem_free (ctx);
		}
	}

	return STATUS_SUCCESS;
}

static ULONG _app_wg_ts_udp_hash (
	_In_ BOOLEAN is_ipv6,
	_In_ uint16_t src_port,
	_In_ uint16_t dst_port,
	_In_ const uint8_t *dst_ip
)
{
	ULONG h = 2166136261UL ^ ((ULONG)src_port << 16) ^ (ULONG)dst_port ^ (is_ipv6 ? 0x9E3779B9UL : 0UL);
	size_t ip_len = is_ipv6 ? 16u : 4u;

	for (size_t i = 0; i < ip_len; i++)
		h = (h ^ dst_ip[i]) * 16777619UL;

	return h & (WG_TS_UDP_FLOWS - 1);
}

static NTSTATUS NTAPI _app_wg_ts_udp_recv_thread (
	_In_ PVOID arglist
)
{
	uint8_t *recv_buf = (uint8_t *)_r_mem_allocate (WG_MAX_PACKET_SIZE);
	uint8_t *out_pkt = (uint8_t *)_r_mem_allocate (WG_MAX_PACKET_SIZE);

	UNREFERENCED_PARAMETER (arglist);

	while (_InterlockedCompareExchange (&wg_engine_running, 0, 0))
	{
		SOCKET usock = wg_ts_udp_sock;
		if (usock == INVALID_SOCKET)
			break;

		int n = recv (usock, (char *)recv_buf, WG_MAX_PACKET_SIZE, 0);
		if (n < 23)
			continue;

		// Header: [4B flowID LE][1B af][16B origDstIP][2B origDstPort BE][payload]
		uint32_t flow_id = (uint32_t)recv_buf[0] | ((uint32_t)recv_buf[1] << 8) | ((uint32_t)recv_buf[2] << 16) | ((uint32_t)recv_buf[3] << 24);
		BOOLEAN is_ipv6 = (recv_buf[4] == 6u);
		const uint8_t *src_ip = recv_buf + 5;
		uint16_t src_port = (uint16_t)(((uint16_t)recv_buf[21] << 8) | (uint16_t)recv_buf[22]);
		const uint8_t *payload = recv_buf + 23;
		size_t payload_len = (size_t)(n - 23);

		WG_TS_UDP_FLOW fcopy;
		BOOLEAN found = FALSE;

		if (wg_ts_udp_flows)
		{
			ULONG slot = flow_id & (WG_TS_UDP_FLOWS - 1);
			_r_queuedlock_acquireshared (&lock_wg_ts_udp);
			if (wg_ts_udp_flows[slot].in_use && wg_ts_udp_flows[slot].flow_id == flow_id)
			{
				fcopy = wg_ts_udp_flows[slot];
				found = TRUE;
			}
			_r_queuedlock_releaseshared (&lock_wg_ts_udp);
		}

		if (!found)
			continue;

		size_t out_len = 0;

		if (wg_build_udp_packet (
			out_pkt,
			WG_MAX_PACKET_SIZE,
			is_ipv6 ? true : false,
			src_ip,
			src_port,
			fcopy.orig_src_ip,
			fcopy.orig_src_port,
			payload,
			payload_len,
			&out_len))
		{
			WINDIVERT_ADDRESS addr;
			RtlZeroMemory (&addr, sizeof (addr));
			addr.Layer = WINDIVERT_LAYER_NETWORK;
			addr.Outbound = 0;
			addr.Network.IfIdx = fcopy.if_idx;
			addr.Network.SubIfIdx = fcopy.sub_if_idx;
			addr.IPChecksum = 1u;
			addr.UDPChecksum = 1u;

			if (src_port == 53u)
				_app_wg_dns_ingest_udp_packet (out_pkt, out_len);

			wg_wd.Send (wg_hnetwork, out_pkt, (UINT)out_len, NULL, &addr);

			PITEM_WG_TUNNEL ptr_tunnel = _app_wg_gettunnelbyhash (fcopy.tunnel_hash);
			if (ptr_tunnel)
			{
				_InterlockedExchangeAdd64 (&ptr_tunnel->rx_bytes, (LONG64)payload_len);
				_r_obj_dereference (ptr_tunnel);
			}
		}
	}

	_r_mem_free (recv_buf);
	_r_mem_free (out_pkt);
	return STATUS_SUCCESS;
}

static BOOLEAN _app_wg_ts_udp_send (
	_In_ BOOLEAN is_ipv6,
	_In_ const uint8_t *orig_src_ip,
	_In_ uint16_t orig_src_port,
	_In_ const uint8_t *orig_dst_ip,
	_In_ uint16_t orig_dst_port,
	_In_ uint32_t if_idx,
	_In_ uint32_t sub_if_idx,
	_In_ ULONG tunnel_hash,
	_In_ const uint8_t *payload,
	_In_ size_t payload_len,
	_In_ uint64_t now_sec,
	_Out_writes_bytes_(frame_cap) uint8_t *frame,
	_In_ size_t frame_cap
)
{
	uint16_t ts_tcp_port = 0, ts_udp_port = 0;
	uint8_t tok[16] = {0};
	size_t ip_len = is_ipv6 ? 16u : 4u;
	ULONG base = _app_wg_ts_udp_hash (is_ipv6, orig_src_port, orig_dst_port, orig_dst_ip);
	uint32_t flow_id = 0;
	ULONG empty_idx = WG_TS_UDP_FLOWS;
	ULONG oldest_idx = base;
	uint64_t oldest_ts = UINT64_MAX;

	if (!wg_ts_udp_flows || wg_ts_udp_sock == INVALID_SOCKET || !frame || payload_len + 39u > frame_cap)
		return FALSE;

	if (!_app_ts_get_relay_endpoints (&ts_tcp_port, &ts_udp_port, tok))
		return FALSE;

	_r_queuedlock_acquireexclusive (&lock_wg_ts_udp);

	for (ULONG probe = 0; probe < 16; probe++)
	{
		ULONG idx = (base + probe) & (WG_TS_UDP_FLOWS - 1);
		PWG_TS_UDP_FLOW f = &wg_ts_udp_flows[idx];

		if (f->in_use)
		{
			if (f->is_ipv6 == is_ipv6 &&
				f->orig_src_port == orig_src_port &&
				f->orig_dst_port == orig_dst_port &&
				memcmp (f->orig_src_ip, orig_src_ip, ip_len) == 0 &&
				memcmp (f->orig_dst_ip, orig_dst_ip, ip_len) == 0)
			{
				f->last_seen_sec = now_sec;
				f->tunnel_hash = tunnel_hash;
				flow_id = f->flow_id;
				break;
			}

			if (f->last_seen_sec < oldest_ts)
			{
				oldest_ts = f->last_seen_sec;
				oldest_idx = idx;
			}
		}
		else if (empty_idx == WG_TS_UDP_FLOWS)
		{
			empty_idx = idx;
		}
	}

	if (flow_id == 0)
	{
		ULONG slot = (empty_idx < WG_TS_UDP_FLOWS) ? empty_idx : oldest_idx;
		PWG_TS_UDP_FLOW f = &wg_ts_udp_flows[slot];
		uint32_t gen = (uint32_t)_InterlockedIncrement (&wg_ts_next_udp_flow_id);
		flow_id = ((gen & 0x3FFFFFu) << 10) | (slot & (WG_TS_UDP_FLOWS - 1));
		if (flow_id == 0)
			flow_id = (1u << 10) | (slot & (WG_TS_UDP_FLOWS - 1));

		RtlZeroMemory (f, sizeof (*f));
		f->flow_id = flow_id;
		f->is_ipv6 = is_ipv6;
		memcpy (f->orig_src_ip, orig_src_ip, ip_len);
		memcpy (f->orig_dst_ip, orig_dst_ip, ip_len);
		f->orig_src_port = orig_src_port;
		f->orig_dst_port = orig_dst_port;
		f->if_idx = if_idx;
		f->sub_if_idx = sub_if_idx;
		f->tunnel_hash = tunnel_hash;
		f->last_seen_sec = now_sec;
		f->in_use = TRUE;
	}

	_r_queuedlock_releaseexclusive (&lock_wg_ts_udp);

	// Frame: [16B token][4B flowID LE][1B af][16B origDstIP][2B origDstPort BE][payload]
	memcpy (frame, tok, 16);
	frame[16] = (uint8_t)(flow_id & 0xFFu);
	frame[17] = (uint8_t)((flow_id >> 8) & 0xFFu);
	frame[18] = (uint8_t)((flow_id >> 16) & 0xFFu);
	frame[19] = (uint8_t)((flow_id >> 24) & 0xFFu);
	frame[20] = is_ipv6 ? 6u : 4u;
	RtlZeroMemory (frame + 21, 16);
	memcpy (frame + 21, orig_dst_ip, ip_len);
	frame[37] = (uint8_t)(orig_dst_port >> 8);
	frame[38] = (uint8_t)(orig_dst_port & 0xFFu);
	if (payload_len > 0)
		memcpy (frame + 39, payload, payload_len);

	struct sockaddr_in bsa;
	RtlZeroMemory (&bsa, sizeof (bsa));
	bsa.sin_family = AF_INET;
	bsa.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
	bsa.sin_port = htons (ts_udp_port);

	int rc = sendto (wg_ts_udp_sock, (const char *)frame, (int)(39u + payload_len), 0, (const struct sockaddr *)&bsa, (int)sizeof (bsa));
	return (rc >= 0);
}

typedef struct _WG_LSO_INJECT_CTX
{
	WINDIVERT_ADDRESS addr;
} WG_LSO_INJECT_CTX;

static void _app_wg_lso_inject_cb (
	uint8_t *seg,
	size_t seg_len,
	void *ctx
)
{
	WG_LSO_INJECT_CTX *ic = (WG_LSO_INJECT_CTX *)ctx;
	wg_wd.Send (wg_hnetwork, seg, (UINT)seg_len, NULL, &ic->addr);
}

typedef struct _WG_LSO_WG_CTX
{
	PITEM_WG_TUNNEL ptr_tunnel;
	uint8_t *wire_buf;
	size_t wire_cap;
} WG_LSO_WG_CTX;

static void _app_wg_lso_wg_cb (
	uint8_t *seg,
	size_t seg_len,
	void *ctx
)
{
	WG_LSO_WG_CTX *wc = (WG_LSO_WG_CTX *)ctx;
	_app_wg_tunnel_send_ip (wc->ptr_tunnel, seg, seg_len, wc->wire_buf, wc->wire_cap);
}

static NTSTATUS NTAPI _app_wg_network_thread (
	_In_ PVOID arglist
)
{
	uint8_t *pkt;
	uint8_t *scratch_buf;
	size_t scratch_cap = WG_MAX_PACKET_SIZE + WG_TRANSPORT_OVERHEAD + 64u;
	UINT pkt_len;
	WINDIVERT_ADDRESS addr;

	UNREFERENCED_PARAMETER (arglist);

	pkt = (uint8_t *)_r_mem_allocate (WG_MAX_PACKET_SIZE);
	scratch_buf = (uint8_t *)_r_mem_allocate (scratch_cap);

	while (_InterlockedCompareExchange (&wg_engine_running, 0, 0))
	{
		pkt_len = 0;

		if (!wg_wd.Recv (wg_hnetwork, pkt, WG_MAX_PACKET_SIZE, &pkt_len, &addr))
		{
			if (GetLastError () == ERROR_NO_DATA || !_InterlockedCompareExchange (&wg_engine_running, 0, 0))
				break;

			continue;
		}

		if (pkt_len < 20u)
		{
			wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
			continue;
		}

		uint8_t ver = (pkt[0] >> 4) & 0x0Fu;
		BOOLEAN is_ipv6 = (ver == 6);
		size_t ip_hdr_len = 0;
		uint8_t proto = 0;
		const uint8_t *src_ip = NULL;
		const uint8_t *dst_ip = NULL;
		uint16_t src_port = 0;
		uint16_t dst_port = 0;

		if (ver == 4)
		{
			ip_hdr_len = (size_t)(pkt[0] & 0x0Fu) * 4u;

			if (ip_hdr_len < 20u || ip_hdr_len > pkt_len)
			{
				wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
				continue;
			}

			proto = pkt[9];
			src_ip = pkt + 12;
			dst_ip = pkt + 16;
		}
		else if (ver == 6)
		{
			if (pkt_len < 40u)
			{
				wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
				continue;
			}

			ip_hdr_len = 40u;
			proto = pkt[6];
			src_ip = pkt + 8;
			dst_ip = pkt + 24;
		}
		else
		{
			wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
			continue;
		}

		if ((proto == IPPROTO_TCP && pkt_len >= ip_hdr_len + 20u) || (proto == IPPROTO_UDP && pkt_len >= ip_hdr_len + 8u))
		{
			src_port = (uint16_t)(((uint16_t)pkt[ip_hdr_len + 0] << 8) | (uint16_t)pkt[ip_hdr_len + 1]);
			dst_port = (uint16_t)(((uint16_t)pkt[ip_hdr_len + 2] << 8) | (uint16_t)pkt[ip_hdr_len + 3]);
		}
		else if ((proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6) && pkt_len >= ip_hdr_len + 8u)
		{
			src_port = (uint16_t)(((uint16_t)pkt[ip_hdr_len + 4] << 8) | (uint16_t)pkt[ip_hdr_len + 5]);
			dst_port = src_port;
		}
		else
		{
			wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
			continue;
		}

		// Handle INBOUND packets: DNS response sniffing
		if (!addr.Outbound)
		{
			if (proto == IPPROTO_UDP && src_port == 53u)
				_app_wg_dns_ingest_udp_packet (pkt, pkt_len);

			wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
			continue;
		}

		// OUTBOUND packet path
		// 1) Intercept replies from our local Tailscale TCP relay back to the local client app (with LSO segmentation!)
		if (proto == IPPROTO_TCP)
		{
			uint16_t relay_port = (uint16_t)_InterlockedCompareExchange (is_ipv6 ? &wg_ts_tcp_port_v6 : &wg_ts_tcp_port_v4, 0, 0);

			if (relay_port != 0 && src_port == relay_port)
			{
				WG_TS_TCP_FLOW flow;

				if (_app_wg_ts_tcp_flow_lookup (is_ipv6, dst_ip, dst_port, _app_wg_monotonic_sec (), &flow))
				{
					if (wg_tcp_rewrite_endpoints (pkt, pkt_len, flow.orig_dst_ip, flow.orig_dst_port, flow.orig_src_ip, flow.orig_src_port))
					{
						WG_LSO_INJECT_CTX ic;
						ic.addr = addr;
						ic.addr.Outbound = 0;
						ic.addr.Network.IfIdx = flow.if_idx;
						ic.addr.Network.SubIfIdx = flow.sub_if_idx;
						ic.addr.IPChecksum = 1u;
						ic.addr.TCPChecksum = 1u;
						wg_tcp_segment_lso (pkt, pkt_len, 1480u, _app_wg_lso_inject_cb, &ic);
					}
					continue;
				}
			}

			// Fast path: non-SYN packet on an already-established Tailscale TCP flow skips flow/app/rule locks completely!
			uint8_t tcp_flags = pkt[ip_hdr_len + 13];
			BOOLEAN is_syn = ((tcp_flags & 0x02u) != 0 && (tcp_flags & 0x10u) == 0);

			if (relay_port != 0 && !is_syn)
			{
				WG_TS_TCP_FLOW flow;

				if (_app_wg_ts_tcp_flow_lookup (is_ipv6, dst_ip, src_port, _app_wg_monotonic_sec (), &flow) &&
					flow.orig_dst_port == dst_port)
				{
					uint8_t saved_src[16], saved_dst[16];
					size_t ip_len = is_ipv6 ? 16u : 4u;
					memcpy (saved_src, src_ip, ip_len);
					memcpy (saved_dst, dst_ip, ip_len);

					if (wg_tcp_rewrite_endpoints (pkt, pkt_len, saved_dst, src_port, saved_src, relay_port))
					{
						WG_LSO_INJECT_CTX ic;
						ic.addr = addr;
						ic.addr.Outbound = 0;
						ic.addr.IPChecksum = 1u;
						ic.addr.TCPChecksum = 1u;
						wg_tcp_segment_lso (pkt, pkt_len, 1480u, _app_wg_lso_inject_cb, &ic);
					}
					continue;
				}
			}
		}

		// 2) Never intercept simplewall's own WireGuard UDP sockets!
		if (proto == IPPROTO_UDP && _app_wg_is_own_tunnel_port (src_port))
		{
			wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
			continue;
		}

		ULONG pid = 0;
		ULONG app_hash = 0;

		if (proto == IPPROTO_TCP || proto == IPPROTO_UDP)
			_app_wg_flow_lookup (proto, is_ipv6, src_port, &pid, &app_hash);

		if (pid == wg_my_pid || (pid != 0 && pid == _app_ts_get_bridge_pid ()))
		{
			wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
			continue;
		}

		uint64_t now_sec = _app_wg_monotonic_sec ();
		PITEM_WG_TUNNEL ptr_tunnel = NULL;
		WG_ROUTE_ACTION action = _app_wg_resolve_packet_route (
			app_hash,
			proto,
			is_ipv6,
			src_ip,
			src_port,
			dst_ip,
			dst_port,
			now_sec,
			&ptr_tunnel
		);

		if (action == WG_ROUTE_DROP_KILLSWITCH)
		{
			// Drop packet (fail-closed kill-switch)
			continue;
		}

		if (action == WG_ROUTE_DIRECT)
		{
			// OS default route stays on the physical NIC (Tailscale metric is deprioritized to 9000),
			// so unassigned and bypassed apps go straight out the physical NIC with zero NAT overhead.
			wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
			continue;
		}

		// action == WG_ROUTE_TUNNEL
		if (ptr_tunnel)
		{
			if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE)
			{
				BOOLEAN is_lan = is_ipv6 ? wg_is_private_or_special_v6 (dst_ip) : wg_is_private_or_special_v4 (dst_ip);
				BOOLEAN is_tailnet = (!is_ipv6 && dst_ip[0] == 100 && (dst_ip[1] & 0xC0) == 64) ||
					(is_ipv6 && dst_ip[0] == 0xFD && dst_ip[1] == 0x7A && dst_ip[2] == 0x11 && dst_ip[3] == 0x5C);
				BOOLEAN is_dns = (proto == IPPROTO_UDP && dst_port == 53u);

				if ((is_lan && !is_dns) || is_tailnet)
				{
					// Keep local LAN (except DNS which goes through exit node) & direct Tailnet peers untouched
					_r_obj_dereference (ptr_tunnel);
					wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
					continue;
				}

				if (proto == IPPROTO_TCP)
				{
					uint16_t relay_port = (uint16_t)_InterlockedCompareExchange (is_ipv6 ? &wg_ts_tcp_port_v6 : &wg_ts_tcp_port_v4, 0, 0);
					uint8_t tcp_flags = pkt[ip_hdr_len + 13];
					BOOLEAN is_syn = ((tcp_flags & 0x02u) != 0 && (tcp_flags & 0x10u) == 0);

					if (relay_port != 0 && _app_wg_ts_tcp_flow_upsert (
						is_ipv6,
						src_ip,
						src_port,
						dst_ip,
						dst_port,
						addr.Network.IfIdx,
						addr.Network.SubIfIdx,
						ptr_tunnel->tunnel_hash,
						now_sec,
						is_syn))
					{
						uint8_t saved_src[16], saved_dst[16];
						size_t ip_len = is_ipv6 ? 16u : 4u;
						memcpy (saved_src, src_ip, ip_len);
						memcpy (saved_dst, dst_ip, ip_len);

						if (wg_tcp_rewrite_endpoints (pkt, pkt_len, saved_dst, src_port, saved_src, relay_port))
						{
							WG_LSO_INJECT_CTX ic;
							ic.addr = addr;
							ic.addr.Outbound = 0;
							ic.addr.IPChecksum = 1u;
							ic.addr.TCPChecksum = 1u;
							wg_tcp_segment_lso (pkt, pkt_len, 1480u, _app_wg_lso_inject_cb, &ic);
						}

						_r_obj_dereference (ptr_tunnel);
						continue;
					}

					// Non-SYN packet for an old pre-assignment TCP connection -> drop so app reconnects cleanly via exit node
					_r_obj_dereference (ptr_tunnel);
					continue;
				}
				else if (proto == IPPROTO_UDP && pkt_len >= ip_hdr_len + 8u)
				{
					size_t payload_len = pkt_len - ip_hdr_len - 8u;

					if (_app_wg_ts_udp_send (
						is_ipv6,
						src_ip,
						src_port,
						dst_ip,
						dst_port,
						addr.Network.IfIdx,
						addr.Network.SubIfIdx,
						ptr_tunnel->tunnel_hash,
						pkt + ip_hdr_len + 8u,
						payload_len,
						now_sec,
						scratch_buf,
						scratch_cap))
					{
						_InterlockedExchangeAdd64 (&ptr_tunnel->tx_bytes, (LONG64)payload_len);
						_r_obj_dereference (ptr_tunnel);
						continue;
					}
				}

				// Fallback if relay unavailable or non-TCP/UDP
				BOOLEAN ks = ptr_tunnel->is_killswitch;
				_r_obj_dereference (ptr_tunnel);

				if (!ks)
					wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);

				continue;
			}

			// TUNNEL_KIND_WIREGUARD
			BOOLEAN should_route = is_ipv6
				? wg_config_should_route_v6 (&ptr_tunnel->parsed, dst_ip)
				: wg_config_should_route_v4 (&ptr_tunnel->parsed, dst_ip);

			if (!should_route)
			{
				_r_obj_dereference (ptr_tunnel);
				wg_wd.Send (wg_hnetwork, pkt, pkt_len, NULL, &addr);
				continue;
			}

			const uint8_t *dns_override = NULL;

			if (proto == IPPROTO_UDP && dst_port == 53u)
			{
				if (!is_ipv6 && ptr_tunnel->parsed.dns_v4_count > 0)
					dns_override = ptr_tunnel->parsed.dns_v4[0];
				else if (is_ipv6 && ptr_tunnel->parsed.dns_v6_count > 0)
					dns_override = ptr_tunnel->parsed.dns_v6[0];
			}

			uint16_t mapped_port = 0;

			_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);

			PWG_NAT_ENTRY nat = _app_wg_nat_find_or_alloc_tbl (
				ptr_tunnel->nat_table,
				&ptr_tunnel->next_nat_port,
				proto,
				is_ipv6,
				src_ip,
				src_port,
				dst_ip,
				dst_port,
				addr.Network.IfIdx,
				addr.Network.SubIfIdx,
				now_sec
			);

			if (nat)
			{
				mapped_port = nat->mapped_port;

				if (dns_override)
				{
					memcpy (nat->dns_orig_ip, dst_ip, is_ipv6 ? 16u : 4u);
					nat->is_dns_rewritten = TRUE;
				}
				else
				{
					nat->is_dns_rewritten = FALSE;
				}
			}

			_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);

			if (mapped_port != 0)
			{
				const uint8_t *tunnel_ip = is_ipv6 ? ptr_tunnel->parsed.ipv6_addr : ptr_tunnel->parsed.ipv4_addr;

				if (wg_nat_rewrite_outbound (pkt, pkt_len, tunnel_ip, mapped_port, dns_override, ptr_tunnel->parsed.mtu))
				{
					if (proto == IPPROTO_TCP && pkt_len > ptr_tunnel->parsed.mtu)
					{
						WG_LSO_WG_CTX wc;
						wc.ptr_tunnel = ptr_tunnel;
						wc.wire_buf = scratch_buf;
						wc.wire_cap = scratch_cap;
						wg_tcp_segment_lso (pkt, pkt_len, ptr_tunnel->parsed.mtu, _app_wg_lso_wg_cb, &wc);
					}
					else
					{
						_app_wg_tunnel_send_ip (ptr_tunnel, pkt, pkt_len, scratch_buf, scratch_cap);
					}
				}
			}

			_r_obj_dereference (ptr_tunnel);
		}
	}

	_r_mem_free (scratch_buf);
	_r_mem_free (pkt);

	return STATUS_SUCCESS;
}

static BOOLEAN _app_wg_any_tunnel_needed ()
{
	PITEM_WG_TUNNEL ptr_tunnel;
	BOOLEAN needed = FALSE;

	if (!wg_tunnels_list)
		return FALSE;

	_r_queuedlock_acquireshared (&lock_wg_tunnels);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (wg_tunnels_list); i++)
	{
		ptr_tunnel = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, i);

		if (ptr_tunnel && ptr_tunnel->is_enabled)
		{
			needed = TRUE;
			break;
		}
	}

	_r_queuedlock_releaseshared (&lock_wg_tunnels);

	return needed;
}

static VOID _app_wg_start_engine ()
{
	R_ENVIRONMENT environment;

	_r_queuedlock_acquireexclusive (&lock_wg_engine);

	if (_InterlockedCompareExchange (&wg_engine_running, 0, 0))
	{
		_r_queuedlock_releaseexclusive (&lock_wg_engine);
		return;
	}

	if (!_app_wg_load_windivert ())
	{
		_r_queuedlock_releaseexclusive (&lock_wg_engine);
		return;
	}

	if (!wg_ts_tcp_flows)
		wg_ts_tcp_flows = (PWG_TS_TCP_FLOW)_r_mem_allocate (sizeof (WG_TS_TCP_FLOW) * WG_TS_TCP_FLOWS);

	if (!wg_ts_udp_flows)
		wg_ts_udp_flows = (PWG_TS_UDP_FLOW)_r_mem_allocate (sizeof (WG_TS_UDP_FLOW) * WG_TS_UDP_FLOWS);

	// Create transparent local TCP relay listeners (IPv4 + IPv6) for Tailscale exit node traffic
	{
		struct sockaddr_in sa4;
		struct sockaddr_in bound4;
		int len4 = (int)sizeof (bound4);

		wg_ts_tcp_v4_sock = socket (AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (wg_ts_tcp_v4_sock != INVALID_SOCKET)
		{
			int tcp_buf = 1024 * 1024;
			setsockopt (wg_ts_tcp_v4_sock, SOL_SOCKET, SO_RCVBUF, (const char *)&tcp_buf, (int)sizeof (tcp_buf));
			setsockopt (wg_ts_tcp_v4_sock, SOL_SOCKET, SO_SNDBUF, (const char *)&tcp_buf, (int)sizeof (tcp_buf));

			RtlZeroMemory (&sa4, sizeof (sa4));
			sa4.sin_family = AF_INET;
			sa4.sin_addr.s_addr = INADDR_ANY;
			sa4.sin_port = 0;

			if (bind (wg_ts_tcp_v4_sock, (const struct sockaddr *)&sa4, (int)sizeof (sa4)) == 0 &&
				listen (wg_ts_tcp_v4_sock, SOMAXCONN) == 0 &&
				getsockname (wg_ts_tcp_v4_sock, (struct sockaddr *)&bound4, &len4) == 0)
			{
				_InterlockedExchange (&wg_ts_tcp_port_v4, (LONG)ntohs (bound4.sin_port));
			}
			else
			{
				closesocket (wg_ts_tcp_v4_sock);
				wg_ts_tcp_v4_sock = INVALID_SOCKET;
			}
		}

		struct sockaddr_in6 sa6;
		struct sockaddr_in6 bound6;
		int len6 = (int)sizeof (bound6);

		wg_ts_tcp_v6_sock = socket (AF_INET6, SOCK_STREAM, IPPROTO_TCP);
		if (wg_ts_tcp_v6_sock != INVALID_SOCKET)
		{
			int v6only = 1;
			int tcp_buf = 1024 * 1024;
			setsockopt (wg_ts_tcp_v6_sock, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, (int)sizeof (v6only));
			setsockopt (wg_ts_tcp_v6_sock, SOL_SOCKET, SO_RCVBUF, (const char *)&tcp_buf, (int)sizeof (tcp_buf));
			setsockopt (wg_ts_tcp_v6_sock, SOL_SOCKET, SO_SNDBUF, (const char *)&tcp_buf, (int)sizeof (tcp_buf));

			RtlZeroMemory (&sa6, sizeof (sa6));
			sa6.sin6_family = AF_INET6;
			sa6.sin6_port = 0;

			if (bind (wg_ts_tcp_v6_sock, (const struct sockaddr *)&sa6, (int)sizeof (sa6)) == 0 &&
				listen (wg_ts_tcp_v6_sock, SOMAXCONN) == 0 &&
				getsockname (wg_ts_tcp_v6_sock, (struct sockaddr *)&bound6, &len6) == 0)
			{
				_InterlockedExchange (&wg_ts_tcp_port_v6, (LONG)ntohs (bound6.sin6_port));
			}
			else
			{
				closesocket (wg_ts_tcp_v6_sock);
				wg_ts_tcp_v6_sock = INVALID_SOCKET;
			}
		}
	}

	wg_hflow = wg_wd.Open ("tcp or udp", WINDIVERT_LAYER_FLOW, 0, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);

	if (wg_hflow == INVALID_HANDLE_VALUE)
	{
		_r_log (LOG_LEVEL_ERROR, NULL, L"WinDivertOpen", L"WINDIVERT_LAYER_FLOW", GetLastError ());
		_r_queuedlock_releaseexclusive (&lock_wg_engine);
		return;
	}

	// Capture ONLY outbound packets + inbound DNS replies (all other inbound traffic bypasses WinDivert at kernel line rate!)
	wg_hnetwork = wg_wd.Open ("!loopback and ((outbound and (tcp or udp or icmp or icmpv6)) or (inbound and udp.SrcPort == 53))", WINDIVERT_LAYER_NETWORK, 0, 0);

	if (wg_hnetwork == INVALID_HANDLE_VALUE)
	{
		_r_log (LOG_LEVEL_ERROR, NULL, L"WinDivertOpen", L"WINDIVERT_LAYER_NETWORK", GetLastError ());
		wg_wd.Close (wg_hflow);
		wg_hflow = INVALID_HANDLE_VALUE;
		_r_queuedlock_releaseexclusive (&lock_wg_engine);
		return;
	}

	if (wg_wd.SetParam)
	{
		wg_wd.SetParam (wg_hnetwork, WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
		wg_wd.SetParam (wg_hnetwork, WINDIVERT_PARAM_QUEUE_SIZE, 32 * 1024 * 1024);
		wg_wd.SetParam (wg_hnetwork, WINDIVERT_PARAM_QUEUE_TIME, 4000);
		wg_wd.SetParam (wg_hflow, WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
	}

	_InterlockedExchange (&wg_engine_running, 1);

	{
		R_ENVIRONMENT flow_env;
		_r_sys_setenvironment (&flow_env, THREAD_PRIORITY_TIME_CRITICAL, IoPriorityHigh, MEMORY_PRIORITY_NORMAL);
		if (NT_SUCCESS (_r_sys_createthread (&wg_hflow_thread, NtCurrentProcess (), &_app_wg_flow_thread, NULL, &flow_env, L"WgFlowMonitor")) && wg_hflow_thread)
			NtResumeThread (wg_hflow_thread, NULL);
	}

	_r_sys_setenvironment (&environment, THREAD_PRIORITY_HIGHEST, IoPriorityHigh, MEMORY_PRIORITY_NORMAL);

	if (NT_SUCCESS (_r_sys_createthread (&wg_hnetwork_thread, NtCurrentProcess (), &_app_wg_network_thread, NULL, &environment, L"WgPacketRouter")) && wg_hnetwork_thread)
		NtResumeThread (wg_hnetwork_thread, NULL);

	if (wg_ts_tcp_v4_sock != INVALID_SOCKET &&
		NT_SUCCESS (_r_sys_createthread (&wg_hts_tcp_v4_thread, NtCurrentProcess (), &_app_wg_ts_tcp_accept_thread, NULL, &environment, L"WgTsTcpV4")) &&
		wg_hts_tcp_v4_thread)
	{
		NtResumeThread (wg_hts_tcp_v4_thread, NULL);
	}

	if (wg_ts_tcp_v6_sock != INVALID_SOCKET &&
		NT_SUCCESS (_r_sys_createthread (&wg_hts_tcp_v6_thread, NtCurrentProcess (), &_app_wg_ts_tcp_accept_thread, (PVOID)1, &environment, L"WgTsTcpV6")) &&
		wg_hts_tcp_v6_thread)
	{
		NtResumeThread (wg_hts_tcp_v6_thread, NULL);
	}

	// Create single local UDP socket talking to tsnet_bridge.exe's UDP relay (4 MB buffers + 250ms timeout)
	wg_ts_udp_sock = socket (AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (wg_ts_udp_sock != INVALID_SOCKET)
	{
		int udp_buf = 4 * 1024 * 1024;
		DWORD rcv_to = 250;
		setsockopt (wg_ts_udp_sock, SOL_SOCKET, SO_RCVBUF, (const char *)&udp_buf, (int)sizeof (udp_buf));
		setsockopt (wg_ts_udp_sock, SOL_SOCKET, SO_SNDBUF, (const char *)&udp_buf, (int)sizeof (udp_buf));
		setsockopt (wg_ts_udp_sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rcv_to, (int)sizeof (rcv_to));

		struct sockaddr_in ubind;
		RtlZeroMemory (&ubind, sizeof (ubind));
		ubind.sin_family = AF_INET;
		ubind.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
		ubind.sin_port = 0;

		if (bind (wg_ts_udp_sock, (const struct sockaddr *)&ubind, (int)sizeof (ubind)) == 0 &&
			NT_SUCCESS (_r_sys_createthread (&wg_hts_udp_thread, NtCurrentProcess (), &_app_wg_ts_udp_recv_thread, NULL, &environment, L"WgTsUdpRecv")) &&
			wg_hts_udp_thread)
		{
			NtResumeThread (wg_hts_udp_thread, NULL);
		}
		else
		{
			closesocket (wg_ts_udp_sock);
			wg_ts_udp_sock = INVALID_SOCKET;
		}
	}

	_r_queuedlock_releaseexclusive (&lock_wg_engine);
}

static VOID _app_wg_stop_engine ()
{
	HANDLE hf_thread = NULL, hn_thread = NULL;
	HANDLE ht4_thread = NULL, ht6_thread = NULL, hu_thread = NULL;

	_r_queuedlock_acquireexclusive (&lock_wg_engine);

	if (!_InterlockedExchange (&wg_engine_running, 0))
	{
		_r_queuedlock_releaseexclusive (&lock_wg_engine);
		return;
	}

	if (wg_hflow != INVALID_HANDLE_VALUE)
		wg_wd.Shutdown (wg_hflow, WINDIVERT_SHUTDOWN_BOTH);

	if (wg_hnetwork != INVALID_HANDLE_VALUE)
		wg_wd.Shutdown (wg_hnetwork, WINDIVERT_SHUTDOWN_BOTH);

	_InterlockedExchange (&wg_ts_tcp_port_v4, 0);
	_InterlockedExchange (&wg_ts_tcp_port_v6, 0);

	if (wg_ts_tcp_v4_sock != INVALID_SOCKET)
	{
		closesocket (wg_ts_tcp_v4_sock);
		wg_ts_tcp_v4_sock = INVALID_SOCKET;
	}

	if (wg_ts_tcp_v6_sock != INVALID_SOCKET)
	{
		closesocket (wg_ts_tcp_v6_sock);
		wg_ts_tcp_v6_sock = INVALID_SOCKET;
	}

	if (wg_ts_udp_sock != INVALID_SOCKET)
	{
		closesocket (wg_ts_udp_sock);
		wg_ts_udp_sock = INVALID_SOCKET;
	}

	hf_thread = wg_hflow_thread;
	hn_thread = wg_hnetwork_thread;
	ht4_thread = wg_hts_tcp_v4_thread;
	ht6_thread = wg_hts_tcp_v6_thread;
	hu_thread = wg_hts_udp_thread;

	wg_hflow_thread = NULL;
	wg_hnetwork_thread = NULL;
	wg_hts_tcp_v4_thread = NULL;
	wg_hts_tcp_v6_thread = NULL;
	wg_hts_udp_thread = NULL;

	_r_queuedlock_releaseexclusive (&lock_wg_engine);

	HANDLE to_wait[5] = {hf_thread, hn_thread, ht4_thread, ht6_thread, hu_thread};
	for (int i = 0; i < 5; i++)
	{
		if (to_wait[i])
		{
			WaitForSingleObject (to_wait[i], 3000);
			NtClose (to_wait[i]);
		}
	}

	if (wg_ts_udp_flows)
	{
		_r_queuedlock_acquireexclusive (&lock_wg_ts_udp);
		for (ULONG i = 0; i < WG_TS_UDP_FLOWS; i++)
			wg_ts_udp_flows[i].in_use = FALSE;
		_r_queuedlock_releaseexclusive (&lock_wg_ts_udp);
	}

	_r_queuedlock_acquireexclusive (&lock_wg_engine);

	if (wg_hflow != INVALID_HANDLE_VALUE)
	{
		wg_wd.Close (wg_hflow);
		wg_hflow = INVALID_HANDLE_VALUE;
	}

	if (wg_hnetwork != INVALID_HANDLE_VALUE)
	{
		wg_wd.Close (wg_hnetwork);
		wg_hnetwork = INVALID_HANDLE_VALUE;
	}

	_r_queuedlock_releaseexclusive (&lock_wg_engine);
}

static VOID _app_wg_ensure_engine_state ()
{
	if (_app_wg_any_tunnel_needed ())
		_app_wg_start_engine ();
	else
		_app_wg_stop_engine ();
}

//
// Public lifecycle & tunnel CRUD API
//

VOID _app_wg_initialize ()
{
	WSADATA wsa_data;

	wg_my_pid = GetCurrentProcessId ();
	WSAStartup (MAKEWORD (2, 2), &wsa_data);

	if (!wg_tunnels_list)
		wg_tunnels_list = _r_obj_createlist (0x08, &_r_obj_dereference);
}

VOID _app_wg_clear ()
{
	PR_LIST to_stop;
	PITEM_WG_TUNNEL ptr_tunnel;

	if (!wg_tunnels_list)
		return;

	to_stop = _r_obj_createlist (0x08, &_r_obj_dereference);

	_r_queuedlock_acquireexclusive (&lock_wg_tunnels);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (wg_tunnels_list); i++)
	{
		ptr_tunnel = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, i);

		if (ptr_tunnel)
			_r_obj_addlistitem (to_stop, _r_obj_reference (ptr_tunnel), NULL);
	}

	_r_obj_clearlist (wg_tunnels_list);
	_InterlockedExchange (&wg_default_tunnel_hash, 0);

	_r_queuedlock_releaseexclusive (&lock_wg_tunnels);

	BOOLEAN had_ts_active = FALSE;

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (to_stop); i++)
	{
		ptr_tunnel = (PITEM_WG_TUNNEL)_r_obj_getlistitem (to_stop, i);

		if (ptr_tunnel)
		{
			if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE && ptr_tunnel->is_enabled)
				had_ts_active = TRUE;

			_app_wg_stop_tunnel (ptr_tunnel);
		}
	}

	_r_obj_dereference (to_stop);
	_app_wg_stop_engine ();

	if (had_ts_active)
		_app_ts_set_exit_node_cli (NULL);

	_r_queuedlock_acquireexclusive (&lock_wg_rules);
	_app_wg_free_compiled_rules_locked ();
	_r_queuedlock_releaseexclusive (&lock_wg_rules);
}

VOID _app_wg_uninitialize ()
{
	_app_wg_clear ();
	_app_ts_shutdown ();

	SAFE_DELETE_MEMORY (wg_ts_tcp_flows);
	SAFE_DELETE_MEMORY (wg_ts_udp_flows);

	if (wg_wd.hmodule)
	{
		FreeLibrary (wg_wd.hmodule);
		RtlZeroMemory (&wg_wd, sizeof (wg_wd));
	}

	WSACleanup ();
}

_Ret_maybenull_
PITEM_WG_TUNNEL _app_wg_addtunnel (
	_In_ PR_STRING name,
	_In_ PR_STRING config_text,
	_In_ BOOLEAN is_enabled,
	_In_ BOOLEAN is_killswitch,
	_Out_opt_ PR_STRING_PTR out_error
)
{
	WG_PARSED_CONFIG parsed;
	PITEM_WG_TUNNEL ptr_tunnel;
	ULONG hash;

	if (out_error)
		*out_error = NULL;

	if (!wg_tunnels_list || _r_obj_isstringempty (name))
	{
		if (out_error)
			*out_error = _r_obj_createstring (L"Tunnel name cannot be empty.");
		return NULL;
	}

	if (!_app_wg_parse_wide_config (config_text, &parsed, out_error))
		return NULL;

	hash = _r_str_gethash (&name->sr, TRUE);

	_r_queuedlock_acquireexclusive (&lock_wg_tunnels);

	if (_r_obj_getlistsize (wg_tunnels_list) >= WG_TUNNELS_MAX)
	{
		_r_queuedlock_releaseexclusive (&lock_wg_tunnels);

		if (out_error)
			*out_error = _r_obj_createstring (L"Maximum number of tunnels reached.");

		return NULL;
	}

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (wg_tunnels_list); i++)
	{
		PITEM_WG_TUNNEL existing = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, i);

		if (existing && existing->tunnel_hash == hash)
		{
			_r_queuedlock_releaseexclusive (&lock_wg_tunnels);

			if (out_error)
				*out_error = _r_obj_createstring (L"A tunnel with this name already exists.");

			return NULL;
		}
	}

	ptr_tunnel = (PITEM_WG_TUNNEL)_r_obj_allocate (sizeof (ITEM_WG_TUNNEL), &_app_wg_dereferencetunnel);
	ptr_tunnel->kind = TUNNEL_KIND_WIREGUARD;
	ptr_tunnel->name = _r_obj_reference (name);
	ptr_tunnel->config_text = _r_obj_reference (config_text);
	ptr_tunnel->tunnel_hash = hash;
	ptr_tunnel->parsed = parsed;
	ptr_tunnel->udp_socket = INVALID_SOCKET;
	ptr_tunnel->next_nat_port = 40000u;
	ptr_tunnel->is_enabled = is_enabled;
	ptr_tunnel->is_killswitch = is_killswitch;
	_r_queuedlock_initialize (&ptr_tunnel->lock);

	_app_wg_format_parsed_strings (ptr_tunnel);

	_r_obj_addlistitem (wg_tunnels_list, _r_obj_reference (ptr_tunnel), NULL);

	_r_queuedlock_releaseexclusive (&lock_wg_tunnels);

	return ptr_tunnel;
}

VOID _app_wg_sync_tailscale_nodes (
	_In_opt_ HWND hwnd,
	_In_ const TS_STATUS *ts_status
)
{
	WCHAR self_ip_w[64] = {0};

	if (!wg_tunnels_list || !ts_status)
		return;

	if (ts_status->has_self_ipv4)
	{
		_r_str_printf (
			self_ip_w,
			RTL_NUMBER_OF (self_ip_w),
			L"%u.%u.%u.%u",
			ts_status->self_ipv4[0],
			ts_status->self_ipv4[1],
			ts_status->self_ipv4[2],
			ts_status->self_ipv4[3]
		);
	}
	else if (ts_status->has_self_ipv6)
	{
		InetNtopW (AF_INET6, ts_status->self_ipv6, self_ip_w, RTL_NUMBER_OF (self_ip_w));
	}

	_r_queuedlock_acquireexclusive (&lock_wg_tunnels);

	for (size_t i = 0; i < ts_status->exit_node_count; i++)
	{
		const TS_EXIT_NODE *node = &ts_status->exit_nodes[i];
		char display_a[256] = {0};
		WCHAR display_w[256] = {0};
		WCHAR peer_ip_w[64] = {0};
		PR_STRING full_name;
		ULONG hash;
		PITEM_WG_TUNNEL existing = NULL;

		ts_format_exit_node_name (node, display_a, sizeof (display_a));
		MultiByteToWideChar (CP_UTF8, 0, display_a, -1, display_w, RTL_NUMBER_OF (display_w));

		full_name = _r_format_string (L"[TS] %s", display_w);
		hash = _r_str_gethash (&full_name->sr, TRUE);

		if (node->has_ipv4)
		{
			_r_str_printf (
				peer_ip_w,
				RTL_NUMBER_OF (peer_ip_w),
				L"%u.%u.%u.%u",
				node->ipv4[0],
				node->ipv4[1],
				node->ipv4[2],
				node->ipv4[3]
			);
		}
		else if (node->has_ipv6)
		{
			InetNtopW (AF_INET6, node->ipv6, peer_ip_w, RTL_NUMBER_OF (peer_ip_w));
		}

		for (ULONG_PTR j = 0; j < _r_obj_getlistsize (wg_tunnels_list); j++)
		{
			PITEM_WG_TUNNEL t = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, j);

			if (t && t->kind == TUNNEL_KIND_TAILSCALE && t->tunnel_hash == hash)
			{
				existing = t;
				break;
			}
		}

		if (existing)
		{
			_r_queuedlock_acquireexclusive (&existing->lock);
			_r_obj_movereference ((PVOID_PTR)&existing->ts_exit_node_ip, _r_obj_createstring (peer_ip_w));
			_r_obj_movereference ((PVOID_PTR)&existing->endpoint_str, _r_obj_createstring (peer_ip_w));
			_r_obj_movereference ((PVOID_PTR)&existing->address_str, _r_obj_createstring (self_ip_w[0] ? self_ip_w : L"-"));
			existing->ts_is_online = node->is_online ? TRUE : FALSE;
			existing->is_enabled = node->is_active ? TRUE : FALSE;
			existing->is_running = (node->is_active && ts_status->is_running) ? TRUE : FALSE;
			_InterlockedExchange64 (&existing->rx_bytes, (LONG64)node->rx_bytes);
			_InterlockedExchange64 (&existing->tx_bytes, (LONG64)node->tx_bytes);
			_InterlockedExchange (&existing->state, node->is_active ? (node->is_online ? WG_STATE_CONNECTED : WG_STATE_CONNECTING) : WG_STATE_DISABLED);
			_r_queuedlock_releaseexclusive (&existing->lock);
		}
		else if (_r_obj_getlistsize (wg_tunnels_list) < WG_TUNNELS_MAX)
		{
			PITEM_WG_TUNNEL t = (PITEM_WG_TUNNEL)_r_obj_allocate (sizeof (ITEM_WG_TUNNEL), &_app_wg_dereferencetunnel);
			t->kind = TUNNEL_KIND_TAILSCALE;
			t->name = _r_obj_reference (full_name);
			t->tunnel_hash = hash;
			t->udp_socket = INVALID_SOCKET;
			t->ts_exit_node_ip = _r_obj_createstring (peer_ip_w);
			t->endpoint_str = _r_obj_createstring (peer_ip_w);
			t->address_str = _r_obj_createstring (self_ip_w[0] ? self_ip_w : L"-");
			t->ts_is_online = node->is_online ? TRUE : FALSE;
			t->is_enabled = node->is_active ? TRUE : FALSE;
			t->is_running = (node->is_active && ts_status->is_running) ? TRUE : FALSE;
			t->is_killswitch = TRUE;
			t->rx_bytes = (LONG64)node->rx_bytes;
			t->tx_bytes = (LONG64)node->tx_bytes;
			t->state = node->is_active ? (node->is_online ? WG_STATE_CONNECTED : WG_STATE_CONNECTING) : WG_STATE_DISABLED;
			_r_queuedlock_initialize (&t->lock);

			_r_obj_addlistitem (wg_tunnels_list, t, NULL);
		}

		_r_obj_dereference (full_name);
	}

	_r_queuedlock_releaseexclusive (&lock_wg_tunnels);

	_app_wg_ensure_engine_state ();

	if (hwnd)
		PostMessageW (hwnd, WM_COMMAND, MAKEWPARAM (IDM_TS_SYNCED, 0), 0);
}

BOOLEAN _app_wg_updatetunnel (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel,
	_In_ PR_STRING name,
	_In_ PR_STRING config_text,
	_In_ BOOLEAN is_enabled,
	_In_ BOOLEAN is_killswitch,
	_Out_opt_ PR_STRING_PTR out_error
)
{
	WG_PARSED_CONFIG parsed;
	ULONG old_hash, new_hash;
	BOOLEAN was_running;

	if (out_error)
		*out_error = NULL;

	if (!ptr_tunnel || ptr_tunnel->kind != TUNNEL_KIND_WIREGUARD || _r_obj_isstringempty (name))
	{
		if (out_error)
			*out_error = _r_obj_createstring (L"Tunnel name cannot be empty.");
		return FALSE;
	}

	if (!_app_wg_parse_wide_config (config_text, &parsed, out_error))
		return FALSE;

	old_hash = ptr_tunnel->tunnel_hash;
	new_hash = _r_str_gethash (&name->sr, TRUE);

	if (new_hash != old_hash)
	{
		_r_queuedlock_acquireshared (&lock_wg_tunnels);

		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (wg_tunnels_list); i++)
		{
			PITEM_WG_TUNNEL existing = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, i);

			if (existing && existing != ptr_tunnel && existing->tunnel_hash == new_hash)
			{
				_r_queuedlock_releaseshared (&lock_wg_tunnels);

				if (out_error)
					*out_error = _r_obj_createstring (L"A tunnel with this name already exists.");

				return FALSE;
			}
		}

		_r_queuedlock_releaseshared (&lock_wg_tunnels);
	}

	was_running = ptr_tunnel->is_running;

	if (was_running)
		_app_wg_stop_tunnel (ptr_tunnel);

	_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);

	_r_obj_movereference ((PVOID_PTR)&ptr_tunnel->name, _r_obj_reference (name));
	_r_obj_movereference ((PVOID_PTR)&ptr_tunnel->config_text, _r_obj_reference (config_text));
	ptr_tunnel->tunnel_hash = new_hash;
	ptr_tunnel->parsed = parsed;
	ptr_tunnel->is_enabled = is_enabled;
	ptr_tunnel->is_killswitch = is_killswitch;
	ptr_tunnel->endpoint_resolved = FALSE;
	_app_wg_format_parsed_strings (ptr_tunnel);

	_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);

	if (new_hash != old_hash)
	{
		PITEM_APP ptr_app = NULL;
		ULONG_PTR enum_key = 0;

		_InterlockedCompareExchange (&wg_default_tunnel_hash, (LONG)new_hash, (LONG)old_hash);

		_r_queuedlock_acquireshared (&lock_apps);

		while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&ptr_app, NULL, &enum_key))
		{
			if (ptr_app->wg_mode == WG_APP_MODE_TUNNEL && ptr_app->wg_tunnel_hash == old_hash)
			{
				ptr_app->wg_tunnel_hash = new_hash;
				_r_obj_movereference ((PVOID_PTR)&ptr_app->wg_tunnel_name, _r_obj_reference (name));
			}
		}

		_r_queuedlock_releaseshared (&lock_apps);

		_r_queuedlock_acquireshared (&lock_rules);

		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (rules_list); i++)
		{
			PITEM_RULE ptr_rule = (PITEM_RULE)_r_obj_getlistitem (rules_list, i);

			if (ptr_rule && ptr_rule->wg_mode == WG_APP_MODE_TUNNEL && ptr_rule->wg_tunnel_hash == old_hash)
			{
				ptr_rule->wg_tunnel_hash = new_hash;
				_r_obj_movereference ((PVOID_PTR)&ptr_rule->wg_tunnel_name, _r_obj_reference (name));
			}
		}

		_r_queuedlock_releaseshared (&lock_rules);
		_app_wg_rebuild_rules ();
	}

	if (is_enabled)
	{
		_app_wg_ensure_engine_state ();

		_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
		_app_wg_start_tunnel_locked (ptr_tunnel);
		_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
	}
	else
	{
		_app_wg_ensure_engine_state ();
	}

	return TRUE;
}

BOOLEAN _app_wg_removetunnel (
	_In_opt_ HWND hwnd,
	_In_ ULONG tunnel_hash
)
{
	PITEM_WG_TUNNEL ptr_tunnel = NULL;
	ULONG_PTR found_idx = SIZE_MAX;

	if (!wg_tunnels_list)
		return FALSE;

	_r_queuedlock_acquireexclusive (&lock_wg_tunnels);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (wg_tunnels_list); i++)
	{
		PITEM_WG_TUNNEL item = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, i);

		if (item && item->tunnel_hash == tunnel_hash)
		{
			// Tailscale exit nodes are managed by Tailnet discovery; disable instead of deleting if needed
			if (item->kind == TUNNEL_KIND_TAILSCALE)
			{
				_r_queuedlock_releaseexclusive (&lock_wg_tunnels);
				return FALSE;
			}

			ptr_tunnel = _r_obj_reference (item);
			found_idx = i;
			break;
		}
	}

	if (found_idx != SIZE_MAX)
		_r_obj_removelistitems (wg_tunnels_list, found_idx, 1);

	_r_queuedlock_releaseexclusive (&lock_wg_tunnels);

	if (!ptr_tunnel)
		return FALSE;

	_InterlockedCompareExchange (&wg_default_tunnel_hash, 0, (LONG)tunnel_hash);

	_app_wg_stop_tunnel (ptr_tunnel);
	_r_obj_dereference (ptr_tunnel);

	_app_wg_ensure_engine_state ();

	if (hwnd && _wfp_isfiltersinstalled ())
		_app_changefilters (hwnd, TRUE, FALSE);

	return TRUE;
}

_Ret_maybenull_
PITEM_WG_TUNNEL _app_wg_gettunnelbyhash (
	_In_ ULONG tunnel_hash
)
{
	PITEM_WG_TUNNEL result = NULL;

	if (!wg_tunnels_list || tunnel_hash == 0)
		return NULL;

	_r_queuedlock_acquireshared (&lock_wg_tunnels);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (wg_tunnels_list); i++)
	{
		PITEM_WG_TUNNEL item = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, i);

		if (item && item->tunnel_hash == tunnel_hash)
		{
			result = _r_obj_reference (item);
			break;
		}
	}

	_r_queuedlock_releaseshared (&lock_wg_tunnels);

	return result;
}

_Ret_maybenull_
PITEM_WG_TUNNEL _app_wg_gettunnelbyindex (
	_In_ ULONG_PTR index
)
{
	PITEM_WG_TUNNEL result = NULL;

	if (!wg_tunnels_list)
		return NULL;

	_r_queuedlock_acquireshared (&lock_wg_tunnels);

	if (index < _r_obj_getlistsize (wg_tunnels_list))
	{
		PITEM_WG_TUNNEL item = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, index);

		if (item)
			result = _r_obj_reference (item);
	}

	_r_queuedlock_releaseshared (&lock_wg_tunnels);

	return result;
}

ULONG_PTR _app_wg_gettunnelcount ()
{
	ULONG_PTR count = 0;

	if (!wg_tunnels_list)
		return 0;

	_r_queuedlock_acquireshared (&lock_wg_tunnels);
	count = _r_obj_getlistsize (wg_tunnels_list);
	_r_queuedlock_releaseshared (&lock_wg_tunnels);

	return count;
}

BOOLEAN _app_wg_settunnelenabled (
	_In_opt_ HWND hwnd,
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel,
	_In_ BOOLEAN is_enabled
)
{
	if (!ptr_tunnel)
		return FALSE;

	if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE)
	{
		if (is_enabled)
		{
			PR_STRING target_ip = NULL;

			_r_queuedlock_acquireshared (&ptr_tunnel->lock);
			if (ptr_tunnel->ts_exit_node_ip)
				target_ip = _r_obj_reference (ptr_tunnel->ts_exit_node_ip);
			_r_queuedlock_releaseshared (&ptr_tunnel->lock);

			if (!target_ip || !_app_ts_set_exit_node_cli (target_ip->buffer))
			{
				if (target_ip)
					_r_obj_dereference (target_ip);

				_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
				_r_obj_movereference ((PVOID_PTR)&ptr_tunnel->error_str, _r_obj_createstring (L"Failed to activate Tailscale exit node"));
				_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
				_InterlockedExchange (&ptr_tunnel->state, WG_STATE_ERROR);
				return FALSE;
			}

			_r_obj_dereference (target_ip);

			// Only one Tailscale exit node is active in tailscaled at a time; uncheck other TS nodes
			_r_queuedlock_acquireshared (&lock_wg_tunnels);

			for (ULONG_PTR i = 0; i < _r_obj_getlistsize (wg_tunnels_list); i++)
			{
				PITEM_WG_TUNNEL other = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, i);

				if (other && other != ptr_tunnel && other->kind == TUNNEL_KIND_TAILSCALE)
				{
					other->is_enabled = FALSE;
					other->is_running = FALSE;
					_InterlockedExchange (&other->state, WG_STATE_DISABLED);
				}
			}

			_r_queuedlock_releaseshared (&lock_wg_tunnels);

			ptr_tunnel->is_enabled = TRUE;
			ptr_tunnel->is_running = TRUE;
			_InterlockedExchange (&ptr_tunnel->state, ptr_tunnel->ts_is_online ? WG_STATE_CONNECTED : WG_STATE_CONNECTING);

			_app_wg_ensure_engine_state ();
		}
		else
		{
			_app_ts_set_exit_node_cli (NULL);

			ptr_tunnel->is_enabled = FALSE;
			ptr_tunnel->is_running = FALSE;
			_InterlockedExchange (&ptr_tunnel->state, WG_STATE_DISABLED);

			_app_wg_ensure_engine_state ();
		}

		if (hwnd)
		{
			_app_wg_listview_populate (hwnd);

			if (_wfp_isfiltersinstalled ())
				_app_changefilters (hwnd, TRUE, FALSE);
		}

		return TRUE;
	}

	// TUNNEL_KIND_WIREGUARD
	ptr_tunnel->is_enabled = is_enabled;

	if (is_enabled)
	{
		TS_ADAPTER_INFO ad;
		_app_ts_detect_adapters (NULL, &ad);
		_app_wg_ensure_engine_state ();

		_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
		_app_wg_start_tunnel_locked (ptr_tunnel);
		_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
	}
	else
	{
		_app_wg_stop_tunnel (ptr_tunnel);
		_app_wg_ensure_engine_state ();
	}

	if (hwnd && _wfp_isfiltersinstalled ())
		_app_changefilters (hwnd, TRUE, FALSE);

	return TRUE;
}

VOID _app_wg_setdefaulttunnel (
	_In_opt_ HWND hwnd,
	_In_ ULONG tunnel_hash
)
{
	_InterlockedExchange (&wg_default_tunnel_hash, (LONG)tunnel_hash);

	if (hwnd && _wfp_isfiltersinstalled ())
		_app_changefilters (hwnd, TRUE, FALSE);
}

ULONG _app_wg_getdefaulttunnel ()
{
	return (ULONG)_InterlockedCompareExchange (&wg_default_tunnel_hash, 0, 0);
}

VOID _app_wg_syncall (
	_In_opt_ HWND hwnd
)
{
	PR_LIST enabled_tunnels;
	PITEM_WG_TUNNEL ptr_tunnel;
	TS_ADAPTER_INFO ad;

	if (!wg_tunnels_list)
		return;

	_app_ts_detect_adapters (NULL, &ad);
	_app_wg_rebuild_rules ();

	enabled_tunnels = _r_obj_createlist (0x08, &_r_obj_dereference);

	_r_queuedlock_acquireshared (&lock_wg_tunnels);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (wg_tunnels_list); i++)
	{
		ptr_tunnel = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, i);

		if (ptr_tunnel && ptr_tunnel->kind == TUNNEL_KIND_WIREGUARD && ptr_tunnel->is_enabled && !ptr_tunnel->is_running)
			_r_obj_addlistitem (enabled_tunnels, _r_obj_reference (ptr_tunnel), NULL);
	}

	_r_queuedlock_releaseshared (&lock_wg_tunnels);

	_app_wg_ensure_engine_state ();

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (enabled_tunnels); i++)
	{
		ptr_tunnel = (PITEM_WG_TUNNEL)_r_obj_getlistitem (enabled_tunnels, i);

		if (ptr_tunnel)
		{
			_r_queuedlock_acquireexclusive (&ptr_tunnel->lock);
			_app_wg_start_tunnel_locked (ptr_tunnel);
			_r_queuedlock_releaseexclusive (&ptr_tunnel->lock);
		}
	}

	_r_obj_dereference (enabled_tunnels);

	if (hwnd)
		_app_wg_listview_populate (hwnd);

	// Discover Tailscale exit nodes asynchronously in the background
	_app_ts_refresh_async (hwnd);
}

//
// Per-app & Per-rule assignment & kill-switch / WFP helpers
//

static VOID _app_wg_maybe_release_unused_tailscale (
	_In_opt_ HWND hwnd,
	_In_ ULONG old_tunnel_hash
)
{
	PITEM_WG_TUNNEL old_tunnel;

	if (old_tunnel_hash == 0 || old_tunnel_hash == _app_wg_getdefaulttunnel ())
		return;

	old_tunnel = _app_wg_gettunnelbyhash (old_tunnel_hash);

	if (!old_tunnel)
		return;

	if (old_tunnel->kind == TUNNEL_KIND_TAILSCALE &&
		old_tunnel->is_enabled &&
		_app_wg_countassignedapps (old_tunnel_hash) == 0 &&
		_app_wg_countassignedrules (old_tunnel_hash) == 0)
	{
		_app_wg_settunnelenabled (hwnd, old_tunnel, FALSE);
	}

	_r_obj_dereference (old_tunnel);
}

VOID _app_wg_setapptunnel (
	_In_opt_ HWND hwnd,
	_Inout_ PITEM_APP ptr_app,
	_In_ ENUM_WG_APP_MODE mode,
	_In_ ULONG tunnel_hash
)
{
	PITEM_WG_TUNNEL ptr_tunnel = NULL;
	ULONG prev_hash;

	if (!ptr_app)
		return;

	prev_hash = (ptr_app->wg_mode == WG_APP_MODE_TUNNEL) ? ptr_app->wg_tunnel_hash : 0;

	ptr_app->wg_mode = (UINT8)mode;

	if (mode == WG_APP_MODE_TUNNEL && tunnel_hash != 0)
	{
		ptr_tunnel = _app_wg_gettunnelbyhash (tunnel_hash);
		ptr_app->wg_tunnel_hash = tunnel_hash;

		if (ptr_tunnel)
		{
			_r_obj_movereference ((PVOID_PTR)&ptr_app->wg_tunnel_name, _r_obj_reference (ptr_tunnel->name));
			_r_obj_dereference (ptr_tunnel);
		}
	}
	else
	{
		ptr_app->wg_tunnel_hash = 0;
		_r_obj_clearreference ((PVOID_PTR)&ptr_app->wg_tunnel_name);
	}

	if (prev_hash != 0 && prev_hash != ptr_app->wg_tunnel_hash)
		_app_wg_maybe_release_unused_tailscale (hwnd, prev_hash);

	if (hwnd && _wfp_isfiltersinstalled ())
	{
		PR_LIST apps = _r_obj_createlist (1, NULL);
		_r_obj_addlistitem (apps, ptr_app, NULL);
		_wfp_createappfilters (_wfp_getenginehandle (), apps, DBG_ARG, FALSE);
		_r_obj_dereference (apps);
	}
}

VOID _app_wg_setruletunnel (
	_In_opt_ HWND hwnd,
	_Inout_ PITEM_RULE ptr_rule,
	_In_ ENUM_WG_APP_MODE mode,
	_In_ ULONG tunnel_hash
)
{
	PITEM_WG_TUNNEL ptr_tunnel = NULL;
	ULONG prev_hash;

	if (!ptr_rule)
		return;

	prev_hash = (ptr_rule->wg_mode == WG_APP_MODE_TUNNEL) ? ptr_rule->wg_tunnel_hash : 0;

	ptr_rule->wg_mode = (UINT8)mode;

	if (mode == WG_APP_MODE_TUNNEL && tunnel_hash != 0)
	{
		ptr_tunnel = _app_wg_gettunnelbyhash (tunnel_hash);
		ptr_rule->wg_tunnel_hash = tunnel_hash;

		if (ptr_tunnel)
		{
			_r_obj_movereference ((PVOID_PTR)&ptr_rule->wg_tunnel_name, _r_obj_reference (ptr_tunnel->name));
			_r_obj_dereference (ptr_tunnel);
		}
	}
	else
	{
		ptr_rule->wg_tunnel_hash = 0;
		_r_obj_clearreference ((PVOID_PTR)&ptr_rule->wg_tunnel_name);
	}

	_app_wg_rebuild_rules ();

	if (prev_hash != 0 && prev_hash != ptr_rule->wg_tunnel_hash)
		_app_wg_maybe_release_unused_tailscale (hwnd, prev_hash);
}

BOOLEAN _app_wg_isappkillswitched (
	_In_ PITEM_APP ptr_app
)
{
	PITEM_WG_TUNNEL ptr_tunnel;
	ULONG target_hash;
	BOOLEAN killswitched = FALSE;

	if (!ptr_app || ptr_app->app_hash == config.my_hash || _app_ts_is_tailscale_app (ptr_app->app_hash))
		return FALSE;

	if (ptr_app->wg_mode == WG_APP_MODE_BYPASS)
		return FALSE;

	if (ptr_app->wg_mode == WG_APP_MODE_DEFAULT)
	{
		target_hash = _app_wg_getdefaulttunnel ();

		if (target_hash == 0)
			return FALSE;
	}
	else
	{
		target_hash = ptr_app->wg_tunnel_hash;

		if (target_hash == 0)
			return FALSE;
	}

	ptr_tunnel = _app_wg_gettunnelbyhash (target_hash);

	if (!ptr_tunnel)
		return (ptr_app->wg_mode == WG_APP_MODE_TUNNEL);

	if (ptr_tunnel->is_killswitch && (!ptr_tunnel->is_enabled || !ptr_tunnel->is_running))
		killswitched = TRUE;

	_r_obj_dereference (ptr_tunnel);

	return killswitched;
}

static PR_STRING _app_wg_format_mode_display (
	_In_ UINT8 wg_mode,
	_In_ ULONG wg_tunnel_hash,
	_In_opt_ PR_STRING wg_tunnel_name,
	_In_ BOOLEAN show_global_default
)
{
	PITEM_WG_TUNNEL ptr_tunnel;
	ULONG def_hash;

	if (wg_mode == WG_APP_MODE_BYPASS)
		return _r_obj_createstring (_r_locale_getstring (IDS_WG_BYPASS));

	if (wg_mode == WG_APP_MODE_TUNNEL && wg_tunnel_hash != 0)
	{
		ptr_tunnel = _app_wg_gettunnelbyhash (wg_tunnel_hash);

		if (ptr_tunnel)
		{
			PR_STRING str;

			if (ptr_tunnel->is_enabled && ptr_tunnel->is_running)
				str = _r_obj_reference (ptr_tunnel->name);
			else if (_InterlockedCompareExchange (&ptr_tunnel->state, 0, 0) == WG_STATE_ERROR)
				str = _r_format_string (L"%s (error)", ptr_tunnel->name->buffer);
			else if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE && ptr_tunnel->ts_is_online)
				str = _r_format_string (L"%s (standby)", ptr_tunnel->name->buffer);
			else
				str = _r_format_string (L"%s (off)", ptr_tunnel->name->buffer);

			_r_obj_dereference (ptr_tunnel);
			return str;
		}

		if (!_r_obj_isstringempty (wg_tunnel_name))
			return _r_format_string (L"%s (offline)", wg_tunnel_name->buffer);

		return _r_obj_createstring (L"(missing tunnel)");
	}

	if (show_global_default)
	{
		def_hash = _app_wg_getdefaulttunnel ();

		if (def_hash != 0)
		{
			ptr_tunnel = _app_wg_gettunnelbyhash (def_hash);

			if (ptr_tunnel)
			{
				PR_STRING str = _r_format_string (L"%s (%s)", _r_locale_getstring (IDS_WG_DEFAULT), ptr_tunnel->name->buffer);
				_r_obj_dereference (ptr_tunnel);
				return str;
			}
		}
	}

	return _r_obj_createstring (_r_locale_getstring (IDS_WG_DEFAULT));
}

_Ret_maybenull_
PR_STRING _app_wg_getappdisplayname (
	_In_ PITEM_APP ptr_app
)
{
	if (!ptr_app)
		return NULL;

	return _app_wg_format_mode_display (ptr_app->wg_mode, ptr_app->wg_tunnel_hash, ptr_app->wg_tunnel_name, TRUE);
}

_Ret_maybenull_
PR_STRING _app_wg_getruledisplayname (
	_In_ PITEM_RULE ptr_rule
)
{
	if (!ptr_rule)
		return NULL;

	return _app_wg_format_mode_display (ptr_rule->wg_mode, ptr_rule->wg_tunnel_hash, ptr_rule->wg_tunnel_name, FALSE);
}

ULONG _app_wg_countassignedapps (
	_In_ ULONG tunnel_hash
)
{
	PITEM_APP ptr_app = NULL;
	ULONG_PTR enum_key = 0;
	ULONG count = 0;

	if (tunnel_hash == 0)
		return 0;

	_r_queuedlock_acquireshared (&lock_apps);

	while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&ptr_app, NULL, &enum_key))
	{
		if (ptr_app->wg_mode == WG_APP_MODE_TUNNEL && ptr_app->wg_tunnel_hash == tunnel_hash)
			count += 1;
	}

	_r_queuedlock_releaseshared (&lock_apps);

	return count;
}

ULONG _app_wg_countassignedrules (
	_In_ ULONG tunnel_hash
)
{
	ULONG count = 0;

	if (tunnel_hash == 0 || !rules_list)
		return 0;

	_r_queuedlock_acquireshared (&lock_rules);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (rules_list); i++)
	{
		PITEM_RULE ptr_rule = (PITEM_RULE)_r_obj_getlistitem (rules_list, i);

		if (ptr_rule && ptr_rule->wg_mode == WG_APP_MODE_TUNNEL && ptr_rule->wg_tunnel_hash == tunnel_hash)
			count += 1;
	}

	_r_queuedlock_releaseshared (&lock_rules);

	return count;
}

LPCWSTR _app_wg_getstatestring (
	_In_ ENUM_WG_TUNNEL_STATE state
)
{
	switch (state)
	{
		case WG_STATE_CONNECTING:
			return _r_locale_getstring (IDS_WG_STATE_CONNECTING);

		case WG_STATE_CONNECTED:
			return _r_locale_getstring (IDS_WG_STATE_CONNECTED);

		case WG_STATE_ERROR:
			return _r_locale_getstring (IDS_WG_STATE_ERROR);

		case WG_STATE_DISABLED:
		default:
			return _r_locale_getstring (IDS_WG_STATE_DISABLED);
	}
}

//
// WFP integration: permit simplewall.exe UDP outbound to WireGuard endpoints AND tailscaled.exe
//

VOID _app_wg_createwfpfilters (
	_In_ HANDLE engine_handle,
	_Inout_ PR_ARRAY guids
)
{
	FWPM_FILTER_CONDITION0 fwfc[4] = {0};
	FWP_BYTE_BLOB *byte_blob = NULL;
	FWP_V4_ADDR_AND_MASK v4_mask = {0};
	FWP_V6_ADDR_AND_MASK v6_mask = {0};
	PR_LIST active;
	PITEM_WG_TUNNEL ptr_tunnel;
	BOOLEAN has_active_ts = FALSE;

	if (!wg_tunnels_list)
		return;

	active = _r_obj_createlist (0x08, &_r_obj_dereference);

	_r_queuedlock_acquireshared (&lock_wg_tunnels);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (wg_tunnels_list); i++)
	{
		ptr_tunnel = (PITEM_WG_TUNNEL)_r_obj_getlistitem (wg_tunnels_list, i);

		if (!ptr_tunnel || !ptr_tunnel->is_enabled)
			continue;

		if (ptr_tunnel->kind == TUNNEL_KIND_TAILSCALE)
			has_active_ts = TRUE;
		else if (ptr_tunnel->endpoint_resolved)
			_r_obj_addlistitem (active, _r_obj_reference (ptr_tunnel), NULL);
	}

	_r_queuedlock_releaseshared (&lock_wg_tunnels);

	// Always allow embedded tsnet (inside simplewall.exe) + local transparent relay when firewall is enabled
	(void)has_active_ts;
	_app_ts_createwfpfilters (engine_handle, guids);

	if (_r_obj_isempty2 (active) || !config.my_path)
	{
		_r_obj_dereference (active);
		return;
	}

	if (!NT_SUCCESS (_FwpmGetAppIdFromFileName1 ((PVOID_PTR)&byte_blob, config.my_path, DATA_APP_REGULAR)) || !byte_blob)
	{
		_r_obj_dereference (active);
		return;
	}

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (active); i++)
	{
		SOCKADDR_STORAGE ep;
		BOOLEAN resolved;

		ptr_tunnel = (PITEM_WG_TUNNEL)_r_obj_getlistitem (active, i);

		if (!ptr_tunnel)
			continue;

		_r_queuedlock_acquireshared (&ptr_tunnel->lock);
		ep = ptr_tunnel->endpoint_addr;
		resolved = ptr_tunnel->endpoint_resolved;
		_r_queuedlock_releaseshared (&ptr_tunnel->lock);

		if (!resolved)
			continue;

		RtlZeroMemory (fwfc, sizeof (fwfc));

		fwfc[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
		fwfc[0].matchType = FWP_MATCH_EQUAL;
		fwfc[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
		fwfc[0].conditionValue.byteBlob = byte_blob;

		fwfc[1].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
		fwfc[1].matchType = FWP_MATCH_EQUAL;
		fwfc[1].conditionValue.type = FWP_UINT8;
		fwfc[1].conditionValue.uint8 = IPPROTO_UDP;

		if (ep.ss_family == AF_INET)
		{
			struct sockaddr_in *sin = (struct sockaddr_in *)&ep;

			v4_mask.addr = ntohl (sin->sin_addr.s_addr);
			v4_mask.mask = 0xFFFFFFFFu;

			fwfc[2].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
			fwfc[2].matchType = FWP_MATCH_EQUAL;
			fwfc[2].conditionValue.type = FWP_V4_ADDR_MASK;
			fwfc[2].conditionValue.v4AddrMask = &v4_mask;

			fwfc[3].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
			fwfc[3].matchType = FWP_MATCH_EQUAL;
			fwfc[3].conditionValue.type = FWP_UINT16;
			fwfc[3].conditionValue.uint16 = ntohs (sin->sin_port);

			_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowWireGuardEndpoint", fwfc, 4, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
		}
		else if (ep.ss_family == AF_INET6)
		{
			struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ep;

			RtlCopyMemory (v6_mask.addr, &sin6->sin6_addr, 16);
			v6_mask.prefixLength = 128;

			fwfc[2].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
			fwfc[2].matchType = FWP_MATCH_EQUAL;
			fwfc[2].conditionValue.type = FWP_V6_ADDR_MASK;
			fwfc[2].conditionValue.v6AddrMask = &v6_mask;

			fwfc[3].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
			fwfc[3].matchType = FWP_MATCH_EQUAL;
			fwfc[3].conditionValue.type = FWP_UINT16;
			fwfc[3].conditionValue.uint16 = ntohs (sin6->sin6_port);

			_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowWireGuardEndpoint", fwfc, 4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, NULL, FWW_HIGHEST, FWP_ACTION_PERMIT, 0, guids);
		}
	}

	ByteBlobFree ((PVOID_PTR)&byte_blob);
	_r_obj_dereference (active);
}
