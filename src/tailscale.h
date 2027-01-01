// simplewall
// Copyright (c) 2016-2026 Henry++
// Embedded userspace Tailscale client via tsnet_bridge.dll (zero OS routes / zero system Tailscale interference)

#pragma once

#include "tailscale_parse.h"

typedef struct _TS_ADAPTER_INFO
{
	uint8_t ts_ipv4[4];
	uint8_t ts_ipv6[16];
	uint32_t ts_if_idx;
	BOOLEAN has_ts_ipv4;
	BOOLEAN has_ts_ipv6;
	BOOLEAN has_ts_adapter;

	uint8_t phys_ipv4[4];
	uint8_t phys_ipv6[16];
	uint32_t phys_if_idx;
	BOOLEAN has_phys_ipv4;
	BOOLEAN has_phys_ipv6;
	BOOLEAN has_phys_adapter;
} TS_ADAPTER_INFO, *PTS_ADAPTER_INFO;

// Lifecycle & authentication for embedded tsnet_bridge.dll
BOOLEAN _app_ts_ensure_started ();
VOID _app_ts_shutdown ();
BOOLEAN _app_ts_is_available ();
BOOLEAN _app_ts_is_logged_in ();

VOID _app_ts_login_async (
	_In_opt_ HWND hwnd
);

VOID _app_ts_logout_async (
	_In_opt_ HWND hwnd
);

// Query embedded tsnet status JSON and parse into out_status
BOOLEAN _app_ts_query_status (
	_Out_ PTS_STATUS out_status
);

// Activate or clear an exit node inside embedded tsnet (does NOT touch Windows routes or system Tailscale)
BOOLEAN _app_ts_set_exit_node_cli (
	_In_opt_ LPCWSTR exit_node_ip
);

// Detect primary physical internet adapter (used by WireGuard UDP sockets for IP_UNICAST_IF)
BOOLEAN _app_ts_detect_adapters (
	_In_opt_ const TS_STATUS *ts_status,
	_Out_ PTS_ADAPTER_INFO out_info
);

// Get cached adapter info (thread-safe copy)
BOOLEAN _app_ts_get_adapter_info (
	_Out_ PTS_ADAPTER_INFO out_info
);

// Refresh Tailscale exit nodes into simplewall's unified tunnel list (async or sync)
VOID _app_ts_refresh_async (
	_In_opt_ HWND hwnd
);

BOOLEAN _app_ts_refresh_sync (
	_In_opt_ HWND hwnd
);

// Check if an app hash / path is a Tailscale binary (never tunneled or kill-switched)
BOOLEAN _app_ts_is_tailscale_app (
	_In_ ULONG app_hash
);

// Add WFP allow filters for simplewall's embedded tsnet engine & local relay
VOID _app_ts_createwfpfilters (
	_In_ HANDLE engine_handle,
	_Inout_ PR_ARRAY guids
);

// Embedded tsnet userspace TCP/UDP transport wrappers
int64_t _app_ts_tcp_dial (
	_In_ const char *dst_ip,
	_In_ uint16_t dst_port,
	_In_ int timeout_ms
);

int _app_ts_tcp_read (
	_In_ int64_t conn_id,
	_Out_ void *buf,
	_In_ int buf_len
);

int _app_ts_tcp_write (
	_In_ int64_t conn_id,
	_In_ const void *buf,
	_In_ int buf_len
);

VOID _app_ts_tcp_close (
	_In_ int64_t conn_id
);

int64_t _app_ts_udp_dial (
	_In_ const char *dst_ip,
	_In_ uint16_t dst_port,
	_In_ int timeout_ms
);

int _app_ts_udp_write (
	_In_ int64_t udp_id,
	_In_ const void *buf,
	_In_ int buf_len
);

int _app_ts_udp_read (
	_In_ int64_t udp_id,
	_Out_ void *buf,
	_In_ int buf_cap,
	_In_ int timeout_ms
);

VOID _app_ts_udp_close (
	_In_ int64_t udp_id
);
