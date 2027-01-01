// simplewall
// Copyright (c) 2016-2026 Henry++
// Windows Tailscale client integration (exit node discovery, CLI control, adapter detection)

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

// Locate tailscale.exe on the system (returns NULL if Tailscale is not installed)
_Ret_maybenull_
PR_STRING _app_ts_find_executable ();

// Query `tailscale status --json` and parse into out_status
BOOLEAN _app_ts_query_status (
	_Out_ PTS_STATUS out_status
);

// Activate or clear a Tailscale exit node via `tailscale set --exit-node=...`
BOOLEAN _app_ts_set_exit_node_cli (
	_In_opt_ LPCWSTR exit_node_ip
);

// Detect Tailscale Wintun adapter & primary physical internet adapter via IP Helper API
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

// Check if an app hash / path is Tailscale's own daemon (must never be tunneled or kill-switched)
BOOLEAN _app_ts_is_tailscale_app (
	_In_ ULONG app_hash
);

// Add WFP allow filters for tailscaled.exe and simplewall relay when a Tailscale exit node is enabled
VOID _app_ts_createwfpfilters (
	_In_ HANDLE engine_handle,
	_Inout_ PR_ARRAY guids
);

// Raise/restore Tailscale interface and default-route metrics so unassigned Windows apps stay on the physical NIC
VOID _app_ts_set_route_deprioritized (
	_In_ BOOLEAN deprioritize
);
