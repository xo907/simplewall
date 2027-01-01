// simplewall
// Copyright (c) 2016-2026 Henry++
// Portable parser for `tailscale status --json` output

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TS_MAX_EXIT_NODES 64
#define TS_STR_LEN 128

typedef struct _TS_EXIT_NODE
{
	char id[TS_STR_LEN];
	char hostname[TS_STR_LEN];
	char dns_name[TS_STR_LEN];
	char country[64];
	char city[64];
	char country_code[16];

	uint8_t ipv4[4];
	bool has_ipv4;

	uint8_t ipv6[16];
	bool has_ipv6;

	uint64_t rx_bytes;
	uint64_t tx_bytes;

	bool is_online;
	bool is_active; // Peer.ExitNode == true
} TS_EXIT_NODE, *PTS_EXIT_NODE;

typedef struct _TS_STATUS
{
	char backend_state[64]; // "Running", "Stopped", "NeedsLogin", etc.
	char self_hostname[TS_STR_LEN];
	char self_dns_name[TS_STR_LEN];

	uint8_t self_ipv4[4];
	bool has_self_ipv4;

	uint8_t self_ipv6[16];
	bool has_self_ipv6;

	TS_EXIT_NODE exit_nodes[TS_MAX_EXIT_NODES];
	size_t exit_node_count;

	bool is_running;
} TS_STATUS, *PTS_STATUS;

// Parse UTF-8 JSON output from `tailscale status --json`.
// Extracts BackendState, Self IPs, and all Peers with ExitNodeOption == true.
bool ts_parse_status_json (
	const char *json,
	size_t json_len,
	PTS_STATUS out_status
);

// Build a clean human-readable display name for an exit node (e.g. "us-nyc-wg (US, New York)" or "home-router").
void ts_format_exit_node_name (
	const TS_EXIT_NODE *node,
	char *out_buf,
	size_t out_cap
);

#ifdef __cplusplus
}
#endif
