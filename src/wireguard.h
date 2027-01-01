// simplewall
// Copyright (c) 2016-2026 Henry++
// Multi-tunnel WireGuard & Tailscale Exit Node manager + WinDivert per-app/per-IP/domain routing engine

#pragma once

#include "wg_crypto.h"
#include "wg_protocol.h"
#include "wg_config.h"
#include "wg_routing.h"
#include "tailscale_parse.h"

// Maximum number of unified tunnels (WireGuard + Tailscale exit nodes) supported simultaneously
#define WG_TUNNELS_MAX 64
#define WG_NAT_SLOTS 2048
#define WG_TX_QUEUE_MAX 32
#define WG_MAX_PACKET_SIZE 65536u
#define WG_UI_TIMER_ID 0x5747 // 'WG'

typedef enum _ENUM_TUNNEL_KIND
{
	TUNNEL_KIND_WIREGUARD = 0,
	TUNNEL_KIND_TAILSCALE = 1,
} ENUM_TUNNEL_KIND;

typedef enum _ENUM_WG_APP_MODE
{
	WG_APP_MODE_DEFAULT = 0, // Inherit (Rule -> App -> Global Default -> Direct)
	WG_APP_MODE_BYPASS = 1,  // Always direct (bypass VPN/Tailscale)
	WG_APP_MODE_TUNNEL = 2,  // Route through specific WireGuard tunnel or Tailscale exit node
} ENUM_WG_APP_MODE;

typedef enum _ENUM_WG_TUNNEL_STATE
{
	WG_STATE_DISABLED = 0,
	WG_STATE_CONNECTING = 1,
	WG_STATE_CONNECTED = 2,
	WG_STATE_ERROR = 3,
} ENUM_WG_TUNNEL_STATE;

typedef struct _WG_NAT_ENTRY
{
	uint8_t orig_local_ip[16];
	uint8_t remote_ip[16];
	uint8_t dns_orig_ip[16];
	uint32_t if_idx;
	uint32_t sub_if_idx;
	uint64_t last_used_sec;
	uint16_t orig_local_port;
	uint16_t mapped_port;
	uint16_t remote_port;
	uint8_t proto;
	BOOLEAN is_ipv6;
	BOOLEAN is_dns_rewritten;
	BOOLEAN in_use;
} WG_NAT_ENTRY, *PWG_NAT_ENTRY;

typedef struct _WG_PENDING_PKT
{
	uint8_t *data;
	size_t len;
} WG_PENDING_PKT, *PWG_PENDING_PKT;

typedef struct _ITEM_WG_TUNNEL
{
	PR_STRING name;
	PR_STRING config_text;     // WireGuard .conf text (NULL for Tailscale exit nodes)
	PR_STRING endpoint_str;    // WireGuard endpoint or Tailscale exit node IP
	PR_STRING address_str;     // WireGuard tunnel IP or local Tailscale IP
	PR_STRING error_str;
	PR_STRING ts_exit_node_ip; // Tailscale exit node target IP (for `tailscale set --exit-node=...`)

	ULONG tunnel_hash;
	ENUM_TUNNEL_KIND kind;

	WG_PARSED_CONFIG parsed;
	WG_SESSION session;

	R_QUEUED_LOCK lock;

	// Runtime networking state
	SOCKET udp_socket;
	SOCKADDR_STORAGE endpoint_addr;
	INT endpoint_addr_len;
	uint16_t local_udp_port;
	BOOLEAN endpoint_resolved;

	HANDLE hworker_thread;
	HANDLE hstop_event;

	// Per-tunnel NAT table & handshake packet queue
	PWG_NAT_ENTRY nat_table;
	uint16_t next_nat_port;
	WG_PENDING_PKT tx_queue[WG_TX_QUEUE_MAX];
	size_t tx_queue_count;

	// Live telemetry (accessed atomically / under lock)
	volatile LONG state; // ENUM_WG_TUNNEL_STATE
	volatile LONG64 rx_bytes;
	volatile LONG64 tx_bytes;
	volatile LONG64 last_handshake_unix;

	BOOLEAN is_enabled;
	BOOLEAN is_killswitch;
	BOOLEAN is_running;
	BOOLEAN ts_is_online;
} ITEM_WG_TUNNEL, *PITEM_WG_TUNNEL;

// Lifecycle (preload MUST be called in wWinMain before _r_app_initialize enables MicrosoftSignedOnly)
VOID _app_wg_preload_windivert ();
VOID _app_wg_initialize ();

VOID _app_wg_uninitialize ();

VOID _app_wg_clear ();

BOOLEAN _app_wg_iswindivertavailable ();

// Tunnel CRUD
_Ret_maybenull_
PITEM_WG_TUNNEL _app_wg_addtunnel (
	_In_ PR_STRING name,
	_In_ PR_STRING config_text,
	_In_ BOOLEAN is_enabled,
	_In_ BOOLEAN is_killswitch,
	_Out_opt_ PR_STRING_PTR out_error
);

BOOLEAN _app_wg_updatetunnel (
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel,
	_In_ PR_STRING name,
	_In_ PR_STRING config_text,
	_In_ BOOLEAN is_enabled,
	_In_ BOOLEAN is_killswitch,
	_Out_opt_ PR_STRING_PTR out_error
);

BOOLEAN _app_wg_removetunnel (
	_In_opt_ HWND hwnd,
	_In_ ULONG tunnel_hash
);

// Merge discovered Tailscale exit nodes into the unified tunnel list
VOID _app_wg_sync_tailscale_nodes (
	_In_opt_ HWND hwnd,
	_In_ const TS_STATUS *ts_status
);

_Ret_maybenull_
PITEM_WG_TUNNEL _app_wg_gettunnelbyhash (
	_In_ ULONG tunnel_hash
);

_Ret_maybenull_
PITEM_WG_TUNNEL _app_wg_gettunnelbyindex (
	_In_ ULONG_PTR index
);

ULONG_PTR _app_wg_gettunnelcount ();

// Enable / Disable / Default tunnel
BOOLEAN _app_wg_settunnelenabled (
	_In_opt_ HWND hwnd,
	_Inout_ PITEM_WG_TUNNEL ptr_tunnel,
	_In_ BOOLEAN is_enabled
);

VOID _app_wg_setdefaulttunnel (
	_In_opt_ HWND hwnd,
	_In_ ULONG tunnel_hash
);

ULONG _app_wg_getdefaulttunnel ();

// Sync active tunnels & compiled rules after profile load
VOID _app_wg_syncall (
	_In_opt_ HWND hwnd
);

// Rebuild compiled IP/CIDR/Port/Domain routing rules snapshot from rules_list
VOID _app_wg_rebuild_rules ();

// Per-app assignment & kill-switch / WFP helpers
VOID _app_wg_setapptunnel (
	_In_opt_ HWND hwnd,
	_Inout_ PITEM_APP ptr_app,
	_In_ ENUM_WG_APP_MODE mode,
	_In_ ULONG tunnel_hash
);

VOID _app_wg_setruletunnel (
	_In_opt_ HWND hwnd,
	_Inout_ PITEM_RULE ptr_rule,
	_In_ ENUM_WG_APP_MODE mode,
	_In_ ULONG tunnel_hash
);

BOOLEAN _app_wg_isappkillswitched (
	_In_ PITEM_APP ptr_app
);

_Ret_maybenull_
PR_STRING _app_wg_getappdisplayname (
	_In_ PITEM_APP ptr_app
);

_Ret_maybenull_
PR_STRING _app_wg_getruledisplayname (
	_In_ PITEM_RULE ptr_rule
);

ULONG _app_wg_countassignedapps (
	_In_ ULONG tunnel_hash
);

ULONG _app_wg_countassignedrules (
	_In_ ULONG tunnel_hash
);

LPCWSTR _app_wg_getstatestring (
	_In_ ENUM_WG_TUNNEL_STATE state
);

// WFP integration: allow simplewall's WireGuard endpoints & tailscaled.exe
VOID _app_wg_createwfpfilters (
	_In_ HANDLE engine_handle,
	_Inout_ PR_ARRAY guids
);

// UI helpers (defined in wg_ui.c)
VOID _app_wg_listview_populate (
	_In_ HWND hwnd
);

VOID _app_wg_listview_additem (
	_In_ HWND hwnd,
	_In_ PITEM_WG_TUNNEL ptr_tunnel
);

VOID _app_wg_listview_refresh (
	_In_ HWND hwnd
);

VOID _app_wg_displayinfo_callback (
	_In_ PITEM_WG_TUNNEL ptr_tunnel,
	_Inout_ LPNMLVDISPINFOW lpnmlv
);

_Ret_maybenull_
PR_STRING _app_wg_gettooltip (
	_In_ ULONG tunnel_hash
);

VOID _app_wg_generatemenu (
	_In_ HMENU hsubmenu,
	_In_ ULONG app_hash
);

VOID _app_wg_generaterulemenu (
	_In_ HMENU hsubmenu,
	_In_ PITEM_RULE ptr_rule
);

VOID _app_wg_command_apptunnel (
	_In_ HWND hwnd,
	_In_ INT ctrl_id
);

VOID _app_wg_command_ruletunnel (
	_In_ HWND hwnd,
	_In_ INT ctrl_id
);

VOID _app_wg_importdialog (
	_In_ HWND hwnd
);

BOOLEAN _app_wg_importfile (
	_In_ HWND hwnd,
	_In_ PR_STRING path
);

VOID _app_wg_showeditor (
	_In_ HWND hwnd,
	_In_opt_ PITEM_WG_TUNNEL ptr_tunnel
);

VOID _app_wg_populatecombobox (
	_In_ HWND hwnd,
	_In_ INT ctrl_id,
	_In_ PITEM_APP ptr_app
);

VOID _app_wg_applycombobox (
	_In_ HWND hwnd,
	_In_ INT ctrl_id,
	_Inout_ PITEM_APP ptr_app
);

VOID _app_wg_populate_rule_combobox (
	_In_ HWND hwnd,
	_In_ INT ctrl_id,
	_In_ PITEM_RULE ptr_rule
);

VOID _app_wg_apply_rule_combobox (
	_In_ HWND hwnd,
	_In_ INT ctrl_id,
	_Inout_ PITEM_RULE ptr_rule
);

// Base64 helpers for profile XML serialization of arbitrary config text
_Ret_maybenull_
PR_STRING _app_wg_b64encode_string (
	_In_ PR_STRING text
);

_Ret_maybenull_
PR_STRING _app_wg_b64decode_string (
	_In_ PR_STRING b64_text
);
