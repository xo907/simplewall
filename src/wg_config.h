// simplewall
// Copyright (c) 2016-2026 Henry++
// WireGuard .conf parser, CIDR matching, and IPv4/IPv6 NAT + checksum engine

#pragma once

#include "wg_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WG_MAX_ALLOWED_IPS 32
#define WG_MAX_DNS_SERVERS 4
#define WG_MAX_HOST_LEN 256
#define WG_DEFAULT_MTU 1420u

typedef struct _WG_CIDR
{
	uint8_t addr[16];
	uint8_t prefix_len;
	bool is_ipv6;
} WG_CIDR, *PWG_CIDR;

typedef struct _WG_PARSED_CONFIG
{
	// [Interface]
	uint8_t private_key[WG_KEY_LEN];
	uint8_t public_key[WG_KEY_LEN];
	bool has_private_key;

	uint8_t ipv4_addr[4];
	uint8_t ipv4_prefix;
	bool has_ipv4;

	uint8_t ipv6_addr[16];
	uint8_t ipv6_prefix;
	bool has_ipv6;

	uint8_t dns_v4[WG_MAX_DNS_SERVERS][4];
	size_t dns_v4_count;

	uint8_t dns_v6[WG_MAX_DNS_SERVERS][16];
	size_t dns_v6_count;

	uint16_t mtu;
	uint16_t listen_port;

	// [Peer]
	uint8_t peer_public_key[WG_KEY_LEN];
	bool has_peer_public_key;

	uint8_t preshared_key[WG_KEY_LEN];
	bool has_preshared_key;

	char endpoint_host[WG_MAX_HOST_LEN];
	uint16_t endpoint_port;
	bool has_endpoint;

	WG_CIDR allowed_ips[WG_MAX_ALLOWED_IPS];
	size_t allowed_ip_count;

	uint16_t persistent_keepalive;
} WG_PARSED_CONFIG, *PWG_PARSED_CONFIG;

// Parse a WireGuard .conf file text (UTF-8 / ASCII).
// Returns true on valid config; writes human-readable error into err_buf (optional) on failure.
bool wg_config_parse (
	const char *text,
	size_t text_len,
	PWG_PARSED_CONFIG out_cfg,
	char *err_buf,
	size_t err_cap
);

// IP parsing & CIDR matching helpers
bool wg_parse_ipv4 (
	const char *s,
	size_t len,
	uint8_t out[4]
);

bool wg_parse_ipv6 (
	const char *s,
	size_t len,
	uint8_t out[16]
);

bool wg_cidr_matches_v4 (
	const WG_CIDR *cidr,
	const uint8_t ip[4]
);

bool wg_cidr_matches_v6 (
	const WG_CIDR *cidr,
	const uint8_t ip[16]
);

// Check whether destination IP should be routed through this tunnel's AllowedIPs.
// Skips loopback/multicast/broadcast, and skips RFC1918 LAN addresses unless explicitly matched by a specific (prefix > 0) AllowedIPs entry.
bool wg_config_should_route_v4 (
	const WG_PARSED_CONFIG *cfg,
	const uint8_t dst_ip[4]
);

bool wg_config_should_route_v6 (
	const WG_PARSED_CONFIG *cfg,
	const uint8_t dst_ip[16]
);

bool wg_is_private_or_special_v4 (
	const uint8_t ip[4]
);

bool wg_is_private_or_special_v6 (
	const uint8_t ip[16]
);

// Packet inspection, checksum calculation, TCP MSS clamping, and NAT rewriting
uint16_t wg_checksum_rfc1071 (
	const uint8_t *data,
	size_t len
);

// Recalculate IPv4 header checksum and L4 (TCP/UDP/ICMP) checksum from scratch.
// Safe even when Windows NIC checksum offload left partial/zero checksums!
bool wg_packet_recalc_checksums (
	uint8_t *pkt,
	size_t pkt_len
);

// Clamp TCP MSS option on SYN / SYN-ACK packets so segments fit inside tunnel MTU.
void wg_packet_clamp_tcp_mss (
	uint8_t *pkt,
	size_t pkt_len,
	uint16_t tunnel_mtu
);

// Rewrite IPv4/IPv6 source IP/port (and optional dst IP for DNS redirection) for outbound tunneling
bool wg_nat_rewrite_outbound (
	uint8_t *pkt,
	size_t pkt_len,
	const uint8_t *new_src_ip, // 4 or 16 bytes
	uint16_t new_src_port, // host byte order (0 = keep original)
	const uint8_t *new_dst_ip, // optional (e.g. tunnel DNS), NULL = keep
	uint16_t tunnel_mtu
);

// Rewrite IPv4/IPv6 destination IP/port (and optional src IP for DNS response restoration) for inbound injection
bool wg_nat_rewrite_inbound (
	uint8_t *pkt,
	size_t pkt_len,
	const uint8_t *orig_local_ip, // 4 or 16 bytes
	uint16_t orig_local_port, // host byte order (0 = keep original)
	const uint8_t *orig_remote_ip, // optional (e.g. original DNS server), NULL = keep
	uint16_t tunnel_mtu
);

// Rewrite IPv4/IPv6 src+dst IP and TCP src+dst ports (for local transparent TCP relay redirection)
bool wg_tcp_rewrite_endpoints (
	uint8_t *pkt,
	size_t pkt_len,
	const uint8_t *new_src_ip, // 4 or 16 bytes
	uint16_t new_src_port, // host byte order
	const uint8_t *new_dst_ip, // 4 or 16 bytes
	uint16_t new_dst_port // host byte order
);

// Build a complete IPv4 or IPv6 + UDP packet with valid header and UDP checksums
bool wg_build_udp_packet (
	uint8_t *out_buf,
	size_t out_cap,
	bool is_ipv6,
	const uint8_t *src_ip,
	uint16_t src_port,
	const uint8_t *dst_ip,
	uint16_t dst_port,
	const uint8_t *payload,
	size_t payload_len,
	size_t *out_len
);

typedef void (*WG_SEGMENT_CALLBACK)(
	uint8_t *seg,
	size_t seg_len,
	void *ctx
);

// Split oversized Windows LSO/TSO IPv4/IPv6 TCP packets into <= max_mtu segments (also repairs LSO TotalLength==0).
// Calls cb(seg, seg_len, ctx) for each segment with recomputed IP/TCP checksums.
bool wg_tcp_segment_lso (
	uint8_t *pkt,
	size_t pkt_len,
	uint16_t max_mtu,
	WG_SEGMENT_CALLBACK cb,
	void *ctx
);

#ifdef __cplusplus
}
#endif
