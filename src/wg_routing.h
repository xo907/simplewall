// simplewall
// Copyright (c) 2016-2026 Henry++
// Portable IP/CIDR/Range/Port/Domain rule matcher & DNS response parser for tunnel routing

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WG_DNS_MAX_NAME 256
#define WG_DNS_MAX_ANSWERS 16

typedef struct _WG_RULE_TOKEN
{
	uint8_t ip_start[16];
	uint8_t ip_end[16]; // for range or masked network
	uint16_t port_start;
	uint16_t port_end;
	uint8_t prefix_len;
	bool has_ip;
	bool is_range;
	bool is_cidr;
	bool is_ipv6;
	bool has_port;
} WG_RULE_TOKEN, *PWG_RULE_TOKEN;

typedef struct _WG_DNS_ANSWER
{
	uint8_t ip[16];
	uint32_t ttl;
	bool is_ipv6;
} WG_DNS_ANSWER, *PWG_DNS_ANSWER;

typedef struct _WG_DNS_PARSED
{
	char qname[WG_DNS_MAX_NAME];
	WG_DNS_ANSWER answers[WG_DNS_MAX_ANSWERS];
	size_t answer_count;
} WG_DNS_PARSED, *PWG_DNS_PARSED;

// Parse a single simplewall rule token:
//   - IPv4/IPv6 single IP: "1.2.3.4", "[2001:db8::1]"
//   - IP:port: "1.2.3.4:443", "[2001:db8::1]:443"
//   - CIDR: "10.0.0.0/8", "2001:db8::/32"
//   - IP range: "192.168.1.1-192.168.1.50", "192.168.1.1-192.168.1.50:80"
//   - Port / Port range: "443", "8000-8080"
bool wg_rule_parse_token (
	const char *token,
	size_t token_len,
	PWG_RULE_TOKEN out_tok
);

// Check if a packet endpoint (ip + port) matches a semicolon-separated simplewall rule string.
// Empty rule_spec matches any IP/port!
bool wg_rule_match_spec (
	const char *rule_spec,
	size_t rule_spec_len,
	bool is_ipv6,
	const uint8_t *ip, // 4 or 16 bytes
	uint16_t port // host byte order
);

// Match a queried DNS hostname against a semicolon/comma-separated domain pattern list.
// Supports exact match ("example.com") and wildcard/subdomain match ("*.example.com" or ".example.com").
// Case-insensitive; strips trailing dot from qname.
bool wg_domain_match_list (
	const char *patterns,
	size_t patterns_len,
	const char *qname
);

// Parse a raw DNS response payload (RFC 1035, starting at DNS header after UDP header).
// Extracts QNAME and all A (IPv4) / AAAA (IPv6) answer records with TTLs.
bool wg_dns_parse_response (
	const uint8_t *dns_payload,
	size_t payload_len,
	PWG_DNS_PARSED out_dns
);

#ifdef __cplusplus
}
#endif
