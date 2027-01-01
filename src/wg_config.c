// simplewall
// Copyright (c) 2016-2026 Henry++
// WireGuard .conf parser, CIDR matching, and IPv4/IPv6 NAT + checksum engine

#include "wg_config.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static void set_err (
	char *err_buf,
	size_t err_cap,
	const char *msg
)
{
	if (!err_buf || err_cap == 0)
		return;

	size_t n = strlen (msg);

	if (n >= err_cap)
		n = err_cap - 1;

	memcpy (err_buf, msg, n);
	err_buf[n] = '\0';
}

static bool is_space_ch (char c)
{
	return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

static char to_lower_ascii (char c)
{
	if (c >= 'A' && c <= 'Z')
		return (char)(c + ('a' - 'A'));

	return c;
}

static bool eq_nocase (
	const char *a,
	size_t a_len,
	const char *b
)
{
	size_t b_len = strlen (b);

	if (a_len != b_len)
		return false;

	for (size_t i = 0; i < a_len; i++)
	{
		if (to_lower_ascii (a[i]) != to_lower_ascii (b[i]))
			return false;
	}

	return true;
}

static void trim_span (
	const char **p,
	size_t *len
)
{
	while (*len > 0 && is_space_ch (**p))
	{
		(*p)++;
		(*len)--;
	}

	while (*len > 0 && is_space_ch ((*p)[*len - 1]))
	{
		(*len)--;
	}
}

static bool parse_u32 (
	const char *s,
	size_t len,
	uint32_t *out
)
{
	uint64_t val = 0;

	if (len == 0)
		return false;

	for (size_t i = 0; i < len; i++)
	{
		if (s[i] < '0' || s[i] > '9')
			return false;

		val = val * 10u + (uint64_t)(s[i] - '0');

		if (val > 0xFFFFFFFFuLL)
			return false;
	}

	*out = (uint32_t)val;
	return true;
}

bool wg_parse_ipv4 (
	const char *s,
	size_t len,
	uint8_t out[4]
)
{
	uint8_t octets[4];
	int part = 0;
	size_t i = 0;

	if (!s || !out || len == 0)
		return false;

	while (part < 4)
	{
		uint32_t v = 0;
		size_t digits = 0;

		while (i < len && s[i] >= '0' && s[i] <= '9')
		{
			v = v * 10u + (uint32_t)(s[i] - '0');

			if (v > 255u)
				return false;

			digits++;
			i++;
		}

		if (digits == 0)
			return false;

		octets[part++] = (uint8_t)v;

		if (part < 4)
		{
			if (i >= len || s[i] != '.')
				return false;

			i++;
		}
	}

	if (i != len)
		return false;

	memcpy (out, octets, 4);
	return true;
}

bool wg_parse_ipv6 (
	const char *s,
	size_t len,
	uint8_t out[16]
)
{
	uint16_t head[8] = {0};
	uint16_t tail[8] = {0};
	int head_count = 0;
	int tail_count = 0;
	bool seen_dcolon = false;
	size_t i = 0;

	if (!s || !out || len < 2)
		return false;

	if (s[0] == ':' && s[1] == ':')
	{
		seen_dcolon = true;
		i = 2;

		if (i == len)
		{
			memset (out, 0, 16);
			return true;
		}
	}
	else if (s[0] == ':')
	{
		return false;
	}

	while (i < len)
	{
		uint32_t val = 0;
		size_t digits = 0;

		while (i < len)
		{
			char c = s[i];
			uint32_t d;

			if (c >= '0' && c <= '9')
				d = (uint32_t)(c - '0');
			else if (c >= 'a' && c <= 'f')
				d = (uint32_t)(c - 'a' + 10);
			else if (c >= 'A' && c <= 'F')
				d = (uint32_t)(c - 'A' + 10);
			else
				break;

			val = (val << 4) | d;
			digits++;
			i++;

			if (digits > 4)
				return false;
		}

		if (digits == 0)
			return false;

		if (!seen_dcolon)
		{
			if (head_count >= 8)
				return false;

			head[head_count++] = (uint16_t)val;
		}
		else
		{
			if (tail_count >= 8)
				return false;

			tail[tail_count++] = (uint16_t)val;
		}

		if (i == len)
			break;

		if (s[i] != ':')
			return false;

		i++;

		if (i == len)
			return false; // trailing single ':'

		if (s[i] == ':')
		{
			if (seen_dcolon)
				return false;

			seen_dcolon = true;
			i++;

			if (i == len)
				break;
		}
	}

	if (!seen_dcolon)
	{
		if (head_count != 8)
			return false;
	}
	else
	{
		if (head_count + tail_count >= 8)
			return false;
	}

	uint16_t full[8] = {0};

	for (int k = 0; k < head_count; k++)
		full[k] = head[k];

	for (int k = 0; k < tail_count; k++)
		full[8 - tail_count + k] = tail[k];

	for (int k = 0; k < 8; k++)
	{
		out[k * 2] = (uint8_t)(full[k] >> 8);
		out[k * 2 + 1] = (uint8_t)(full[k] & 0xFFu);
	}

	return true;
}

static bool parse_cidr (
	const char *s,
	size_t len,
	PWG_CIDR out
)
{
	const char *slash = NULL;
	size_t ip_len;
	uint32_t prefix = 0;

	trim_span (&s, &len);

	if (len == 0)
		return false;

	for (size_t i = 0; i < len; i++)
	{
		if (s[i] == '/')
		{
			slash = s + i;
			break;
		}
	}

	memset (out, 0, sizeof (*out));

	ip_len = slash ? (size_t)(slash - s) : len;

	if (wg_parse_ipv4 (s, ip_len, out->addr))
	{
		out->is_ipv6 = false;

		if (slash)
		{
			if (!parse_u32 (slash + 1, len - ip_len - 1, &prefix) || prefix > 32u)
				return false;

			out->prefix_len = (uint8_t)prefix;
		}
		else
		{
			out->prefix_len = 32u;
		}

		return true;
	}

	if (wg_parse_ipv6 (s, ip_len, out->addr))
	{
		out->is_ipv6 = true;

		if (slash)
		{
			if (!parse_u32 (slash + 1, len - ip_len - 1, &prefix) || prefix > 128u)
				return false;

			out->prefix_len = (uint8_t)prefix;
		}
		else
		{
			out->prefix_len = 128u;
		}

		return true;
	}

	return false;
}

static bool parse_endpoint (
	const char *s,
	size_t len,
	char out_host[WG_MAX_HOST_LEN],
	uint16_t *out_port
)
{
	const char *host_start = s;
	size_t host_len = 0;
	const char *port_start = NULL;
	size_t port_len = 0;
	uint32_t port = 0;

	trim_span (&s, &len);

	if (len == 0)
		return false;

	if (s[0] == '[')
	{
		const char *close_b = (const char *)memchr (s, ']', len);

		if (!close_b || (size_t)(close_b - s) + 2 >= len || close_b[1] != ':')
			return false;

		host_start = s + 1;
		host_len = (size_t)(close_b - host_start);
		port_start = close_b + 2;
		port_len = len - (size_t)(port_start - s);
	}
	else
	{
		const char *colon = NULL;

		for (size_t i = len; i-- > 0;)
		{
			if (s[i] == ':')
			{
				colon = s + i;
				break;
			}
		}

		if (!colon || colon == s || (size_t)(colon - s) + 1 >= len)
			return false;

		host_start = s;
		host_len = (size_t)(colon - s);
		port_start = colon + 1;
		port_len = len - host_len - 1;
	}

	if (host_len == 0 || host_len >= WG_MAX_HOST_LEN)
		return false;

	if (!parse_u32 (port_start, port_len, &port) || port == 0 || port > 65535u)
		return false;

	memcpy (out_host, host_start, host_len);
	out_host[host_len] = '\0';
	*out_port = (uint16_t)port;

	return true;
}

bool wg_config_parse (
	const char *text,
	size_t text_len,
	PWG_PARSED_CONFIG out_cfg,
	char *err_buf,
	size_t err_cap
)
{
	enum
	{
		SEC_NONE = 0,
		SEC_INTERFACE = 1,
		SEC_PEER = 2
	} section = SEC_NONE;

	size_t pos = 0;

	if (!text || !out_cfg)
	{
		set_err (err_buf, err_cap, "Empty configuration");
		return false;
	}

	memset (out_cfg, 0, sizeof (*out_cfg));
	out_cfg->mtu = WG_DEFAULT_MTU;

	// Skip UTF-8 BOM if present
	if (text_len >= 3 && (uint8_t)text[0] == 0xEF && (uint8_t)text[1] == 0xBB && (uint8_t)text[2] == 0xBF)
		pos = 3;

	while (pos < text_len)
	{
		size_t line_start = pos;

		while (pos < text_len && text[pos] != '\n')
			pos++;

		const char *line = text + line_start;
		size_t line_len = pos - line_start;

		if (pos < text_len && text[pos] == '\n')
			pos++;

		// Strip comments starting with '#' or ';'
		for (size_t i = 0; i < line_len; i++)
		{
			if (line[i] == '#' || line[i] == ';')
			{
				line_len = i;
				break;
			}
		}

		trim_span (&line, &line_len);

		if (line_len == 0)
			continue;

		// Section header
		if (line[0] == '[' && line[line_len - 1] == ']')
		{
			const char *sec = line + 1;
			size_t sec_len = line_len - 2;

			trim_span (&sec, &sec_len);

			if (eq_nocase (sec, sec_len, "Interface"))
			{
				section = SEC_INTERFACE;
			}
			else if (eq_nocase (sec, sec_len, "Peer"))
			{
				section = SEC_PEER;
			}
			else
			{
				section = SEC_NONE;
			}

			continue;
		}

		const char *eq = (const char *)memchr (line, '=', line_len);

		if (!eq)
			continue;

		const char *key = line;
		size_t key_len = (size_t)(eq - line);
		const char *val = eq + 1;
		size_t val_len = line_len - key_len - 1;

		trim_span (&key, &key_len);
		trim_span (&val, &val_len);

		if (section == SEC_INTERFACE)
		{
			if (eq_nocase (key, key_len, "PrivateKey"))
			{
				if (!wg_base64_decode_key (out_cfg->private_key, val, val_len))
				{
					set_err (err_buf, err_cap, "Invalid [Interface] PrivateKey");
					return false;
				}

				wg_x25519_clamp (out_cfg->private_key);
				wg_x25519_public_key (out_cfg->public_key, out_cfg->private_key);
				out_cfg->has_private_key = true;
			}
			else if (eq_nocase (key, key_len, "Address"))
			{
				size_t p = 0;

				while (p < val_len)
				{
					const char *comma = (const char *)memchr (val + p, ',', val_len - p);
					size_t tok_len = comma ? (size_t)(comma - (val + p)) : (val_len - p);
					WG_CIDR cidr;

					if (!parse_cidr (val + p, tok_len, &cidr))
					{
						set_err (err_buf, err_cap, "Invalid [Interface] Address");
						return false;
					}

					if (!cidr.is_ipv6 && !out_cfg->has_ipv4)
					{
						memcpy (out_cfg->ipv4_addr, cidr.addr, 4);
						out_cfg->ipv4_prefix = cidr.prefix_len;
						out_cfg->has_ipv4 = true;
					}
					else if (cidr.is_ipv6 && !out_cfg->has_ipv6)
					{
						memcpy (out_cfg->ipv6_addr, cidr.addr, 16);
						out_cfg->ipv6_prefix = cidr.prefix_len;
						out_cfg->has_ipv6 = true;
					}

					p += tok_len + (comma ? 1 : 0);
				}
			}
			else if (eq_nocase (key, key_len, "DNS"))
			{
				size_t p = 0;

				while (p < val_len)
				{
					const char *comma = (const char *)memchr (val + p, ',', val_len - p);
					size_t tok_len = comma ? (size_t)(comma - (val + p)) : (val_len - p);
					const char *tok = val + p;
					uint8_t ip4[4], ip6[16];

					trim_span (&tok, &tok_len);

					if (wg_parse_ipv4 (tok, tok_len, ip4))
					{
						if (out_cfg->dns_v4_count < WG_MAX_DNS_SERVERS)
						{
							memcpy (out_cfg->dns_v4[out_cfg->dns_v4_count++], ip4, 4);
						}
					}
					else if (wg_parse_ipv6 (tok, tok_len, ip6))
					{
						if (out_cfg->dns_v6_count < WG_MAX_DNS_SERVERS)
						{
							memcpy (out_cfg->dns_v6[out_cfg->dns_v6_count++], ip6, 16);
						}
					}

					p += (comma ? (size_t)(comma - (val + p)) + 1 : (val_len - p));
				}
			}
			else if (eq_nocase (key, key_len, "MTU"))
			{
				uint32_t mtu = 0;

				if (!parse_u32 (val, val_len, &mtu) || mtu < 576u || mtu > 65535u)
				{
					set_err (err_buf, err_cap, "Invalid [Interface] MTU");
					return false;
				}

				out_cfg->mtu = (uint16_t)mtu;
			}
			else if (eq_nocase (key, key_len, "ListenPort"))
			{
				uint32_t lp = 0;

				if (!parse_u32 (val, val_len, &lp) || lp > 65535u)
				{
					set_err (err_buf, err_cap, "Invalid [Interface] ListenPort");
					return false;
				}

				out_cfg->listen_port = (uint16_t)lp;
			}
		}
		else if (section == SEC_PEER)
		{
			if (eq_nocase (key, key_len, "PublicKey"))
			{
				if (!wg_base64_decode_key (out_cfg->peer_public_key, val, val_len))
				{
					set_err (err_buf, err_cap, "Invalid [Peer] PublicKey");
					return false;
				}

				out_cfg->has_peer_public_key = true;
			}
			else if (eq_nocase (key, key_len, "PresharedKey"))
			{
				if (!wg_base64_decode_key (out_cfg->preshared_key, val, val_len))
				{
					set_err (err_buf, err_cap, "Invalid [Peer] PresharedKey");
					return false;
				}

				out_cfg->has_preshared_key = true;
			}
			else if (eq_nocase (key, key_len, "Endpoint"))
			{
				if (!parse_endpoint (val, val_len, out_cfg->endpoint_host, &out_cfg->endpoint_port))
				{
					set_err (err_buf, err_cap, "Invalid [Peer] Endpoint");
					return false;
				}

				out_cfg->has_endpoint = true;
			}
			else if (eq_nocase (key, key_len, "AllowedIPs"))
			{
				size_t p = 0;

				while (p < val_len)
				{
					const char *comma = (const char *)memchr (val + p, ',', val_len - p);
					size_t tok_len = comma ? (size_t)(comma - (val + p)) : (val_len - p);
					WG_CIDR cidr;

					if (!parse_cidr (val + p, tok_len, &cidr))
					{
						set_err (err_buf, err_cap, "Invalid [Peer] AllowedIPs");
						return false;
					}

					if (out_cfg->allowed_ip_count < WG_MAX_ALLOWED_IPS)
						out_cfg->allowed_ips[out_cfg->allowed_ip_count++] = cidr;

					p += tok_len + (comma ? 1 : 0);
				}
			}
			else if (eq_nocase (key, key_len, "PersistentKeepalive"))
			{
				uint32_t ka = 0;

				if (!eq_nocase (val, val_len, "off"))
				{
					if (!parse_u32 (val, val_len, &ka) || ka > 65535u)
					{
						set_err (err_buf, err_cap, "Invalid [Peer] PersistentKeepalive");
						return false;
					}

					out_cfg->persistent_keepalive = (uint16_t)ka;
				}
			}
		}
	}

	if (!out_cfg->has_private_key)
	{
		set_err (err_buf, err_cap, "Missing [Interface] PrivateKey");
		return false;
	}

	if (!out_cfg->has_ipv4 && !out_cfg->has_ipv6)
	{
		set_err (err_buf, err_cap, "Missing [Interface] Address");
		return false;
	}

	if (!out_cfg->has_peer_public_key)
	{
		set_err (err_buf, err_cap, "Missing [Peer] PublicKey");
		return false;
	}

	if (!out_cfg->has_endpoint)
	{
		set_err (err_buf, err_cap, "Missing [Peer] Endpoint");
		return false;
	}

	// Default AllowedIPs to 0.0.0.0/0 (and ::/0 if IPv6 configured) if omitted
	if (out_cfg->allowed_ip_count == 0)
	{
		if (out_cfg->has_ipv4)
		{
			out_cfg->allowed_ips[out_cfg->allowed_ip_count].is_ipv6 = false;
			out_cfg->allowed_ips[out_cfg->allowed_ip_count].prefix_len = 0;
			out_cfg->allowed_ip_count++;
		}

		if (out_cfg->has_ipv6)
		{
			out_cfg->allowed_ips[out_cfg->allowed_ip_count].is_ipv6 = true;
			out_cfg->allowed_ips[out_cfg->allowed_ip_count].prefix_len = 0;
			out_cfg->allowed_ip_count++;
		}
	}

	return true;
}

//
// CIDR & private/special IP helpers
//

static bool cidr_match_bytes (
	const uint8_t *net,
	const uint8_t *ip,
	uint8_t prefix_len
)
{
	uint8_t full_bytes = prefix_len / 8u;
	uint8_t rem_bits = prefix_len % 8u;

	if (full_bytes > 0 && memcmp (net, ip, full_bytes) != 0)
		return false;

	if (rem_bits > 0)
	{
		uint8_t mask = (uint8_t)(0xFFu << (8u - rem_bits));

		if ((net[full_bytes] & mask) != (ip[full_bytes] & mask))
			return false;
	}

	return true;
}

bool wg_cidr_matches_v4 (
	const WG_CIDR *cidr,
	const uint8_t ip[4]
)
{
	if (!cidr || cidr->is_ipv6)
		return false;

	return cidr_match_bytes (cidr->addr, ip, cidr->prefix_len);
}

bool wg_cidr_matches_v6 (
	const WG_CIDR *cidr,
	const uint8_t ip[16]
)
{
	if (!cidr || !cidr->is_ipv6)
		return false;

	return cidr_match_bytes (cidr->addr, ip, cidr->prefix_len);
}

bool wg_is_private_or_special_v4 (
	const uint8_t ip[4]
)
{
	if (ip[0] == 0) return true; // 0.0.0.0/8
	if (ip[0] == 10) return true; // 10.0.0.0/8
	if (ip[0] == 127) return true; // 127.0.0.0/8
	if (ip[0] == 169 && ip[1] == 254) return true; // 169.254.0.0/16
	if (ip[0] == 172 && (ip[1] >= 16 && ip[1] <= 31)) return true; // 172.16.0.0/12
	if (ip[0] == 192 && ip[1] == 168) return true; // 192.168.0.0/16
	if (ip[0] >= 224) return true; // multicast & broadcast (224.0.0.0/4, 240.0.0.0/4, 255.255.255.255)

	return false;
}

bool wg_is_private_or_special_v6 (
	const uint8_t ip[16]
)
{
	// :: and ::1
	bool all_zero_15 = true;

	for (int i = 0; i < 15; i++)
	{
		if (ip[i] != 0)
		{
			all_zero_15 = false;
			break;
		}
	}

	if (all_zero_15 && (ip[15] == 0 || ip[15] == 1))
		return true;

	// fe80::/10 link-local
	if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80)
		return true;

	// ff00::/8 multicast
	if (ip[0] == 0xFF)
		return true;

	// fc00::/7 ULA
	if ((ip[0] & 0xFE) == 0xFC)
		return true;

	return false;
}

bool wg_config_should_route_v4 (
	const WG_PARSED_CONFIG *cfg,
	const uint8_t dst_ip[4]
)
{
	bool matched_default = false;

	if (!cfg || !cfg->has_ipv4)
		return false;

	// Never tunnel loopback / multicast / broadcast
	if (dst_ip[0] == 127 || dst_ip[0] == 0 || dst_ip[0] >= 224 || (dst_ip[0] == 169 && dst_ip[1] == 254))
		return false;

	for (size_t i = 0; i < cfg->allowed_ip_count; i++)
	{
		const WG_CIDR *c = &cfg->allowed_ips[i];

		if (c->is_ipv6)
			continue;

		if (wg_cidr_matches_v4 (c, dst_ip))
		{
			// Explicit non-default CIDR (e.g. corporate VPN 10.8.0.0/24) always routes!
			if (c->prefix_len > 0)
				return true;

			matched_default = true;
		}
	}

	if (!matched_default)
		return false;

	// If only matched by 0.0.0.0/0, keep local LAN (RFC1918) direct so local network works
	if (wg_is_private_or_special_v4 (dst_ip))
		return false;

	return true;
}

bool wg_config_should_route_v6 (
	const WG_PARSED_CONFIG *cfg,
	const uint8_t dst_ip[16]
)
{
	bool matched_default = false;

	if (!cfg || !cfg->has_ipv6)
		return false;

	// Never tunnel link-local or multicast
	if (dst_ip[0] == 0xFF || (dst_ip[0] == 0xFE && (dst_ip[1] & 0xC0) == 0x80))
		return false;

	for (size_t i = 0; i < cfg->allowed_ip_count; i++)
	{
		const WG_CIDR *c = &cfg->allowed_ips[i];

		if (!c->is_ipv6)
			continue;

		if (wg_cidr_matches_v6 (c, dst_ip))
		{
			if (c->prefix_len > 0)
				return true;

			matched_default = true;
		}
	}

	if (!matched_default)
		return false;

	if (wg_is_private_or_special_v6 (dst_ip))
		return false;

	return true;
}

//
// IPv4/IPv6 Checksums, TCP MSS Clamping, and NAT Rewriting
//

static uint32_t checksum_add (
	uint32_t sum,
	const uint8_t *data,
	size_t len
)
{
	uint64_t acc = sum;

	while (len >= 8)
	{
		acc += ((uint64_t)data[0] << 8) | (uint64_t)data[1];
		acc += ((uint64_t)data[2] << 8) | (uint64_t)data[3];
		acc += ((uint64_t)data[4] << 8) | (uint64_t)data[5];
		acc += ((uint64_t)data[6] << 8) | (uint64_t)data[7];
		data += 8;
		len -= 8;
	}

	while (len >= 2)
	{
		acc += ((uint64_t)data[0] << 8) | (uint64_t)data[1];
		data += 2;
		len -= 2;
	}

	if (len == 1)
		acc += ((uint64_t)data[0] << 8);

	while (acc >> 32)
		acc = (acc & 0xFFFFFFFFULL) + (acc >> 32);

	return (uint32_t)acc;
}

static uint16_t checksum_fold (
	uint32_t sum
)
{
	while (sum >> 16)
		sum = (sum & 0xFFFFu) + (sum >> 16);

	return (uint16_t)(~sum & 0xFFFFu);
}

uint16_t wg_checksum_rfc1071 (
	const uint8_t *data,
	size_t len
)
{
	return checksum_fold (checksum_add (0, data, len));
}

void wg_packet_clamp_tcp_mss (
	uint8_t *pkt,
	size_t pkt_len,
	uint16_t tunnel_mtu
)
{
	uint8_t ver;
	size_t ip_hdr_len;
	uint8_t proto;
	uint16_t max_mss;

	if (!pkt || pkt_len < 40 || tunnel_mtu < 576)
		return;

	ver = (pkt[0] >> 4) & 0x0Fu;

	if (ver == 4)
	{
		ip_hdr_len = (size_t)(pkt[0] & 0x0Fu) * 4u;
		proto = pkt[9];
		max_mss = (uint16_t)(tunnel_mtu - 40u);
	}
	else if (ver == 6)
	{
		ip_hdr_len = 40u;
		proto = pkt[6];
		max_mss = (uint16_t)(tunnel_mtu - 60u);
	}
	else
	{
		return;
	}

	if (proto != 6u || pkt_len < ip_hdr_len + 20u)
		return;

	uint8_t *tcp = pkt + ip_hdr_len;
	uint8_t tcp_flags = tcp[13];

	// Only clamp on SYN packets
	if ((tcp_flags & 0x02u) == 0)
		return;

	size_t tcp_hdr_len = (size_t)((tcp[12] >> 4) & 0x0Fu) * 4u;

	if (tcp_hdr_len <= 20u || ip_hdr_len + tcp_hdr_len > pkt_len)
		return;

	size_t opt = 20u;

	while (opt < tcp_hdr_len)
	{
		uint8_t kind = tcp[opt];

		if (kind == 0u) // End of Options
			break;

		if (kind == 1u) // NOP
		{
			opt += 1;
			continue;
		}

		if (opt + 1 >= tcp_hdr_len)
			break;

		uint8_t opt_len = tcp[opt + 1];

		if (opt_len < 2 || opt + opt_len > tcp_hdr_len)
			break;

		if (kind == 2u && opt_len == 4u) // MSS option
		{
			uint16_t cur_mss = (uint16_t)(((uint16_t)tcp[opt + 2] << 8) | (uint16_t)tcp[opt + 3]);

			if (cur_mss > max_mss)
			{
				tcp[opt + 2] = (uint8_t)(max_mss >> 8);
				tcp[opt + 3] = (uint8_t)(max_mss & 0xFFu);
			}

			break;
		}

		opt += opt_len;
	}
}

bool wg_packet_recalc_checksums (
	uint8_t *pkt,
	size_t pkt_len
)
{
	uint8_t ver;

	if (!pkt || pkt_len < 20)
		return false;

	ver = (pkt[0] >> 4) & 0x0Fu;

	if (ver == 4)
	{
		size_t ihl = (size_t)(pkt[0] & 0x0Fu) * 4u;
		uint8_t proto = pkt[9];

		if (ihl < 20u || ihl > pkt_len)
			return false;

		// Repair Windows LSO/TSO zero TotalLength before computing IPv4 checksum
		if (pkt_len <= 65535u)
		{
			uint16_t cur_tot = (uint16_t)(((uint16_t)pkt[2] << 8) | (uint16_t)pkt[3]);
			if (cur_tot == 0 || cur_tot != (uint16_t)pkt_len)
			{
				pkt[2] = (uint8_t)(pkt_len >> 8);
				pkt[3] = (uint8_t)(pkt_len & 0xFFu);
			}
		}

		// Recompute IPv4 header checksum
		pkt[10] = 0;
		pkt[11] = 0;
		uint16_t ip_csum = wg_checksum_rfc1071 (pkt, ihl);
		pkt[10] = (uint8_t)(ip_csum >> 8);
		pkt[11] = (uint8_t)(ip_csum & 0xFFu);

		size_t l4_len = pkt_len - ihl;
		uint8_t *l4 = pkt + ihl;

		if (proto == 6u && l4_len >= 20u) // TCP
		{
			l4[16] = 0;
			l4[17] = 0;

			uint32_t sum = 0;
			sum = checksum_add (sum, pkt + 12, 8); // src + dst IPv4
			sum += (uint32_t)proto;
			sum += (uint32_t)l4_len;
			sum = checksum_add (sum, l4, l4_len);

			uint16_t csum = checksum_fold (sum);
			l4[16] = (uint8_t)(csum >> 8);
			l4[17] = (uint8_t)(csum & 0xFFu);
		}
		else if (proto == 17u && l4_len >= 8u) // UDP
		{
			l4[6] = 0;
			l4[7] = 0;

			uint32_t sum = 0;
			sum = checksum_add (sum, pkt + 12, 8);
			sum += (uint32_t)proto;
			sum += (uint32_t)l4_len;
			sum = checksum_add (sum, l4, l4_len);

			uint16_t csum = checksum_fold (sum);

			if (csum == 0)
				csum = 0xFFFFu;

			l4[6] = (uint8_t)(csum >> 8);
			l4[7] = (uint8_t)(csum & 0xFFu);
		}
		else if (proto == 1u && l4_len >= 8u) // ICMP
		{
			l4[2] = 0;
			l4[3] = 0;
			uint16_t csum = wg_checksum_rfc1071 (l4, l4_len);
			l4[2] = (uint8_t)(csum >> 8);
			l4[3] = (uint8_t)(csum & 0xFFu);
		}

		return true;
	}
	else if (ver == 6)
	{
		if (pkt_len < 40u)
			return false;

		// Repair Windows LSO/TSO zero IPv6 PayloadLength
		if (pkt_len - 40u <= 65535u)
		{
			uint16_t want_pl = (uint16_t)(pkt_len - 40u);
			uint16_t cur_pl = (uint16_t)(((uint16_t)pkt[4] << 8) | (uint16_t)pkt[5]);
			if (cur_pl == 0 || cur_pl != want_pl)
			{
				pkt[4] = (uint8_t)(want_pl >> 8);
				pkt[5] = (uint8_t)(want_pl & 0xFFu);
			}
		}

		uint8_t proto = pkt[6];
		size_t l4_len = pkt_len - 40u;
		uint8_t *l4 = pkt + 40u;

		if (proto == 6u && l4_len >= 20u) // TCP
		{
			l4[16] = 0;
			l4[17] = 0;

			uint32_t sum = 0;
			sum = checksum_add (sum, pkt + 8, 32); // src + dst IPv6
			sum += (uint32_t)((l4_len >> 16) & 0xFFFFu);
			sum += (uint32_t)(l4_len & 0xFFFFu);
			sum += (uint32_t)proto;
			sum = checksum_add (sum, l4, l4_len);

			uint16_t csum = checksum_fold (sum);
			l4[16] = (uint8_t)(csum >> 8);
			l4[17] = (uint8_t)(csum & 0xFFu);
		}
		else if (proto == 17u && l4_len >= 8u) // UDP
		{
			l4[6] = 0;
			l4[7] = 0;

			uint32_t sum = 0;
			sum = checksum_add (sum, pkt + 8, 32);
			sum += (uint32_t)((l4_len >> 16) & 0xFFFFu);
			sum += (uint32_t)(l4_len & 0xFFFFu);
			sum += (uint32_t)proto;
			sum = checksum_add (sum, l4, l4_len);

			uint16_t csum = checksum_fold (sum);

			if (csum == 0)
				csum = 0xFFFFu;

			l4[6] = (uint8_t)(csum >> 8);
			l4[7] = (uint8_t)(csum & 0xFFu);
		}
		else if (proto == 58u && l4_len >= 8u) // ICMPv6
		{
			l4[2] = 0;
			l4[3] = 0;

			uint32_t sum = 0;
			sum = checksum_add (sum, pkt + 8, 32);
			sum += (uint32_t)((l4_len >> 16) & 0xFFFFu);
			sum += (uint32_t)(l4_len & 0xFFFFu);
			sum += (uint32_t)proto;
			sum = checksum_add (sum, l4, l4_len);

			uint16_t csum = checksum_fold (sum);
			l4[2] = (uint8_t)(csum >> 8);
			l4[3] = (uint8_t)(csum & 0xFFu);
		}

		return true;
	}

	return false;
}

bool wg_nat_rewrite_outbound (
	uint8_t *pkt,
	size_t pkt_len,
	const uint8_t *new_src_ip,
	uint16_t new_src_port,
	const uint8_t *new_dst_ip,
	uint16_t tunnel_mtu
)
{
	uint8_t ver;
	size_t ip_hdr_len;
	uint8_t proto;

	if (!pkt || pkt_len < 20 || !new_src_ip)
		return false;

	ver = (pkt[0] >> 4) & 0x0Fu;

	if (ver == 4)
	{
		ip_hdr_len = (size_t)(pkt[0] & 0x0Fu) * 4u;

		if (ip_hdr_len < 20u || ip_hdr_len > pkt_len)
			return false;

		proto = pkt[9];
		memcpy (pkt + 12, new_src_ip, 4);

		if (new_dst_ip)
			memcpy (pkt + 16, new_dst_ip, 4);
	}
	else if (ver == 6)
	{
		if (pkt_len < 40u)
			return false;

		ip_hdr_len = 40u;
		proto = pkt[6];
		memcpy (pkt + 8, new_src_ip, 16);

		if (new_dst_ip)
			memcpy (pkt + 24, new_dst_ip, 16);
	}
	else
	{
		return false;
	}

	if (new_src_port != 0)
	{
		uint8_t *l4 = pkt + ip_hdr_len;
		size_t l4_len = pkt_len - ip_hdr_len;

		if ((proto == 6u && l4_len >= 20u) || (proto == 17u && l4_len >= 8u))
		{
			l4[0] = (uint8_t)(new_src_port >> 8);
			l4[1] = (uint8_t)(new_src_port & 0xFFu);
		}
		else if ((proto == 1u || proto == 58u) && l4_len >= 8u)
		{
			// ICMP/ICMPv6 Echo Request identifier
			if ((proto == 1u && l4[0] == 8u) || (proto == 58u && l4[0] == 128u))
			{
				l4[4] = (uint8_t)(new_src_port >> 8);
				l4[5] = (uint8_t)(new_src_port & 0xFFu);
			}
		}
	}

	if (tunnel_mtu >= 576u)
		wg_packet_clamp_tcp_mss (pkt, pkt_len, tunnel_mtu);

	return wg_packet_recalc_checksums (pkt, pkt_len);
}

bool wg_nat_rewrite_inbound (
	uint8_t *pkt,
	size_t pkt_len,
	const uint8_t *orig_local_ip,
	uint16_t orig_local_port,
	const uint8_t *orig_remote_ip,
	uint16_t tunnel_mtu
)
{
	uint8_t ver;
	size_t ip_hdr_len;
	uint8_t proto;

	if (!pkt || pkt_len < 20 || !orig_local_ip)
		return false;

	ver = (pkt[0] >> 4) & 0x0Fu;

	if (ver == 4)
	{
		ip_hdr_len = (size_t)(pkt[0] & 0x0Fu) * 4u;

		if (ip_hdr_len < 20u || ip_hdr_len > pkt_len)
			return false;

		proto = pkt[9];
		memcpy (pkt + 16, orig_local_ip, 4);

		if (orig_remote_ip)
			memcpy (pkt + 12, orig_remote_ip, 4);
	}
	else if (ver == 6)
	{
		if (pkt_len < 40u)
			return false;

		ip_hdr_len = 40u;
		proto = pkt[6];
		memcpy (pkt + 24, orig_local_ip, 16);

		if (orig_remote_ip)
			memcpy (pkt + 8, orig_remote_ip, 16);
	}
	else
	{
		return false;
	}

	if (orig_local_port != 0)
	{
		uint8_t *l4 = pkt + ip_hdr_len;
		size_t l4_len = pkt_len - ip_hdr_len;

		if ((proto == 6u && l4_len >= 20u) || (proto == 17u && l4_len >= 8u))
		{
			l4[2] = (uint8_t)(orig_local_port >> 8);
			l4[3] = (uint8_t)(orig_local_port & 0xFFu);
		}
		else if ((proto == 1u || proto == 58u) && l4_len >= 8u)
		{
			// ICMP/ICMPv6 Echo Reply identifier
			if ((proto == 1u && l4[0] == 0u) || (proto == 58u && l4[0] == 129u))
			{
				l4[4] = (uint8_t)(orig_local_port >> 8);
				l4[5] = (uint8_t)(orig_local_port & 0xFFu);
			}
		}
	}

	if (tunnel_mtu >= 576u)
		wg_packet_clamp_tcp_mss (pkt, pkt_len, tunnel_mtu);

	return wg_packet_recalc_checksums (pkt, pkt_len);
}

bool wg_tcp_rewrite_endpoints (
	uint8_t *pkt,
	size_t pkt_len,
	const uint8_t *new_src_ip,
	uint16_t new_src_port,
	const uint8_t *new_dst_ip,
	uint16_t new_dst_port
)
{
	uint8_t ver;
	size_t ip_hdr_len;
	uint8_t proto;
	uint8_t *l4;

	if (!pkt || pkt_len < 40u || !new_src_ip || !new_dst_ip)
		return false;

	ver = (pkt[0] >> 4) & 0x0Fu;

	if (ver == 4)
	{
		ip_hdr_len = (size_t)(pkt[0] & 0x0Fu) * 4u;

		if (ip_hdr_len < 20u || ip_hdr_len + 20u > pkt_len)
			return false;

		proto = pkt[9];
		if (proto != 6u)
			return false;

		memcpy (pkt + 12, new_src_ip, 4);
		memcpy (pkt + 16, new_dst_ip, 4);
	}
	else if (ver == 6)
	{
		if (pkt_len < 60u)
			return false;

		ip_hdr_len = 40u;
		proto = pkt[6];
		if (proto != 6u)
			return false;

		memcpy (pkt + 8, new_src_ip, 16);
		memcpy (pkt + 24, new_dst_ip, 16);
	}
	else
	{
		return false;
	}

	l4 = pkt + ip_hdr_len;
	l4[0] = (uint8_t)(new_src_port >> 8);
	l4[1] = (uint8_t)(new_src_port & 0xFFu);
	l4[2] = (uint8_t)(new_dst_port >> 8);
	l4[3] = (uint8_t)(new_dst_port & 0xFFu);

	return wg_packet_recalc_checksums (pkt, pkt_len);
}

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
)
{
	size_t ip_len = is_ipv6 ? 40u : 20u;
	size_t udp_len = 8u + payload_len;
	size_t total_len = ip_len + udp_len;
	uint8_t *udp;

	if (!out_buf || !src_ip || !dst_ip || !out_len)
		return false;

	if (payload_len > 0 && !payload)
		return false;

	if (udp_len > 65535u || total_len > 65535u || total_len > out_cap)
		return false;

	memset (out_buf, 0, ip_len + 8u);

	if (!is_ipv6)
	{
		out_buf[0] = 0x45u; // IPv4, IHL=5 (20 bytes)
		out_buf[2] = (uint8_t)(total_len >> 8);
		out_buf[3] = (uint8_t)(total_len & 0xFFu);
		out_buf[6] = 0x40u; // DF
		out_buf[8] = 64u;   // TTL
		out_buf[9] = 17u;   // UDP
		memcpy (out_buf + 12, src_ip, 4);
		memcpy (out_buf + 16, dst_ip, 4);
	}
	else
	{
		out_buf[0] = 0x60u; // IPv6
		out_buf[4] = (uint8_t)(udp_len >> 8);
		out_buf[5] = (uint8_t)(udp_len & 0xFFu);
		out_buf[6] = 17u;   // Next Header: UDP
		out_buf[7] = 64u;   // Hop Limit
		memcpy (out_buf + 8, src_ip, 16);
		memcpy (out_buf + 24, dst_ip, 16);
	}

	udp = out_buf + ip_len;
	udp[0] = (uint8_t)(src_port >> 8);
	udp[1] = (uint8_t)(src_port & 0xFFu);
	udp[2] = (uint8_t)(dst_port >> 8);
	udp[3] = (uint8_t)(dst_port & 0xFFu);
	udp[4] = (uint8_t)(udp_len >> 8);
	udp[5] = (uint8_t)(udp_len & 0xFFu);

	if (payload_len > 0)
		memcpy (udp + 8u, payload, payload_len);

	if (!wg_packet_recalc_checksums (out_buf, total_len))
		return false;

	*out_len = total_len;
	return true;
}

bool wg_tcp_segment_lso (
	uint8_t *pkt,
	size_t pkt_len,
	uint16_t max_mtu,
	WG_SEGMENT_CALLBACK cb,
	void *ctx
)
{
	uint8_t ver;
	size_t ip_hdr_len;
	uint8_t proto;

	if (!pkt || pkt_len < 20u || !cb)
		return false;

	if (max_mtu < 576u)
		max_mtu = 576u;

	ver = (pkt[0] >> 4) & 0x0Fu;

	if (ver == 4)
	{
		ip_hdr_len = (size_t)(pkt[0] & 0x0Fu) * 4u;
		if (ip_hdr_len < 20u || ip_hdr_len > pkt_len)
			return false;
		proto = pkt[9];
	}
	else if (ver == 6)
	{
		if (pkt_len < 40u)
			return false;
		ip_hdr_len = 40u;
		proto = pkt[6];
	}
	else
	{
		return false;
	}

	if (proto != 6u || pkt_len <= (size_t)max_mtu)
	{
		// Repair zero LSO IP length if needed, then emit single packet
		if (ver == 4 && pkt_len <= 65535u)
		{
			uint16_t cur_tot = (uint16_t)(((uint16_t)pkt[2] << 8) | (uint16_t)pkt[3]);
			if (cur_tot == 0)
			{
				pkt[2] = (uint8_t)(pkt_len >> 8);
				pkt[3] = (uint8_t)(pkt_len & 0xFFu);
				wg_packet_recalc_checksums (pkt, pkt_len);
			}
		}
		else if (ver == 6 && pkt_len - 40u <= 65535u)
		{
			uint16_t cur_pl = (uint16_t)(((uint16_t)pkt[4] << 8) | (uint16_t)pkt[5]);
			if (cur_pl == 0 && pkt_len > 40u)
			{
				uint16_t pl = (uint16_t)(pkt_len - 40u);
				pkt[4] = (uint8_t)(pl >> 8);
				pkt[5] = (uint8_t)(pl & 0xFFu);
				wg_packet_recalc_checksums (pkt, pkt_len);
			}
		}

		cb (pkt, pkt_len, ctx);
		return true;
	}

	if (ip_hdr_len + 20u > pkt_len)
		return false;

	const uint8_t *tcp = pkt + ip_hdr_len;
	size_t tcp_hdr_len = (size_t)((tcp[12] >> 4) & 0x0Fu) * 4u;

	if (tcp_hdr_len < 20u || ip_hdr_len + tcp_hdr_len > pkt_len)
		return false;

	size_t hdr_total = ip_hdr_len + tcp_hdr_len;
	size_t payload_len = pkt_len - hdr_total;

	if (payload_len == 0 || (size_t)max_mtu <= hdr_total || (size_t)max_mtu > 2048u)
	{
		wg_packet_recalc_checksums (pkt, pkt_len);
		cb (pkt, pkt_len, ctx);
		return true;
	}

	size_t max_seg_payload = (size_t)max_mtu - hdr_total;
	uint16_t ip_id = (ver == 4) ? (uint16_t)(((uint16_t)pkt[4] << 8) | (uint16_t)pkt[5]) : 0u;
	uint32_t base_seq = ((uint32_t)tcp[4] << 24) | ((uint32_t)tcp[5] << 16) | ((uint32_t)tcp[6] << 8) | (uint32_t)tcp[7];
	uint8_t base_flags = tcp[13];

	uint8_t seg_buf[2048];
	size_t off = 0;
	uint16_t seg_idx = 0;

	while (off < payload_len)
	{
		size_t chunk = payload_len - off;
		if (chunk > max_seg_payload)
			chunk = max_seg_payload;

		bool is_first = (off == 0);
		bool is_last = (off + chunk >= payload_len);
		size_t seg_len = hdr_total + chunk;

		memcpy (seg_buf, pkt, hdr_total);
		memcpy (seg_buf + hdr_total, pkt + hdr_total + off, chunk);

		if (ver == 4)
		{
			uint16_t new_id = (uint16_t)(ip_id + seg_idx);
			seg_buf[2] = (uint8_t)(seg_len >> 8);
			seg_buf[3] = (uint8_t)(seg_len & 0xFFu);
			seg_buf[4] = (uint8_t)(new_id >> 8);
			seg_buf[5] = (uint8_t)(new_id & 0xFFu);
		}
		else
		{
			uint16_t pl = (uint16_t)(seg_len - 40u);
			seg_buf[4] = (uint8_t)(pl >> 8);
			seg_buf[5] = (uint8_t)(pl & 0xFFu);
		}

		uint8_t *seg_tcp = seg_buf + ip_hdr_len;
		uint32_t new_seq = base_seq + (uint32_t)off;
		seg_tcp[4] = (uint8_t)(new_seq >> 24);
		seg_tcp[5] = (uint8_t)((new_seq >> 16) & 0xFFu);
		seg_tcp[6] = (uint8_t)((new_seq >> 8) & 0xFFu);
		seg_tcp[7] = (uint8_t)(new_seq & 0xFFu);

		uint8_t flags = base_flags;
		if (!is_last)
			flags &= (uint8_t)~(0x01u | 0x08u); // clear FIN, PSH on non-final segments
		if (!is_first)
			flags &= (uint8_t)~(0x02u | 0x80u); // clear SYN, CWR on subsequent segments
		seg_tcp[13] = flags;

		wg_packet_recalc_checksums (seg_buf, seg_len);
		cb (seg_buf, seg_len, ctx);

		off += chunk;
		seg_idx++;
	}

	return true;
}
