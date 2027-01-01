// simplewall
// Copyright (c) 2016-2026 Henry++
// Portable IP/CIDR/Range/Port/Domain rule matcher & DNS response parser for tunnel routing

#include "wg_routing.h"
#include "wg_config.h"

#include <string.h>

static bool is_ws (char c)
{
	return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

static char lower_ch (char c)
{
	if (c >= 'A' && c <= 'Z')
		return (char)(c + ('a' - 'A'));
	return c;
}

static void trim (const char **p, size_t *len)
{
	while (*len > 0 && is_ws (**p))
	{
		(*p)++;
		(*len)--;
	}

	while (*len > 0 && is_ws ((*p)[*len - 1]))
	{
		(*len)--;
	}
}

static bool parse_port_val (const char *s, size_t len, uint16_t *out)
{
	uint32_t v = 0;

	if (len == 0)
		return false;

	for (size_t i = 0; i < len; i++)
	{
		if (s[i] < '0' || s[i] > '9')
			return false;

		v = v * 10u + (uint32_t)(s[i] - '0');

		if (v > 65535u)
			return false;
	}

	*out = (uint16_t)v;
	return true;
}

static bool parse_port_or_range (const char *s, size_t len, uint16_t *start, uint16_t *end)
{
	const char *dash = (const char *)memchr (s, '-', len);

	if (!dash)
	{
		uint16_t p = 0;
		if (!parse_port_val (s, len, &p))
			return false;
		*start = p;
		*end = p;
		return true;
	}

	size_t l1 = (size_t)(dash - s);
	size_t l2 = len - l1 - 1;
	uint16_t p1 = 0, p2 = 0;

	if (!parse_port_val (s, l1, &p1) || !parse_port_val (dash + 1, l2, &p2) || p1 > p2)
		return false;

	*start = p1;
	*end = p2;
	return true;
}

static bool parse_ip_any (const char *s, size_t len, uint8_t out[16], bool *is_ipv6)
{
	trim (&s, &len);

	if (len >= 2 && s[0] == '[' && s[len - 1] == ']')
	{
		s++;
		len -= 2;
	}

	if (wg_parse_ipv4 (s, len, out))
	{
		*is_ipv6 = false;
		return true;
	}

	if (wg_parse_ipv6 (s, len, out))
	{
		*is_ipv6 = true;
		return true;
	}

	return false;
}

bool wg_rule_parse_token (
	const char *token,
	size_t token_len,
	PWG_RULE_TOKEN out_tok
)
{
	const char *ip_part;
	size_t ip_len;

	if (!token || !out_tok)
		return false;

	memset (out_tok, 0, sizeof (*out_tok));
	trim (&token, &token_len);

	if (token_len == 0)
		return false;

	// Case 1: Pure port or port range (digits and optional single '-')
	if (parse_port_or_range (token, token_len, &out_tok->port_start, &out_tok->port_end))
	{
		out_tok->has_port = true;
		return true;
	}

	ip_part = token;
	ip_len = token_len;

	// Extract optional trailing :port (careful with IPv6 colons vs [ipv6]:port)
	if (token[0] == '[')
	{
		const char *close_b = (const char *)memchr (token, ']', token_len);

		if (close_b && (size_t)(close_b - token) + 2 <= token_len && close_b[1] == ':')
		{
			const char *pstr = close_b + 2;
			size_t plen = token_len - (size_t)(pstr - token);

			if (!parse_port_or_range (pstr, plen, &out_tok->port_start, &out_tok->port_end))
				return false;

			out_tok->has_port = true;
			ip_part = token + 1;
			ip_len = (size_t)(close_b - ip_part);
		}
	}
	else
	{
		// Count colons: if exactly 1 colon, it's IPv4:port or IPv4-IPv4:port
		size_t colons = 0;
		const char *last_colon = NULL;

		for (size_t i = 0; i < token_len; i++)
		{
			if (token[i] == ':')
			{
				colons++;
				last_colon = token + i;
			}
		}

		if (colons == 1 && last_colon)
		{
			const char *pstr = last_colon + 1;
			size_t plen = token_len - (size_t)(pstr - token);

			if (!parse_port_or_range (pstr, plen, &out_tok->port_start, &out_tok->port_end))
				return false;

			out_tok->has_port = true;
			ip_len = (size_t)(last_colon - token);
		}
	}

	// Check for CIDR slash
	const char *slash = (const char *)memchr (ip_part, '/', ip_len);

	if (slash)
	{
		size_t addr_len = (size_t)(slash - ip_part);
		uint16_t pref = 0;

		if (!parse_ip_any (ip_part, addr_len, out_tok->ip_start, &out_tok->is_ipv6))
			return false;

		if (!parse_port_val (slash + 1, ip_len - addr_len - 1, &pref))
			return false;

		if ((!out_tok->is_ipv6 && pref > 32u) || (out_tok->is_ipv6 && pref > 128u))
			return false;

		out_tok->has_ip = true;
		out_tok->is_cidr = true;
		out_tok->prefix_len = (uint8_t)pref;
		return true;
	}

	// Check for IP range '-'
	const char *dash = (const char *)memchr (ip_part, '-', ip_len);

	if (dash)
	{
		bool v6_a = false, v6_b = false;
		size_t l1 = (size_t)(dash - ip_part);
		size_t l2 = ip_len - l1 - 1;

		if (!parse_ip_any (ip_part, l1, out_tok->ip_start, &v6_a))
			return false;

		if (!parse_ip_any (dash + 1, l2, out_tok->ip_end, &v6_b))
			return false;

		if (v6_a != v6_b)
			return false;

		out_tok->has_ip = true;
		out_tok->is_range = true;
		out_tok->is_ipv6 = v6_a;
		return true;
	}

	// Single IP
	if (parse_ip_any (ip_part, ip_len, out_tok->ip_start, &out_tok->is_ipv6))
	{
		out_tok->has_ip = true;
		out_tok->is_cidr = true;
		out_tok->prefix_len = out_tok->is_ipv6 ? 128u : 32u;
		return true;
	}

	return false;
}

static bool token_matches (
	const WG_RULE_TOKEN *tok,
	bool is_ipv6,
	const uint8_t *ip,
	uint16_t port
)
{
	if (tok->has_port)
	{
		if (port < tok->port_start || port > tok->port_end)
			return false;
	}

	if (tok->has_ip)
	{
		if (tok->is_ipv6 != is_ipv6)
			return false;

		size_t n = is_ipv6 ? 16u : 4u;

		if (tok->is_range)
		{
			if (memcmp (ip, tok->ip_start, n) < 0 || memcmp (ip, tok->ip_end, n) > 0)
				return false;
		}
		else if (tok->is_cidr)
		{
			WG_CIDR c;
			memset (&c, 0, sizeof (c));
			memcpy (c.addr, tok->ip_start, n);
			c.prefix_len = tok->prefix_len;
			c.is_ipv6 = is_ipv6;

			if (is_ipv6 ? !wg_cidr_matches_v6 (&c, ip) : !wg_cidr_matches_v4 (&c, ip))
				return false;
		}
	}

	return true;
}

bool wg_rule_match_spec (
	const char *rule_spec,
	size_t rule_spec_len,
	bool is_ipv6,
	const uint8_t *ip,
	uint16_t port
)
{
	size_t pos = 0;
	bool has_any_token = false;

	if (!rule_spec || rule_spec_len == 0)
		return true;

	while (pos < rule_spec_len)
	{
		const char *semi = (const char *)memchr (rule_spec + pos, ';', rule_spec_len - pos);
		size_t tok_len = semi ? (size_t)(semi - (rule_spec + pos)) : (rule_spec_len - pos);
		const char *tok = rule_spec + pos;
		size_t tlen = tok_len;

		trim (&tok, &tlen);

		if (tlen > 0)
		{
			WG_RULE_TOKEN parsed;
			has_any_token = true;

			if (wg_rule_parse_token (tok, tlen, &parsed))
			{
				if (token_matches (&parsed, is_ipv6, ip, port))
					return true;
			}
		}

		pos += tok_len + (semi ? 1 : 0);
	}

	return !has_any_token;
}

//
// Domain pattern matching
//

static bool domain_match_single (
	const char *pat,
	size_t pat_len,
	const char *qname,
	size_t qlen
)
{
	bool wildcard = false;

	trim (&pat, &pat_len);

	// Strip trailing dot on pattern
	while (pat_len > 0 && pat[pat_len - 1] == '.')
		pat_len--;

	if (pat_len == 0 || qlen == 0)
		return false;

	if (pat_len >= 2 && pat[0] == '*' && pat[1] == '.')
	{
		wildcard = true;
		pat += 2;
		pat_len -= 2;
	}
	else if (pat[0] == '.')
	{
		wildcard = true;
		pat += 1;
		pat_len -= 1;
	}

	if (pat_len == 0)
		return false;

	if (!wildcard)
	{
		if (qlen != pat_len)
			return false;

		for (size_t i = 0; i < pat_len; i++)
		{
			if (lower_ch (qname[i]) != lower_ch (pat[i]))
				return false;
		}

		return true;
	}

	// Wildcard "*.example.com" matches "example.com" AND "a.b.example.com", but NOT "notexample.com"
	if (qlen < pat_len)
		return false;

	size_t offset = qlen - pat_len;

	if (offset > 0 && qname[offset - 1] != '.')
		return false;

	for (size_t i = 0; i < pat_len; i++)
	{
		if (lower_ch (qname[offset + i]) != lower_ch (pat[i]))
			return false;
	}

	return true;
}

bool wg_domain_match_list (
	const char *patterns,
	size_t patterns_len,
	const char *qname
)
{
	size_t qlen;
	size_t pos = 0;

	if (!patterns || patterns_len == 0 || !qname || !qname[0])
		return false;

	qlen = strlen (qname);

	while (qlen > 0 && qname[qlen - 1] == '.')
		qlen--;

	if (qlen == 0)
		return false;

	while (pos < patterns_len)
	{
		size_t end = pos;

		while (end < patterns_len && patterns[end] != ';' && patterns[end] != ',')
			end++;

		if (domain_match_single (patterns + pos, end - pos, qname, qlen))
			return true;

		pos = (end < patterns_len) ? (end + 1) : patterns_len;
	}

	return false;
}

//
// RFC 1035 DNS Response Parser (extracts QNAME + A/AAAA records with compression support)
//

static bool dns_read_name (
	const uint8_t *msg,
	size_t msg_len,
	size_t *io_offset,
	char *out_name,
	size_t out_cap
)
{
	size_t off = *io_offset;
	size_t out_len = 0;
	bool jumped = false;
	int jumps = 0;

	if (out_name && out_cap > 0)
		out_name[0] = '\0';

	while (off < msg_len)
	{
		uint8_t label_len = msg[off];

		if (label_len == 0)
		{
			if (!jumped)
				*io_offset = off + 1;

			if (out_name && out_cap > 0)
				out_name[out_len < out_cap ? out_len : out_cap - 1] = '\0';

			return true;
		}

		// Compression pointer (top two bits 11)
		if ((label_len & 0xC0u) == 0xC0u)
		{
			if (off + 1 >= msg_len)
				return false;

			uint16_t ptr = (uint16_t)(((uint16_t)(label_len & 0x3Fu) << 8) | msg[off + 1]);

			if (ptr >= msg_len || ++jumps > 16)
				return false;

			if (!jumped)
			{
				*io_offset = off + 2;
				jumped = true;
			}

			off = ptr;
			continue;
		}

		// Reject reserved label types
		if ((label_len & 0xC0u) != 0)
			return false;

		off += 1;

		if (off + label_len > msg_len)
			return false;

		if (out_name && out_cap > 0)
		{
			if (out_len > 0 && out_len + 1 < out_cap)
				out_name[out_len++] = '.';

			for (uint8_t i = 0; i < label_len; i++)
			{
				if (out_len + 1 < out_cap)
					out_name[out_len++] = lower_ch ((char)msg[off + i]);
			}
		}

		off += label_len;
	}

	return false;
}

bool wg_dns_parse_response (
	const uint8_t *dns_payload,
	size_t payload_len,
	PWG_DNS_PARSED out_dns
)
{
	uint16_t flags, qdcount, ancount;
	size_t off = 12;

	if (!dns_payload || payload_len < 12 || !out_dns)
		return false;

	memset (out_dns, 0, sizeof (*out_dns));

	flags = (uint16_t)(((uint16_t)dns_payload[2] << 8) | dns_payload[3]);

	// Must be a response (QR=1) with NOERROR (RCODE=0)
	if ((flags & 0x8000u) == 0 || (flags & 0x000Fu) != 0)
		return false;

	qdcount = (uint16_t)(((uint16_t)dns_payload[4] << 8) | dns_payload[5]);
	ancount = (uint16_t)(((uint16_t)dns_payload[6] << 8) | dns_payload[7]);

	if (qdcount == 0 || ancount == 0)
		return false;

	// Parse question section (capture first QNAME)
	for (uint16_t q = 0; q < qdcount; q++)
	{
		if (!dns_read_name (dns_payload, payload_len, &off, (q == 0) ? out_dns->qname : NULL, (q == 0) ? sizeof (out_dns->qname) : 0))
			return false;

		if (off + 4 > payload_len)
			return false;

		off += 4; // QTYPE + QCLASS
	}

	// Parse answer section
	for (uint16_t a = 0; a < ancount && off < payload_len; a++)
	{
		if (!dns_read_name (dns_payload, payload_len, &off, NULL, 0))
			break;

		if (off + 10 > payload_len)
			break;

		uint16_t rtype = (uint16_t)(((uint16_t)dns_payload[off] << 8) | dns_payload[off + 1]);
		uint16_t rclass = (uint16_t)(((uint16_t)dns_payload[off + 2] << 8) | dns_payload[off + 3]);
		uint32_t ttl = ((uint32_t)dns_payload[off + 4] << 24) |
			((uint32_t)dns_payload[off + 5] << 16) |
			((uint32_t)dns_payload[off + 6] << 8) |
			((uint32_t)dns_payload[off + 7]);
		uint16_t rdlen = (uint16_t)(((uint16_t)dns_payload[off + 8] << 8) | dns_payload[off + 9]);
		off += 10;

		if (off + rdlen > payload_len)
			break;

		if (rclass == 1u && out_dns->answer_count < WG_DNS_MAX_ANSWERS)
		{
			if (rtype == 1u && rdlen == 4u) // A record
			{
				WG_DNS_ANSWER *ans = &out_dns->answers[out_dns->answer_count++];
				memcpy (ans->ip, dns_payload + off, 4);
				ans->ttl = ttl;
				ans->is_ipv6 = false;
			}
			else if (rtype == 28u && rdlen == 16u) // AAAA record
			{
				WG_DNS_ANSWER *ans = &out_dns->answers[out_dns->answer_count++];
				memcpy (ans->ip, dns_payload + off, 16);
				ans->ttl = ttl;
				ans->is_ipv6 = true;
			}
		}

		off += rdlen;
	}

	return (out_dns->qname[0] != '\0' && out_dns->answer_count > 0);
}
