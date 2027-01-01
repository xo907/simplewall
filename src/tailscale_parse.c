// simplewall
// Copyright (c) 2016-2026 Henry++
// Portable parser for `tailscale status --json` output

#include "tailscale_parse.h"
#include "wg_config.h"

#include <string.h>
#include <stdio.h>

typedef struct _JSON_CURSOR
{
	const char *p;
	const char *end;
} JSON_CURSOR;

static void j_skip_ws (JSON_CURSOR *c)
{
	while (c->p < c->end)
	{
		char ch = *c->p;
		if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
			c->p++;
		else
			break;
	}
}

static bool j_parse_string (JSON_CURSOR *c, char *out, size_t out_cap)
{
	size_t len = 0;

	j_skip_ws (c);

	if (c->p >= c->end || *c->p != '"')
		return false;

	c->p++;

	while (c->p < c->end)
	{
		char ch = *c->p++;

		if (ch == '"')
		{
			if (out && out_cap > 0)
				out[len < out_cap ? len : out_cap - 1] = '\0';
			return true;
		}

		if (ch == '\\')
		{
			if (c->p >= c->end)
				return false;

			char esc = *c->p++;

			switch (esc)
			{
				case '"': ch = '"'; break;
				case '\\': ch = '\\'; break;
				case '/': ch = '/'; break;
				case 'b': ch = '\b'; break;
				case 'f': ch = '\f'; break;
				case 'n': ch = '\n'; break;
				case 'r': ch = '\r'; break;
				case 't': ch = '\t'; break;
				case 'u':
				{
					// Skip 4 hex digits; represent non-ASCII safely if needed
					if (c->end - c->p < 4)
						return false;

					unsigned int cp = 0;
					for (int i = 0; i < 4; i++)
					{
						char h = c->p[i];
						cp <<= 4;
						if (h >= '0' && h <= '9') cp |= (unsigned int)(h - '0');
						else if (h >= 'a' && h <= 'f') cp |= (unsigned int)(h - 'a' + 10);
						else if (h >= 'A' && h <= 'F') cp |= (unsigned int)(h - 'A' + 10);
						else return false;
					}
					c->p += 4;
					ch = (cp < 0x80u) ? (char)cp : '?';
					break;
				}
				default:
					ch = esc;
					break;
			}
		}

		if (out && out_cap > 0 && len + 1 < out_cap)
			out[len] = ch;

		len++;
	}

	return false;
}

static bool j_parse_bool (JSON_CURSOR *c, bool *out)
{
	j_skip_ws (c);

	if ((size_t)(c->end - c->p) >= 4 && memcmp (c->p, "true", 4) == 0)
	{
		c->p += 4;
		*out = true;
		return true;
	}

	if ((size_t)(c->end - c->p) >= 5 && memcmp (c->p, "false", 5) == 0)
	{
		c->p += 5;
		*out = false;
		return true;
	}

	return false;
}

static bool j_parse_u64 (JSON_CURSOR *c, uint64_t *out)
{
	uint64_t val = 0;
	bool neg = false;
	bool any = false;

	j_skip_ws (c);

	if (c->p < c->end && *c->p == '-')
	{
		neg = true;
		c->p++;
	}

	while (c->p < c->end && *c->p >= '0' && *c->p <= '9')
	{
		val = val * 10u + (uint64_t)(*c->p - '0');
		c->p++;
		any = true;
	}

	// Skip optional fraction/exponent
	if (c->p < c->end && (*c->p == '.' || *c->p == 'e' || *c->p == 'E'))
	{
		while (c->p < c->end)
		{
			char ch = *c->p;
			if ((ch >= '0' && ch <= '9') || ch == '.' || ch == 'e' || ch == 'E' || ch == '+' || ch == '-')
				c->p++;
			else
				break;
		}
	}

	if (!any)
		return false;

	*out = neg ? 0 : val;
	return true;
}

static bool j_skip_value (JSON_CURSOR *c, int depth)
{
	if (depth > 64)
		return false;

	j_skip_ws (c);

	if (c->p >= c->end)
		return false;

	char ch = *c->p;

	if (ch == '"')
	{
		return j_parse_string (c, NULL, 0);
	}
	else if (ch == '{')
	{
		c->p++;
		j_skip_ws (c);

		if (c->p < c->end && *c->p == '}')
		{
			c->p++;
			return true;
		}

		while (c->p < c->end)
		{
			if (!j_parse_string (c, NULL, 0))
				return false;

			j_skip_ws (c);
			if (c->p >= c->end || *c->p != ':')
				return false;
			c->p++;

			if (!j_skip_value (c, depth + 1))
				return false;

			j_skip_ws (c);
			if (c->p < c->end && *c->p == ',')
			{
				c->p++;
				continue;
			}
			if (c->p < c->end && *c->p == '}')
			{
				c->p++;
				return true;
			}

			return false;
		}

		return false;
	}
	else if (ch == '[')
	{
		c->p++;
		j_skip_ws (c);

		if (c->p < c->end && *c->p == ']')
		{
			c->p++;
			return true;
		}

		while (c->p < c->end)
		{
			if (!j_skip_value (c, depth + 1))
				return false;

			j_skip_ws (c);
			if (c->p < c->end && *c->p == ',')
			{
				c->p++;
				continue;
			}
			if (c->p < c->end && *c->p == ']')
			{
				c->p++;
				return true;
			}

			return false;
		}

		return false;
	}
	else if (ch == 't' && (size_t)(c->end - c->p) >= 4 && memcmp (c->p, "true", 4) == 0)
	{
		c->p += 4;
		return true;
	}
	else if (ch == 'f' && (size_t)(c->end - c->p) >= 5 && memcmp (c->p, "false", 5) == 0)
	{
		c->p += 5;
		return true;
	}
	else if (ch == 'n' && (size_t)(c->end - c->p) >= 4 && memcmp (c->p, "null", 4) == 0)
	{
		c->p += 4;
		return true;
	}
	else if ((ch >= '0' && ch <= '9') || ch == '-')
	{
		uint64_t dummy = 0;
		return j_parse_u64 (c, &dummy);
	}

	return false;
}

static bool j_parse_ip_array (
	JSON_CURSOR *c,
	uint8_t ipv4[4],
	bool *has_ipv4,
	uint8_t ipv6[16],
	bool *has_ipv6
)
{
	j_skip_ws (c);

	if (c->p >= c->end)
		return false;

	if ((size_t)(c->end - c->p) >= 4 && memcmp (c->p, "null", 4) == 0)
	{
		c->p += 4;
		return true;
	}

	if (*c->p != '[')
		return j_skip_value (c, 0);

	c->p++;
	j_skip_ws (c);

	if (c->p < c->end && *c->p == ']')
	{
		c->p++;
		return true;
	}

	while (c->p < c->end)
	{
		char ip_str[64] = {0};

		if (!j_parse_string (c, ip_str, sizeof (ip_str)))
			return false;

		size_t n = strlen (ip_str);

		if (!*has_ipv4 && wg_parse_ipv4 (ip_str, n, ipv4))
			*has_ipv4 = true;
		else if (!*has_ipv6 && wg_parse_ipv6 (ip_str, n, ipv6))
			*has_ipv6 = true;

		j_skip_ws (c);

		if (c->p < c->end && *c->p == ',')
		{
			c->p++;
			continue;
		}
		if (c->p < c->end && *c->p == ']')
		{
			c->p++;
			return true;
		}

		return false;
	}

	return false;
}

static bool j_parse_location (JSON_CURSOR *c, PTS_EXIT_NODE node)
{
	j_skip_ws (c);

	if (c->p >= c->end)
		return false;

	if ((size_t)(c->end - c->p) >= 4 && memcmp (c->p, "null", 4) == 0)
	{
		c->p += 4;
		return true;
	}

	if (*c->p != '{')
		return j_skip_value (c, 0);

	c->p++;
	j_skip_ws (c);

	if (c->p < c->end && *c->p == '}')
	{
		c->p++;
		return true;
	}

	while (c->p < c->end)
	{
		char key[64] = {0};

		if (!j_parse_string (c, key, sizeof (key)))
			return false;

		j_skip_ws (c);
		if (c->p >= c->end || *c->p != ':')
			return false;
		c->p++;

		if (strcmp (key, "Country") == 0)
		{
			if (!j_parse_string (c, node->country, sizeof (node->country)))
				return false;
		}
		else if (strcmp (key, "City") == 0)
		{
			if (!j_parse_string (c, node->city, sizeof (node->city)))
				return false;
		}
		else if (strcmp (key, "CountryCode") == 0)
		{
			if (!j_parse_string (c, node->country_code, sizeof (node->country_code)))
				return false;
		}
		else
		{
			if (!j_skip_value (c, 0))
				return false;
		}

		j_skip_ws (c);
		if (c->p < c->end && *c->p == ',')
		{
			c->p++;
			continue;
		}
		if (c->p < c->end && *c->p == '}')
		{
			c->p++;
			return true;
		}

		return false;
	}

	return false;
}

static bool j_parse_peer_obj (JSON_CURSOR *c, PTS_EXIT_NODE node, bool *is_exit_option)
{
	*is_exit_option = false;
	memset (node, 0, sizeof (*node));

	j_skip_ws (c);

	if (c->p >= c->end || *c->p != '{')
		return j_skip_value (c, 0);

	c->p++;
	j_skip_ws (c);

	if (c->p < c->end && *c->p == '}')
	{
		c->p++;
		return true;
	}

	while (c->p < c->end)
	{
		char key[64] = {0};

		if (!j_parse_string (c, key, sizeof (key)))
			return false;

		j_skip_ws (c);
		if (c->p >= c->end || *c->p != ':')
			return false;
		c->p++;

		if (strcmp (key, "ID") == 0)
		{
			if (!j_parse_string (c, node->id, sizeof (node->id)))
				return false;
		}
		else if (strcmp (key, "HostName") == 0)
		{
			if (!j_parse_string (c, node->hostname, sizeof (node->hostname)))
				return false;
		}
		else if (strcmp (key, "DNSName") == 0)
		{
			if (!j_parse_string (c, node->dns_name, sizeof (node->dns_name)))
				return false;
		}
		else if (strcmp (key, "TailscaleIPs") == 0)
		{
			if (!j_parse_ip_array (c, node->ipv4, &node->has_ipv4, node->ipv6, &node->has_ipv6))
				return false;
		}
		else if (strcmp (key, "ExitNodeOption") == 0)
		{
			if (!j_parse_bool (c, is_exit_option))
				return false;
		}
		else if (strcmp (key, "ExitNode") == 0)
		{
			if (!j_parse_bool (c, &node->is_active))
				return false;
		}
		else if (strcmp (key, "Online") == 0)
		{
			if (!j_parse_bool (c, &node->is_online))
				return false;
		}
		else if (strcmp (key, "RxBytes") == 0)
		{
			if (!j_parse_u64 (c, &node->rx_bytes))
				return false;
		}
		else if (strcmp (key, "TxBytes") == 0)
		{
			if (!j_parse_u64 (c, &node->tx_bytes))
				return false;
		}
		else if (strcmp (key, "Location") == 0)
		{
			if (!j_parse_location (c, node))
				return false;
		}
		else
		{
			if (!j_skip_value (c, 0))
				return false;
		}

		j_skip_ws (c);
		if (c->p < c->end && *c->p == ',')
		{
			c->p++;
			continue;
		}
		if (c->p < c->end && *c->p == '}')
		{
			c->p++;
			return true;
		}

		return false;
	}

	return false;
}

static bool j_parse_self_obj (JSON_CURSOR *c, PTS_STATUS status)
{
	j_skip_ws (c);

	if (c->p >= c->end)
		return false;

	if ((size_t)(c->end - c->p) >= 4 && memcmp (c->p, "null", 4) == 0)
	{
		c->p += 4;
		return true;
	}

	if (*c->p != '{')
		return j_skip_value (c, 0);

	c->p++;
	j_skip_ws (c);

	if (c->p < c->end && *c->p == '}')
	{
		c->p++;
		return true;
	}

	while (c->p < c->end)
	{
		char key[64] = {0};

		if (!j_parse_string (c, key, sizeof (key)))
			return false;

		j_skip_ws (c);
		if (c->p >= c->end || *c->p != ':')
			return false;
		c->p++;

		if (strcmp (key, "HostName") == 0)
		{
			if (!j_parse_string (c, status->self_hostname, sizeof (status->self_hostname)))
				return false;
		}
		else if (strcmp (key, "DNSName") == 0)
		{
			if (!j_parse_string (c, status->self_dns_name, sizeof (status->self_dns_name)))
				return false;
		}
		else if (strcmp (key, "TailscaleIPs") == 0)
		{
			if (!j_parse_ip_array (c, status->self_ipv4, &status->has_self_ipv4, status->self_ipv6, &status->has_self_ipv6))
				return false;
		}
		else
		{
			if (!j_skip_value (c, 0))
				return false;
		}

		j_skip_ws (c);
		if (c->p < c->end && *c->p == ',')
		{
			c->p++;
			continue;
		}
		if (c->p < c->end && *c->p == '}')
		{
			c->p++;
			return true;
		}

		return false;
	}

	return false;
}

static bool j_parse_peers_map (JSON_CURSOR *c, PTS_STATUS status)
{
	j_skip_ws (c);

	if (c->p >= c->end)
		return false;

	if ((size_t)(c->end - c->p) >= 4 && memcmp (c->p, "null", 4) == 0)
	{
		c->p += 4;
		return true;
	}

	if (*c->p != '{')
		return j_skip_value (c, 0);

	c->p++;
	j_skip_ws (c);

	if (c->p < c->end && *c->p == '}')
	{
		c->p++;
		return true;
	}

	while (c->p < c->end)
	{
		TS_EXIT_NODE peer;
		bool is_exit = false;

		// Peer key (node public key)
		if (!j_parse_string (c, NULL, 0))
			return false;

		j_skip_ws (c);
		if (c->p >= c->end || *c->p != ':')
			return false;
		c->p++;

		if (!j_parse_peer_obj (c, &peer, &is_exit))
			return false;

		if (is_exit && (peer.has_ipv4 || peer.has_ipv6) && status->exit_node_count < TS_MAX_EXIT_NODES)
		{
			status->exit_nodes[status->exit_node_count++] = peer;
		}

		j_skip_ws (c);
		if (c->p < c->end && *c->p == ',')
		{
			c->p++;
			continue;
		}
		if (c->p < c->end && *c->p == '}')
		{
			c->p++;
			return true;
		}

		return false;
	}

	return false;
}

bool ts_parse_status_json (
	const char *json,
	size_t json_len,
	PTS_STATUS out_status
)
{
	JSON_CURSOR c;

	if (!json || !json_len || !out_status)
		return false;

	memset (out_status, 0, sizeof (*out_status));

	c.p = json;
	c.end = json + json_len;

	j_skip_ws (&c);

	if (c.p >= c.end || *c.p != '{')
		return false;

	c.p++;
	j_skip_ws (&c);

	if (c.p < c.end && *c.p == '}')
		return true;

	while (c.p < c.end)
	{
		char key[64] = {0};

		if (!j_parse_string (&c, key, sizeof (key)))
			return false;

		j_skip_ws (&c);
		if (c.p >= c.end || *c.p != ':')
			return false;
		c.p++;

		if (strcmp (key, "BackendState") == 0)
		{
			if (!j_parse_string (&c, out_status->backend_state, sizeof (out_status->backend_state)))
				return false;

			out_status->is_running = (strcmp (out_status->backend_state, "Running") == 0);
		}
		else if (strcmp (key, "Self") == 0)
		{
			if (!j_parse_self_obj (&c, out_status))
				return false;
		}
		else if (strcmp (key, "Peer") == 0)
		{
			if (!j_parse_peers_map (&c, out_status))
				return false;
		}
		else
		{
			if (!j_skip_value (&c, 0))
				return false;
		}

		j_skip_ws (&c);
		if (c.p < c.end && *c.p == ',')
		{
			c.p++;
			continue;
		}
		if (c.p < c.end && *c.p == '}')
		{
			return true;
		}

		return false;
	}

	return false;
}

void ts_format_exit_node_name (
	const TS_EXIT_NODE *node,
	char *out_buf,
	size_t out_cap
)
{
	const char *base;

	if (!node || !out_buf || out_cap == 0)
		return;

	base = node->hostname[0] ? node->hostname : (node->dns_name[0] ? node->dns_name : node->id);

	if (node->country_code[0] && node->city[0])
	{
		snprintf (out_buf, out_cap, "%s (%s, %s)", base, node->country_code, node->city);
	}
	else if (node->country[0])
	{
		snprintf (out_buf, out_cap, "%s (%s)", base, node->country);
	}
	else
	{
		snprintf (out_buf, out_cap, "%s", base);
	}
}
