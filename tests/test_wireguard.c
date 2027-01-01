// Unit tests for simplewall WireGuard core (crypto, Noise_IKpsk2, multi-tunnel, .conf parser, NAT & checksums)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "../src/wg_crypto.h"
#include "../src/wg_protocol.h"
#include "../src/wg_config.h"
#include "../src/tailscale_parse.h"
#include "../src/wg_routing.h"

static void hex_to_bytes (const char *hex, uint8_t *out, size_t len)
{
	for (size_t i = 0; i < len; i++)
	{
		unsigned int v = 0;
#if defined(_MSC_VER)
		assert (sscanf_s (hex + i * 2, "%2x", &v) == 1);
#else
		assert (sscanf (hex + i * 2, "%2x", &v) == 1);
#endif
		out[i] = (uint8_t)v;
	}
}

static void test_x25519_rfc7748 (void)
{
	uint8_t alice_priv[32], alice_pub[32], expected_alice_pub[32];
	uint8_t bob_priv[32], bob_pub[32], expected_bob_pub[32];
	uint8_t shared_ab[32], shared_ba[32], expected_shared[32];

	hex_to_bytes ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", alice_priv, 32);
	hex_to_bytes ("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", expected_alice_pub, 32);

	hex_to_bytes ("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", bob_priv, 32);
	hex_to_bytes ("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", expected_bob_pub, 32);

	hex_to_bytes ("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", expected_shared, 32);

	wg_x25519_public_key (alice_pub, alice_priv);
	assert (memcmp (alice_pub, expected_alice_pub, 32) == 0);

	wg_x25519_public_key (bob_pub, bob_priv);
	assert (memcmp (bob_pub, expected_bob_pub, 32) == 0);

	assert (wg_x25519 (shared_ab, alice_priv, bob_pub));
	assert (wg_x25519 (shared_ba, bob_priv, alice_pub));
	assert (memcmp (shared_ab, expected_shared, 32) == 0);
	assert (memcmp (shared_ba, expected_shared, 32) == 0);

	printf ("  [PASS] X25519 RFC 7748\n");
}

static void test_blake2s_rfc7693 (void)
{
	uint8_t digest[32], expected[32];
	hex_to_bytes ("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982", expected, 32);

	wg_blake2s (digest, 32, NULL, 0, (const uint8_t *)"abc", 3);
	assert (memcmp (digest, expected, 32) == 0);

	hex_to_bytes ("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9", expected, 32);
	wg_blake2s (digest, 32, NULL, 0, (const uint8_t *)"", 0);
	assert (memcmp (digest, expected, 32) == 0);

	WG_BLAKE2S_CTX ctx;
	wg_blake2s_init (&ctx, 32, NULL, 0);
	wg_blake2s_update (&ctx, (const uint8_t *)"a", 1);
	wg_blake2s_update (&ctx, (const uint8_t *)"bc", 2);
	wg_blake2s_final (&ctx, digest);
	hex_to_bytes ("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982", expected, 32);
	assert (memcmp (digest, expected, 32) == 0);

	printf ("  [PASS] BLAKE2s RFC 7693\n");
}

static void test_aead_and_xaead (void)
{
	uint8_t key[32];
	for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i + 1);

	const char *pt = "Hello WireGuard multi-tunnel in simplewall!";
	size_t pt_len = strlen (pt);
	const char *aad = "associated-data";
	size_t aad_len = strlen (aad);

	uint8_t ct[128], out[128];

	wg_aead_encrypt (ct, (const uint8_t *)pt, pt_len, (const uint8_t *)aad, aad_len, 42, key);
	assert (wg_aead_decrypt (out, ct, pt_len + WG_AEAD_TAG_LEN, (const uint8_t *)aad, aad_len, 42, key));
	assert (memcmp (out, pt, pt_len) == 0);

	assert (!wg_aead_decrypt (out, ct, pt_len + WG_AEAD_TAG_LEN, (const uint8_t *)aad, aad_len, 43, key));

	ct[5] ^= 0x01;
	assert (!wg_aead_decrypt (out, ct, pt_len + WG_AEAD_TAG_LEN, (const uint8_t *)aad, aad_len, 42, key));

	uint8_t xnonce[24];
	for (int i = 0; i < 24; i++) xnonce[i] = (uint8_t)(0xA0 + i);
	wg_xaead_encrypt (ct, (const uint8_t *)pt, pt_len, (const uint8_t *)aad, aad_len, xnonce, key);
	assert (wg_xaead_decrypt (out, ct, pt_len + WG_AEAD_TAG_LEN, (const uint8_t *)aad, aad_len, xnonce, key));
	assert (memcmp (out, pt, pt_len) == 0);

	printf ("  [PASS] ChaCha20-Poly1305 & XChaCha20-Poly1305\n");
}

static void test_base64_keys (void)
{
	uint8_t key[32], decoded[32];
	char b64[WG_KEY_BASE64_LEN + 1];

	assert (wg_random_bytes (key, 32));
	wg_base64_encode_key (b64, key);
	assert (strlen (b64) == 44);
	assert (wg_base64_decode_key (decoded, b64, 44));
	assert (memcmp (key, decoded, 32) == 0);

	assert (!wg_base64_decode_key (decoded, "short", 5));
	b64[10] = '!';
	assert (!wg_base64_decode_key (decoded, b64, 44));

	printf ("  [PASS] Base64 key encoding/decoding\n");
}

static void test_replay_window (void)
{
	WG_REPLAY_FILTER rf;
	memset (&rf, 0, sizeof (rf));

	assert (wg_replay_check_and_update (&rf, 0));
	assert (!wg_replay_check_and_update (&rf, 0));
	assert (wg_replay_check_and_update (&rf, 10));
	assert (wg_replay_check_and_update (&rf, 5)); // out-of-order within window
	assert (!wg_replay_check_and_update (&rf, 5)); // duplicate
	assert (wg_replay_check_and_update (&rf, 3000)); // jump larger than window
	assert (!wg_replay_check_and_update (&rf, 500)); // now outside window
	assert (wg_replay_check_and_update (&rf, 2999)); // inside new window
	assert (!wg_replay_check_and_update (&rf, 2999));

	printf ("  [PASS] Anti-replay sliding window (2048-bit)\n");
}

static void test_multi_tunnel_sessions (void)
{
	// Two independent WireGuard tunnels running simultaneously (US-East & EU-West)
	uint8_t c1_priv[32], c1_pub[32], s1_priv[32], s1_pub[32], psk1[32];
	uint8_t c2_priv[32], c2_pub[32], s2_priv[32], s2_pub[32];

	assert (wg_random_bytes (c1_priv, 32) && wg_random_bytes (s1_priv, 32) && wg_random_bytes (psk1, 32));
	assert (wg_random_bytes (c2_priv, 32) && wg_random_bytes (s2_priv, 32));
	wg_x25519_clamp (c1_priv); wg_x25519_clamp (s1_priv);
	wg_x25519_clamp (c2_priv); wg_x25519_clamp (s2_priv);
	wg_x25519_public_key (c1_pub, c1_priv); wg_x25519_public_key (s1_pub, s1_priv);
	wg_x25519_public_key (c2_pub, c2_priv); wg_x25519_public_key (s2_pub, s2_priv);

	WG_SESSION client1, server1, client2, server2;
	assert (wg_session_init (&client1, c1_priv, s1_pub, psk1));
	assert (wg_session_init (&server1, s1_priv, c1_pub, psk1));
	assert (wg_session_init (&client2, c2_priv, s2_pub, NULL));
	assert (wg_session_init (&server2, s2_priv, c2_pub, NULL));

	uint8_t init1[WG_HANDSHAKE_INIT_LEN], resp1[WG_HANDSHAKE_RESP_LEN];
	uint8_t init2[WG_HANDSHAKE_INIT_LEN], resp2[WG_HANDSHAKE_RESP_LEN];

	assert (wg_session_create_initiation (&client1, init1, 1000));
	assert (wg_session_create_initiation (&client2, init2, 1000));

	// Cross-tunnel initiation must fail authentication!
	assert (!wg_session_consume_initiation_and_respond (&server1, init2, resp1, 1000));
	assert (!wg_session_consume_initiation_and_respond (&server2, init1, resp2, 1000));

	// Correct tunnel handshakes succeed
	assert (wg_session_consume_initiation_and_respond (&server1, init1, resp1, 1000));
	assert (wg_session_consume_initiation_and_respond (&server2, init2, resp2, 1000));

	// Replay initiation rejected
	{
		uint8_t dummy[WG_HANDSHAKE_RESP_LEN];
		assert (!wg_session_consume_initiation_and_respond (&server1, init1, dummy, 1000));
	}

	assert (wg_session_consume_response (&client1, resp1, 1000));
	assert (wg_session_consume_response (&client2, resp2, 1000));
	assert (wg_session_is_established (&client1, 1001));
	assert (wg_session_is_established (&client2, 1001));

	// Exchange packets on both tunnels independently
	uint8_t pkt1[40] = {0}, pkt2[40] = {0};
	pkt1[0] = 0x45; pkt1[3] = 40; pkt1[9] = 17;
	pkt2[0] = 0x45; pkt2[3] = 40; pkt2[9] = 17;
	memcpy (pkt1 + 28, "tunnel-one!!", 12);
	memcpy (pkt2 + 28, "tunnel-two!!", 12);

	uint8_t wire1[256], wire2[256], plain[256];
	size_t w1 = wg_session_encrypt_transport (&client1, wire1, sizeof (wire1), pkt1, sizeof (pkt1), 1001);
	size_t w2 = wg_session_encrypt_transport (&client2, wire2, sizeof (wire2), pkt2, sizeof (pkt2), 1001);
	assert (w1 > WG_TRANSPORT_OVERHEAD && w2 > WG_TRANSPORT_OVERHEAD);

	size_t plen = 0;
	// Cross-tunnel transport packet rejected
	assert (!wg_session_decrypt_transport (&server1, plain, sizeof (plain), &plen, wire2, w2, 1001));

	// Matching tunnel decryption succeeds
	assert (wg_session_decrypt_transport (&server1, plain, sizeof (plain), &plen, wire1, w1, 1001));
	assert (plen == 40 && memcmp (plain, pkt1, 40) == 0);
	assert (!wg_session_decrypt_transport (&server1, plain, sizeof (plain), &plen, wire1, w1, 1001)); // replay blocked

	assert (wg_session_decrypt_transport (&server2, plain, sizeof (plain), &plen, wire2, w2, 1001));
	assert (plen == 40 && memcmp (plain, pkt2, 40) == 0);

	// Reverse direction + keepalive + cookie
	size_t reply_len = wg_session_encrypt_transport (&server1, wire1, sizeof (wire1), pkt1, sizeof (pkt1), 1002);
	assert (wg_session_decrypt_transport (&client1, plain, sizeof (plain), &plen, wire1, reply_len, 1002));
	assert (plen == 40 && memcmp (plain, pkt1, 40) == 0);

	size_t ka_len = wg_session_encrypt_transport (&client1, wire1, sizeof (wire1), NULL, 0, 1003);
	assert (ka_len == WG_TRANSPORT_OVERHEAD);
	assert (wg_session_decrypt_transport (&server1, plain, sizeof (plain), &plen, wire1, ka_len, 1003));
	assert (plen == 0);

	uint8_t cookie_msg[WG_COOKIE_REPLY_LEN] = {0};
	uint8_t fake_cookie[WG_COOKIE_LEN] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
	uint8_t cnonce[WG_XAEAD_NONCE_LEN];
	assert (wg_random_bytes (cnonce, sizeof (cnonce)));
	cookie_msg[0] = WG_MSG_COOKIE_REPLY;
	memcpy (cookie_msg + 8, cnonce, WG_XAEAD_NONCE_LEN);
	wg_xaead_encrypt (cookie_msg + 32, fake_cookie, WG_COOKIE_LEN, client1.last_mac1, WG_MAC_LEN, cnonce, client1.peer_cookie_key);
	assert (wg_session_consume_cookie (&client1, cookie_msg, 1005));
	assert (client1.has_cookie && memcmp (client1.cookie, fake_cookie, WG_COOKIE_LEN) == 0);

	wg_session_destroy (&client1);
	wg_session_destroy (&server1);
	wg_session_destroy (&client2);
	wg_session_destroy (&server2);

	printf ("  [PASS] Multi-tunnel Noise_IKpsk2 handshakes, isolation, transport & cookies\n");
}

static void test_config_parser_and_routing (void)
{
	uint8_t priv[32], peer[32], psk[32];
	char priv_b64[45], peer_b64[45], psk_b64[45];

	assert (wg_random_bytes (priv, 32));
	assert (wg_random_bytes (peer, 32));
	assert (wg_random_bytes (psk, 32));
	wg_base64_encode_key (priv_b64, priv);
	wg_base64_encode_key (peer_b64, peer);
	wg_base64_encode_key (psk_b64, psk);

	char conf[1024];
	snprintf (conf, sizeof (conf),
		"# Example WireGuard config\n"
		"[Interface]\n"
		"PrivateKey = %s\n"
		"Address = 10.66.0.2/32, fd42:42:42::2/128\n"
		"DNS = 1.1.1.1, 2606:4700:4700::1111\n"
		"MTU = 1380\n\n"
		"[Peer]\n"
		"PublicKey = %s\n"
		"PresharedKey = %s\n"
		"Endpoint = [2001:db8::1]:51820\n"
		"AllowedIPs = 0.0.0.0/0, 10.8.0.0/24, ::/0\n"
		"PersistentKeepalive = 25\n",
		priv_b64, peer_b64, psk_b64);

	WG_PARSED_CONFIG cfg;
	char err[128] = {0};
	assert (wg_config_parse (conf, strlen (conf), &cfg, err, sizeof (err)));

	assert (cfg.has_ipv4 && cfg.ipv4_addr[0] == 10 && cfg.ipv4_addr[1] == 66 && cfg.ipv4_addr[3] == 2);
	assert (cfg.has_ipv6 && cfg.ipv6_addr[0] == 0xFD && cfg.ipv6_addr[1] == 0x42 && cfg.ipv6_addr[15] == 2);
	assert (cfg.dns_v4_count == 1 && cfg.dns_v4[0][0] == 1);
	assert (cfg.dns_v6_count == 1 && cfg.dns_v6[0][0] == 0x26);
	assert (cfg.mtu == 1380);
	assert (cfg.has_preshared_key);
	assert (strcmp (cfg.endpoint_host, "2001:db8::1") == 0 && cfg.endpoint_port == 51820);
	assert (cfg.persistent_keepalive == 25);
	assert (cfg.allowed_ip_count == 3);

	uint8_t pub_ip[4] = {8, 8, 8, 8};
	uint8_t lan_ip[4] = {192, 168, 1, 50};
	uint8_t corp_vpn_ip[4] = {10, 8, 0, 15};
	uint8_t loop_ip[4] = {127, 0, 0, 1};

	assert (wg_config_should_route_v4 (&cfg, pub_ip));
	assert (!wg_config_should_route_v4 (&cfg, lan_ip));
	assert (wg_config_should_route_v4 (&cfg, corp_vpn_ip));
	assert (!wg_config_should_route_v4 (&cfg, loop_ip));

	uint8_t pub_v6[16] = {0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
	uint8_t ll_v6[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
	assert (wg_config_should_route_v6 (&cfg, pub_v6));
	assert (!wg_config_should_route_v6 (&cfg, ll_v6));

	printf ("  [PASS] .conf parser (IPv4/IPv6 endpoints & CIDRs) & AllowedIPs routing\n");
}

static void test_nat_checksum_dns_and_ipv6 (void)
{
	// 1. IPv4 TCP SYN + MSS clamping + NAT
	uint8_t pkt[44] = {0};
	pkt[0] = 0x45; pkt[3] = 44; pkt[8] = 64; pkt[9] = 6;
	pkt[12] = 192; pkt[13] = 168; pkt[14] = 1; pkt[15] = 100;
	pkt[16] = 93; pkt[17] = 184; pkt[18] = 216; pkt[19] = 34;
	pkt[20] = 0xC0; pkt[21] = 0x01; // src port = 49153
	pkt[22] = 0x01; pkt[23] = 0xBB; // dst port = 443
	pkt[32] = 0x60; pkt[33] = 0x02; // SYN
	pkt[40] = 2; pkt[41] = 4; pkt[42] = 0x05; pkt[43] = 0xB4; // MSS 1460

	uint8_t wg_ip[4] = {10, 66, 0, 2};
	assert (wg_nat_rewrite_outbound (pkt, sizeof (pkt), wg_ip, 50001, NULL, 1420));
	assert (memcmp (pkt + 12, wg_ip, 4) == 0);
	assert (((uint16_t)pkt[20] << 8 | pkt[21]) == 50001);
	assert (((uint16_t)pkt[42] << 8 | pkt[43]) == 1380);
	assert (wg_checksum_rfc1071 (pkt, 20) == 0);

	// 2. UDP/53 DNS leak override & response restoration
	uint8_t dns_q[36] = {0};
	dns_q[0] = 0x45; dns_q[3] = 36; dns_q[8] = 64; dns_q[9] = 17;
	dns_q[12] = 192; dns_q[13] = 168; dns_q[14] = 1; dns_q[15] = 100;
	dns_q[16] = 192; dns_q[17] = 168; dns_q[18] = 1; dns_q[19] = 1; // original local DNS
	dns_q[20] = 0xD0; dns_q[21] = 0x05; // src port
	dns_q[22] = 0x00; dns_q[23] = 0x35; // dst port 53
	dns_q[24] = 0x00; dns_q[25] = 16;   // UDP len = 16

	uint8_t tunnel_dns[4] = {1, 1, 1, 1};
	uint8_t orig_local[4] = {192, 168, 1, 100};
	uint8_t orig_dns[4] = {192, 168, 1, 1};

	assert (wg_nat_rewrite_outbound (dns_q, sizeof (dns_q), wg_ip, 50002, tunnel_dns, 1420));
	assert (memcmp (dns_q + 12, wg_ip, 4) == 0);
	assert (memcmp (dns_q + 16, tunnel_dns, 4) == 0);
	assert (wg_checksum_rfc1071 (dns_q, 20) == 0);

	// Simulated DNS reply from 1.1.1.1 -> 10.66.0.2:50002
	uint8_t dns_r[36] = {0};
	dns_r[0] = 0x45; dns_r[3] = 36; dns_r[8] = 64; dns_r[9] = 17;
	memcpy (dns_r + 12, tunnel_dns, 4);
	memcpy (dns_r + 16, wg_ip, 4);
	dns_r[20] = 0x00; dns_r[21] = 0x35;
	dns_r[22] = (uint8_t)(50002 >> 8); dns_r[23] = (uint8_t)(50002 & 0xFF);
	dns_r[24] = 0x00; dns_r[25] = 16;

	assert (wg_nat_rewrite_inbound (dns_r, sizeof (dns_r), orig_local, 0xD005, orig_dns, 1420));
	assert (memcmp (dns_r + 12, orig_dns, 4) == 0);
	assert (memcmp (dns_r + 16, orig_local, 4) == 0);
	assert (((uint16_t)dns_r[22] << 8 | dns_r[23]) == 0xD005);
	assert (wg_checksum_rfc1071 (dns_r, 20) == 0);

	// 3. IPv6 TCP SYN NAT + MSS clamping (MTU 1420 -> MSS 1360)
	uint8_t pkt6[64] = {0};
	pkt6[0] = 0x60; // IPv6
	pkt6[4] = 0; pkt6[5] = 24; // payload len = 24
	pkt6[6] = 6; // TCP
	pkt6[7] = 64;
	pkt6[40] = 0xC0; pkt6[41] = 0x10;
	pkt6[42] = 0x01; pkt6[43] = 0xBB;
	pkt6[52] = 0x60; pkt6[53] = 0x02; // SYN
	pkt6[60] = 2; pkt6[61] = 4; pkt6[62] = 0x05; pkt6[63] = 0xA0; // MSS 1440

	uint8_t wg_v6[16] = {0xFD, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
	assert (wg_nat_rewrite_outbound (pkt6, sizeof (pkt6), wg_v6, 51000, NULL, 1420));
	assert (memcmp (pkt6 + 8, wg_v6, 16) == 0);
	assert (((uint16_t)pkt6[62] << 8 | pkt6[63]) == 1360);

	printf ("  [PASS] IPv4/IPv6 NAT, DNS override/restore, full checksums & TCP MSS clamping\n");
}

static void test_tailscale_json_parser (void)
{
	const char *sample_json =
		"{"
		"  \"Version\": \"1.76.1\","
		"  \"BackendState\": \"Running\","
		"  \"Self\": {"
		"    \"HostName\": \"my-win-pc\","
		"    \"DNSName\": \"my-win-pc.tail1234.ts.net.\","
		"    \"TailscaleIPs\": [\"100.64.0.10\", \"fd7a:115c:a1e0::10\"]"
		"  },"
		"  \"Peer\": {"
		"    \"nodekey:aaaa\": {"
		"      \"ID\": \"11111\","
		"      \"HostName\": \"phone\","
		"      \"DNSName\": \"phone.tail1234.ts.net.\","
		"      \"TailscaleIPs\": [\"100.64.0.11\"],"
		"      \"Online\": true,"
		"      \"ExitNodeOption\": false,"
		"      \"ExitNode\": false"
		"    },"
		"    \"nodekey:bbbb\": {"
		"      \"ID\": \"22222\","
		"      \"HostName\": \"us-nyc-wg-001\","
		"      \"DNSName\": \"us-nyc-wg-001.mullvad.ts.net.\","
		"      \"TailscaleIPs\": [\"100.88.1.2\", \"fd7a:115c:a1e0::8801\"],"
		"      \"Online\": true,"
		"      \"ExitNodeOption\": true,"
		"      \"ExitNode\": true,"
		"      \"RxBytes\": 1048576,"
		"      \"TxBytes\": 524288,"
		"      \"Location\": {\"Country\": \"United States\", \"CountryCode\": \"US\", \"City\": \"New York\"}"
		"    },"
		"    \"nodekey:cccc\": {"
		"      \"ID\": \"33333\","
		"      \"HostName\": \"home-router\","
		"      \"DNSName\": \"home-router.tail1234.ts.net.\","
		"      \"TailscaleIPs\": [\"100.64.0.1\"],"
		"      \"Online\": false,"
		"      \"ExitNodeOption\": true,"
		"      \"ExitNode\": false,"
		"      \"Location\": null"
		"    }"
		"  }"
		"}";

	TS_STATUS st;
	assert (ts_parse_status_json (sample_json, strlen (sample_json), &st));
	assert (st.is_running);
	assert (strcmp (st.self_hostname, "my-win-pc") == 0);
	assert (st.has_self_ipv4 && st.self_ipv4[0] == 100 && st.self_ipv4[3] == 10);
	assert (st.has_self_ipv6 && st.self_ipv6[0] == 0xFD && st.self_ipv6[15] == 0x10);
	assert (st.exit_node_count == 2);

	assert (strcmp (st.exit_nodes[0].hostname, "us-nyc-wg-001") == 0);
	assert (st.exit_nodes[0].is_online && st.exit_nodes[0].is_active);
	assert (st.exit_nodes[0].rx_bytes == 1048576 && st.exit_nodes[0].tx_bytes == 524288);
	assert (strcmp (st.exit_nodes[0].country_code, "US") == 0);
	assert (strcmp (st.exit_nodes[0].city, "New York") == 0);

	char display[128];
	ts_format_exit_node_name (&st.exit_nodes[0], display, sizeof (display));
	assert (strcmp (display, "us-nyc-wg-001 (US, New York)") == 0);

	assert (strcmp (st.exit_nodes[1].hostname, "home-router") == 0);
	assert (!st.exit_nodes[1].is_online && !st.exit_nodes[1].is_active);
	ts_format_exit_node_name (&st.exit_nodes[1], display, sizeof (display));
	assert (strcmp (display, "home-router") == 0);

	printf ("  [PASS] Tailscale `status --json` parser & exit node discovery\n");
}

static void test_rule_ip_domain_and_dns_parser (void)
{
	const char *spec = "1.1.1.1:443; 10.50.0.0/16; 192.168.10.10-192.168.10.20:8080; [2001:db8::]/32; 8443; 9000-9010";
	size_t slen = strlen (spec);

	uint8_t ip1[4] = {1, 1, 1, 1};
	uint8_t ip2[4] = {10, 50, 99, 5};
	uint8_t ip3[4] = {192, 168, 10, 15};
	uint8_t ip4[4] = {8, 8, 8, 8};
	uint8_t ip6[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

	assert (wg_rule_match_spec (spec, slen, false, ip1, 443));
	assert (!wg_rule_match_spec (spec, slen, false, ip1, 80));
	assert (wg_rule_match_spec (spec, slen, false, ip2, 12345));
	assert (wg_rule_match_spec (spec, slen, false, ip3, 8080));
	assert (!wg_rule_match_spec (spec, slen, false, ip3, 8081));
	assert (wg_rule_match_spec (spec, slen, false, ip4, 8443));
	assert (wg_rule_match_spec (spec, slen, false, ip4, 9005));
	assert (!wg_rule_match_spec (spec, slen, false, ip4, 443));
	assert (wg_rule_match_spec (spec, slen, true, ip6, 443));

	// Domain pattern matching
	const char *doms = "ifconfig.me; *.example.com; .corp.local";
	size_t dlen = strlen (doms);
	assert (wg_domain_match_list (doms, dlen, "IFCONFIG.ME."));
	assert (!wg_domain_match_list (doms, dlen, "sub.ifconfig.me"));
	assert (wg_domain_match_list (doms, dlen, "example.com"));
	assert (wg_domain_match_list (doms, dlen, "api.v2.example.com"));
	assert (!wg_domain_match_list (doms, dlen, "evil-example.com"));
	assert (wg_domain_match_list (doms, dlen, "git.corp.local"));

	// Synthetic RFC 1035 DNS response for "api.example.com" with compression pointer -> A 93.184.216.34 (TTL 300)
	uint8_t dns_resp[] = {
		0x12, 0x34,             // ID
		0x81, 0x80,             // QR=1, RD=1, RA=1, RCODE=0
		0x00, 0x01,             // QDCOUNT=1
		0x00, 0x01,             // ANCOUNT=1
		0x00, 0x00, 0x00, 0x00, // NSCOUNT=0, ARCOUNT=0
		// Question: api.example.com, QTYPE=A, QCLASS=IN
		3, 'a', 'p', 'i', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
		// Answer: ptr to offset 12 (0xC00C), TYPE=A, CLASS=IN, TTL=300, RDLEN=4, 93.184.216.34
		0xC0, 0x0C,
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x01, 0x2C,
		0x00, 0x04,
		93, 184, 216, 34
	};

	WG_DNS_PARSED parsed;
	assert (wg_dns_parse_response (dns_resp, sizeof (dns_resp), &parsed));
	assert (strcmp (parsed.qname, "api.example.com") == 0);
	assert (parsed.answer_count == 1);
	assert (!parsed.answers[0].is_ipv6 && parsed.answers[0].ttl == 300);
	assert (parsed.answers[0].ip[0] == 93 && parsed.answers[0].ip[3] == 34);
	assert (wg_domain_match_list (doms, dlen, parsed.qname));

	printf ("  [PASS] IP/CIDR/Range/Port rule matcher, domain wildcards & DNS response parser\n");
}

static void test_relay_tcp_and_udp_packet_builders (void)
{
	// 1. Test IPv4 TCP endpoint rewrite (client -> local relay -> client)
	uint8_t tcp4[44] = {0};
	tcp4[0] = 0x45;
	tcp4[2] = 0; tcp4[3] = 44;
	tcp4[8] = 64;
	tcp4[9] = 6; // TCP
	tcp4[12] = 192; tcp4[13] = 168; tcp4[14] = 1; tcp4[15] = 50;
	tcp4[16] = 34; tcp4[17] = 160; tcp4[18] = 111; tcp4[19] = 145;
	tcp4[20] = 0xD4; tcp4[21] = 0x31; // src port 54321
	tcp4[22] = 0x01; tcp4[23] = 0xBB; // dst port 443
	tcp4[32] = 0x50; // data offset 20 bytes
	tcp4[33] = 0x02; // SYN
	memcpy (tcp4 + 40, "test", 4);

	const uint8_t orig_src[4] = {192, 168, 1, 50};
	const uint8_t orig_dst[4] = {34, 160, 111, 145};
	assert (wg_tcp_rewrite_endpoints (tcp4, sizeof (tcp4), orig_dst, 54321, orig_src, 49152));
	assert (memcmp (tcp4 + 12, orig_dst, 4) == 0);
	assert (memcmp (tcp4 + 16, orig_src, 4) == 0);
	assert (((uint16_t)tcp4[20] << 8 | tcp4[21]) == 54321);
	assert (((uint16_t)tcp4[22] << 8 | tcp4[23]) == 49152);
	assert (wg_checksum_rfc1071 (tcp4, 20) == 0);

	// 2. Test IPv4 & IPv6 UDP packet builder
	uint8_t udp_out[128];
	size_t udp_len = 0;
	const uint8_t payload[] = "hello-ts-udp";
	assert (wg_build_udp_packet (udp_out, sizeof (udp_out), false, orig_dst, 53, orig_src, 55555, payload, sizeof (payload) - 1, &udp_len));
	assert (udp_len == 20 + 8 + sizeof (payload) - 1);
	assert (wg_checksum_rfc1071 (udp_out, 20) == 0);
	assert (memcmp (udp_out + 28, payload, sizeof (payload) - 1) == 0);

	const uint8_t v6_src[16] = {0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
	const uint8_t v6_dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01};
	assert (wg_build_udp_packet (udp_out, sizeof (udp_out), true, v6_src, 443, v6_dst, 54321, payload, sizeof (payload) - 1, &udp_len));
	assert (udp_len == 40 + 8 + sizeof (payload) - 1);
	assert ((udp_out[0] >> 4) == 6 && udp_out[6] == 17);
	assert (memcmp (udp_out + 48, payload, sizeof (payload) - 1) == 0);

	printf ("  [PASS] Tailscale transparent TCP endpoint rewrite & IPv4/IPv6 UDP packet builder\n");
}

typedef struct _LSO_CAPTURE
{
	uint8_t reassembled[8192];
	size_t total_payload;
	size_t seg_count;
	uint32_t expected_seq;
	uint16_t max_mtu;
	bool saw_fin_early;
	bool saw_fin_last;
} LSO_CAPTURE;

static void lso_test_cb (uint8_t *seg, size_t seg_len, void *ctx)
{
	LSO_CAPTURE *cap = (LSO_CAPTURE *)ctx;
	uint8_t ver = (seg[0] >> 4) & 0x0Fu;
	size_t ip_len = (ver == 4) ? ((size_t)(seg[0] & 0x0Fu) * 4u) : 40u;
	size_t tcp_len = (size_t)((seg[ip_len + 12] >> 4) & 0x0Fu) * 4u;
	size_t hdr_len = ip_len + tcp_len;
	size_t plen = seg_len - hdr_len;

	assert (seg_len <= cap->max_mtu);
	if (ver == 4)
	{
		assert (wg_checksum_rfc1071 (seg, ip_len) == 0);
		assert ((size_t)(((uint16_t)seg[2] << 8) | seg[3]) == seg_len);
	}
	else
	{
		assert ((size_t)(((uint16_t)seg[4] << 8) | seg[5]) == seg_len - 40u);
	}

	uint32_t seq = ((uint32_t)seg[ip_len + 4] << 24) | ((uint32_t)seg[ip_len + 5] << 16) |
		((uint32_t)seg[ip_len + 6] << 8) | (uint32_t)seg[ip_len + 7];
	assert (seq == cap->expected_seq);
	cap->expected_seq += (uint32_t)plen;

	uint8_t flags = seg[ip_len + 13];
	if (flags & 0x01u)
	{
		if (cap->total_payload + plen < 4500u)
			cap->saw_fin_early = true;
		else
			cap->saw_fin_last = true;
	}

	memcpy (cap->reassembled + cap->total_payload, seg + hdr_len, plen);
	cap->total_payload += plen;
	cap->seg_count++;
}

static void test_lso_tcp_segmentation (void)
{
	// IPv4 LSO packet with TotalLength == 0 and 4500-byte payload (like a TLS cert chain)
	uint8_t pkt4[40 + 4500];
	memset (pkt4, 0, sizeof (pkt4));
	pkt4[0] = 0x45;
	pkt4[2] = 0; pkt4[3] = 0; // Windows LSO leaves IPv4 TotalLength == 0!
	pkt4[4] = 0x12; pkt4[5] = 0x34;
	pkt4[8] = 64;
	pkt4[9] = 6; // TCP
	pkt4[12] = 10; pkt4[13] = 0; pkt4[14] = 0; pkt4[15] = 2;
	pkt4[16] = 1; pkt4[17] = 1; pkt4[18] = 1; pkt4[19] = 1;
	pkt4[20] = 0x01; pkt4[21] = 0xBB; // src 443
	pkt4[22] = 0xD0; pkt4[23] = 0x01; // dst 53249
	pkt4[24] = 0x00; pkt4[25] = 0x00; pkt4[26] = 0x10; pkt4[27] = 0x00; // seq 0x1000
	pkt4[32] = 0x50; // 20-byte TCP hdr
	pkt4[33] = 0x19; // ACK | PSH | FIN

	for (size_t i = 0; i < 4500; i++)
		pkt4[40 + i] = (uint8_t)(i * 31u + 7u);

	LSO_CAPTURE cap = {0};
	cap.expected_seq = 0x1000u;
	cap.max_mtu = 1420u;

	assert (wg_tcp_segment_lso (pkt4, sizeof (pkt4), 1420u, lso_test_cb, &cap));
	assert (cap.seg_count == 4); // ceil(4500 / 1380) = 4
	assert (cap.total_payload == 4500u);
	assert (!cap.saw_fin_early && cap.saw_fin_last);
	assert (memcmp (cap.reassembled, pkt4 + 40, 4500u) == 0);

	// IPv6 LSO packet with PayloadLength == 0 and 4500-byte payload
	uint8_t pkt6[60 + 4500];
	memset (pkt6, 0, sizeof (pkt6));
	pkt6[0] = 0x60;
	pkt6[4] = 0; pkt6[5] = 0; // LSO zero PayloadLength
	pkt6[6] = 6; // TCP
	pkt6[7] = 64;
	pkt6[8] = 0x26; pkt6[23] = 1;
	pkt6[24] = 0x20; pkt6[39] = 2;
	pkt6[40] = 0x01; pkt6[41] = 0xBB;
	pkt6[42] = 0xD0; pkt6[43] = 0x02;
	pkt6[44] = 0x00; pkt6[45] = 0x01; pkt6[46] = 0x00; pkt6[47] = 0x00; // seq 0x10000
	pkt6[52] = 0x50;
	pkt6[53] = 0x19; // ACK | PSH | FIN
	for (size_t i = 0; i < 4500; i++)
		pkt6[60 + i] = (uint8_t)(i * 17u + 3u);

	LSO_CAPTURE cap6 = {0};
	cap6.expected_seq = 0x10000u;
	cap6.max_mtu = 1480u;
	assert (wg_tcp_segment_lso (pkt6, sizeof (pkt6), 1480u, lso_test_cb, &cap6));
	assert (cap6.seg_count == 4); // ceil(4500 / 1420) = 4
	assert (cap6.total_payload == 4500u);
	assert (!cap6.saw_fin_early && cap6.saw_fin_last);
	assert (memcmp (cap6.reassembled, pkt6 + 60, 4500u) == 0);

	printf ("  [PASS] IPv4/IPv6 LSO TCP segmentation & zero-length header repair\n");
}

int main (void)
{
	printf ("Running WireGuard core unit tests...\n");
	test_x25519_rfc7748 ();
	test_blake2s_rfc7693 ();
	test_aead_and_xaead ();
	test_base64_keys ();
	test_replay_window ();
	test_multi_tunnel_sessions ();
	test_config_parser_and_routing ();
	test_nat_checksum_dns_and_ipv6 ();
	test_tailscale_json_parser ();
	test_rule_ip_domain_and_dns_parser ();
	test_relay_tcp_and_udp_packet_builders ();
	test_lso_tcp_segmentation ();
	printf ("All WireGuard core unit tests PASSED!\n");
	return 0;
}
