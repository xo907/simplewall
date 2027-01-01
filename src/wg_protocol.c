// simplewall
// Copyright (c) 2016-2026 Henry++
// WireGuard Noise_IKpsk2 handshake & transport session state machine

#include "wg_protocol.h"

#include <string.h>

static const uint8_t WG_CONSTRUCTION[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const uint8_t WG_IDENTIFIER[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const uint8_t WG_LABEL_MAC1[] = "mac1----";
static const uint8_t WG_LABEL_COOKIE[] = "cookie--";

static inline uint32_t load32_le (const uint8_t *p)
{
	return ((uint32_t)p[0]) |
		((uint32_t)p[1] << 8) |
		((uint32_t)p[2] << 16) |
		((uint32_t)p[3] << 24);
}

static inline uint64_t load64_le (const uint8_t *p)
{
	return ((uint64_t)load32_le (p)) | ((uint64_t)load32_le (p + 4) << 32);
}

static inline void store32_le (uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
	p[2] = (uint8_t)((v >> 16) & 0xFFu);
	p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void store64_le (uint8_t *p, uint64_t v)
{
	store32_le (p, (uint32_t)(v & 0xFFFFFFFFu));
	store32_le (p + 4, (uint32_t)(v >> 32));
}

static void wg_initial_ck_hash (
	uint8_t ck[WG_HASH_LEN],
	uint8_t h[WG_HASH_LEN]
)
{
	wg_blake2s (ck, WG_HASH_LEN, NULL, 0, WG_CONSTRUCTION, sizeof (WG_CONSTRUCTION) - 1);
	wg_blake2s_2 (h, ck, WG_HASH_LEN, WG_IDENTIFIER, sizeof (WG_IDENTIFIER) - 1);
}

static void wg_mix_hash (
	uint8_t h[WG_HASH_LEN],
	const uint8_t *data,
	size_t len
)
{
	wg_blake2s_2 (h, h, WG_HASH_LEN, data, len);
}

static uint32_t wg_alloc_index (
	PWG_SESSION session
)
{
	uint32_t idx = 0;

	if (!wg_random_bytes ((uint8_t *)&idx, sizeof (idx)) || idx == 0)
	{
		session->next_local_index += 1;

		if (session->next_local_index == 0)
			session->next_local_index = 1;

		idx = session->next_local_index;
	}

	return idx;
}

bool wg_replay_check_and_update (
	PWG_REPLAY_FILTER filter,
	uint64_t counter
)
{
	if (counter >= WG_REJECT_AFTER_MESSAGES)
		return false;

	if (!filter->initialized)
	{
		memset (filter->bitmap, 0, sizeof (filter->bitmap));
		filter->last_counter = counter;
		filter->bitmap[0] = 1ULL;
		filter->initialized = true;
		return true;
	}

	if (counter > filter->last_counter)
	{
		uint64_t shift = counter - filter->last_counter;

		if (shift >= WG_REPLAY_WINDOW_BITS)
		{
			memset (filter->bitmap, 0, sizeof (filter->bitmap));
		}
		else
		{
			size_t word_shift = (size_t)(shift / 64u);
			unsigned int bit_shift = (unsigned int)(shift % 64u);

			if (word_shift > 0)
			{
				for (size_t i = WG_REPLAY_WINDOW_WORDS; i-- > 0;)
				{
					filter->bitmap[i] = (i >= word_shift) ? filter->bitmap[i - word_shift] : 0ULL;
				}
			}

			if (bit_shift > 0)
			{
				for (size_t i = WG_REPLAY_WINDOW_WORDS; i-- > 0;)
				{
					uint64_t carry = (i > 0) ? (filter->bitmap[i - 1] >> (64u - bit_shift)) : 0ULL;
					filter->bitmap[i] = (filter->bitmap[i] << bit_shift) | carry;
				}
			}
		}

		filter->last_counter = counter;
		filter->bitmap[0] |= 1ULL;
		return true;
	}
	else
	{
		uint64_t diff = filter->last_counter - counter;

		if (diff >= WG_REPLAY_WINDOW_BITS)
			return false;

		size_t word = (size_t)(diff / 64u);
		unsigned int bit = (unsigned int)(diff % 64u);
		uint64_t mask = 1ULL << bit;

		if ((filter->bitmap[word] & mask) != 0)
			return false;

		filter->bitmap[word] |= mask;
		return true;
	}
}

bool wg_session_init (
	PWG_SESSION session,
	const uint8_t local_priv[WG_KEY_LEN],
	const uint8_t peer_pub[WG_KEY_LEN],
	const uint8_t *preshared_key
)
{
	if (!session || !local_priv || !peer_pub)
		return false;

	memset (session, 0, sizeof (*session));

	memcpy (session->local_priv, local_priv, WG_KEY_LEN);
	wg_x25519_clamp (session->local_priv);
	wg_x25519_public_key (session->local_pub, session->local_priv);

	memcpy (session->peer_pub, peer_pub, WG_KEY_LEN);

	if (preshared_key)
		memcpy (session->preshared_key, preshared_key, WG_KEY_LEN);

	if (!wg_x25519 (session->precomputed_ss, session->local_priv, session->peer_pub))
	{
		wg_memzero (session, sizeof (*session));
		return false;
	}

	wg_blake2s_2 (session->peer_mac1_key, WG_LABEL_MAC1, sizeof (WG_LABEL_MAC1) - 1, session->peer_pub, WG_KEY_LEN);
	wg_blake2s_2 (session->local_mac1_key, WG_LABEL_MAC1, sizeof (WG_LABEL_MAC1) - 1, session->local_pub, WG_KEY_LEN);
	wg_blake2s_2 (session->peer_cookie_key, WG_LABEL_COOKIE, sizeof (WG_LABEL_COOKIE) - 1, session->peer_pub, WG_KEY_LEN);

	return true;
}

void wg_session_destroy (
	PWG_SESSION session
)
{
	if (!session)
		return;

	wg_memzero (session, sizeof (*session));
}

bool wg_session_create_initiation (
	PWG_SESSION session,
	uint8_t out_msg[WG_HANDSHAKE_INIT_LEN],
	uint64_t now_sec
)
{
	uint8_t ck[WG_HASH_LEN];
	uint8_t h[WG_HASH_LEN];
	uint8_t k[WG_KEY_LEN];
	uint8_t e_priv[WG_KEY_LEN];
	uint8_t e_pub[WG_KEY_LEN];
	uint8_t dh_es[WG_KEY_LEN];
	uint8_t timestamp[WG_TAI64N_LEN];
	uint32_t sender_index;

	if (!session || !out_msg)
		return false;

	if (!wg_random_bytes (e_priv, WG_KEY_LEN))
		return false;

	wg_x25519_clamp (e_priv);
	wg_x25519_public_key (e_pub, e_priv);

	if (!wg_x25519 (dh_es, e_priv, session->peer_pub))
	{
		wg_memzero (e_priv, sizeof (e_priv));
		return false;
	}

	wg_initial_ck_hash (ck, h);
	wg_mix_hash (h, session->peer_pub, WG_KEY_LEN);

	// Header
	memset (out_msg, 0, WG_HANDSHAKE_INIT_LEN);
	out_msg[0] = (uint8_t)WG_MSG_HANDSHAKE_INIT;

	sender_index = wg_alloc_index (session);
	store32_le (out_msg + 4, sender_index);

	// e
	memcpy (out_msg + 8, e_pub, WG_KEY_LEN);
	wg_kdf1 (ck, ck, e_pub, WG_KEY_LEN);
	wg_mix_hash (h, e_pub, WG_KEY_LEN);

	// es
	wg_kdf2 (ck, k, ck, dh_es, WG_KEY_LEN);
	wg_aead_encrypt (out_msg + 40, session->local_pub, WG_KEY_LEN, h, WG_HASH_LEN, 0, k);
	wg_mix_hash (h, out_msg + 40, WG_KEY_LEN + WG_AEAD_TAG_LEN);

	// ss
	wg_kdf2 (ck, k, ck, session->precomputed_ss, WG_KEY_LEN);
	wg_tai64n_now (timestamp);
	wg_aead_encrypt (out_msg + 88, timestamp, WG_TAI64N_LEN, h, WG_HASH_LEN, 0, k);
	wg_mix_hash (h, out_msg + 88, WG_TAI64N_LEN + WG_AEAD_TAG_LEN);

	// mac1
	wg_blake2s (out_msg + 116, WG_MAC_LEN, session->peer_mac1_key, WG_HASH_LEN, out_msg, 116);
	memcpy (session->last_mac1, out_msg + 116, WG_MAC_LEN);
	session->has_last_mac1 = true;

	// mac2
	if (session->has_cookie && (now_sec >= session->cookie_time_sec) && ((now_sec - session->cookie_time_sec) < WG_COOKIE_LIFETIME))
	{
		wg_blake2s (out_msg + 132, WG_MAC_LEN, session->cookie, WG_COOKIE_LEN, out_msg, 132);
	}
	else
	{
		memset (out_msg + 132, 0, WG_MAC_LEN);
	}

	// Save handshake state
	memcpy (session->handshake.chaining_key, ck, WG_HASH_LEN);
	memcpy (session->handshake.hash, h, WG_HASH_LEN);
	memcpy (session->handshake.local_ephemeral_priv, e_priv, WG_KEY_LEN);
	memcpy (session->handshake.local_ephemeral_pub, e_pub, WG_KEY_LEN);
	session->handshake.local_index = sender_index;
	session->handshake.last_sent_sec = now_sec;
	session->handshake.in_progress = true;

	wg_memzero (ck, sizeof (ck));
	wg_memzero (h, sizeof (h));
	wg_memzero (k, sizeof (k));
	wg_memzero (e_priv, sizeof (e_priv));
	wg_memzero (dh_es, sizeof (dh_es));

	return true;
}

bool wg_session_consume_initiation_and_respond (
	PWG_SESSION session,
	const uint8_t in_msg[WG_HANDSHAKE_INIT_LEN],
	uint8_t out_resp[WG_HANDSHAKE_RESP_LEN],
	uint64_t now_sec
)
{
	uint8_t expected_mac1[WG_MAC_LEN];
	uint8_t ck[WG_HASH_LEN];
	uint8_t h[WG_HASH_LEN];
	uint8_t k[WG_KEY_LEN];
	uint8_t tau[WG_HASH_LEN];
	uint8_t peer_ephemeral[WG_KEY_LEN];
	uint8_t peer_static[WG_KEY_LEN];
	uint8_t timestamp[WG_TAI64N_LEN];
	uint8_t dh_tmp[WG_KEY_LEN];
	uint8_t e_priv[WG_KEY_LEN];
	uint8_t e_pub[WG_KEY_LEN];
	uint32_t peer_index, local_index;

	if (!session || !in_msg || !out_resp)
		return false;

	if (in_msg[0] != WG_MSG_HANDSHAKE_INIT || in_msg[1] != 0 || in_msg[2] != 0 || in_msg[3] != 0)
		return false;

	// Verify mac1
	wg_blake2s (expected_mac1, WG_MAC_LEN, session->local_mac1_key, WG_HASH_LEN, in_msg, 116);

	if (!wg_memcmp_ct (expected_mac1, in_msg + 116, WG_MAC_LEN))
		return false;

	peer_index = load32_le (in_msg + 4);
	memcpy (peer_ephemeral, in_msg + 8, WG_KEY_LEN);

	wg_initial_ck_hash (ck, h);
	wg_mix_hash (h, session->local_pub, WG_KEY_LEN);

	// e
	wg_kdf1 (ck, ck, peer_ephemeral, WG_KEY_LEN);
	wg_mix_hash (h, peer_ephemeral, WG_KEY_LEN);

	// es
	if (!wg_x25519 (dh_tmp, session->local_priv, peer_ephemeral))
		return false;

	wg_kdf2 (ck, k, ck, dh_tmp, WG_KEY_LEN);

	if (!wg_aead_decrypt (peer_static, in_msg + 40, WG_KEY_LEN + WG_AEAD_TAG_LEN, h, WG_HASH_LEN, 0, k))
		goto fail;

	if (!wg_memcmp_ct (peer_static, session->peer_pub, WG_KEY_LEN))
		goto fail;

	wg_mix_hash (h, in_msg + 40, WG_KEY_LEN + WG_AEAD_TAG_LEN);

	// ss
	wg_kdf2 (ck, k, ck, session->precomputed_ss, WG_KEY_LEN);

	if (!wg_aead_decrypt (timestamp, in_msg + 88, WG_TAI64N_LEN + WG_AEAD_TAG_LEN, h, WG_HASH_LEN, 0, k))
		goto fail;

	// Check timestamp strictly increases
	if (session->has_peer_timestamp && memcmp (timestamp, session->last_peer_timestamp, WG_TAI64N_LEN) <= 0)
		goto fail;

	memcpy (session->last_peer_timestamp, timestamp, WG_TAI64N_LEN);
	session->has_peer_timestamp = true;

	wg_mix_hash (h, in_msg + 88, WG_TAI64N_LEN + WG_AEAD_TAG_LEN);

	// Build response
	if (!wg_random_bytes (e_priv, WG_KEY_LEN))
		goto fail;

	wg_x25519_clamp (e_priv);
	wg_x25519_public_key (e_pub, e_priv);

	memset (out_resp, 0, WG_HANDSHAKE_RESP_LEN);
	out_resp[0] = (uint8_t)WG_MSG_HANDSHAKE_RESP;

	local_index = wg_alloc_index (session);
	store32_le (out_resp + 4, local_index);
	store32_le (out_resp + 8, peer_index);
	memcpy (out_resp + 12, e_pub, WG_KEY_LEN);

	// e
	wg_kdf1 (ck, ck, e_pub, WG_KEY_LEN);
	wg_mix_hash (h, e_pub, WG_KEY_LEN);

	// ee
	if (!wg_x25519 (dh_tmp, e_priv, peer_ephemeral))
		goto fail;

	wg_kdf1 (ck, ck, dh_tmp, WG_KEY_LEN);

	// se
	if (!wg_x25519 (dh_tmp, e_priv, session->peer_pub))
		goto fail;

	wg_kdf1 (ck, ck, dh_tmp, WG_KEY_LEN);

	// psk
	wg_kdf3 (ck, tau, k, ck, session->preshared_key, WG_KEY_LEN);
	wg_mix_hash (h, tau, WG_HASH_LEN);

	// encrypted_nothing (0 bytes + 16-byte tag)
	wg_aead_encrypt (out_resp + 44, NULL, 0, h, WG_HASH_LEN, 0, k);
	wg_mix_hash (h, out_resp + 44, WG_AEAD_TAG_LEN);

	// mac1
	wg_blake2s (out_resp + 60, WG_MAC_LEN, session->peer_mac1_key, WG_HASH_LEN, out_resp, 60);
	memset (out_resp + 76, 0, WG_MAC_LEN);

	// Derive responder transport keys (t1 = recv, t2 = send)
	{
		WG_KEYPAIR kp;

		memset (&kp, 0, sizeof (kp));
		wg_kdf2 (kp.recv_key, kp.send_key, ck, NULL, 0);
		kp.local_index = local_index;
		kp.remote_index = peer_index;
		kp.created_sec = now_sec;
		kp.is_initiator = false;
		kp.valid = true;

		session->next = kp;
		wg_memzero (&kp, sizeof (kp));
	}

	wg_memzero (ck, sizeof (ck));
	wg_memzero (h, sizeof (h));
	wg_memzero (k, sizeof (k));
	wg_memzero (tau, sizeof (tau));
	wg_memzero (dh_tmp, sizeof (dh_tmp));
	wg_memzero (e_priv, sizeof (e_priv));
	return true;

fail:
	wg_memzero (ck, sizeof (ck));
	wg_memzero (h, sizeof (h));
	wg_memzero (k, sizeof (k));
	wg_memzero (tau, sizeof (tau));
	wg_memzero (dh_tmp, sizeof (dh_tmp));
	wg_memzero (e_priv, sizeof (e_priv));
	return false;
}

bool wg_session_consume_response (
	PWG_SESSION session,
	const uint8_t in_msg[WG_HANDSHAKE_RESP_LEN],
	uint64_t now_sec
)
{
	uint8_t expected_mac1[WG_MAC_LEN];
	uint8_t ck[WG_HASH_LEN];
	uint8_t h[WG_HASH_LEN];
	uint8_t k[WG_KEY_LEN];
	uint8_t tau[WG_HASH_LEN];
	uint8_t peer_ephemeral[WG_KEY_LEN];
	uint8_t dh_tmp[WG_KEY_LEN];
	uint32_t peer_index, recv_index;

	if (!session || !in_msg || !session->handshake.in_progress)
		return false;

	if (in_msg[0] != WG_MSG_HANDSHAKE_RESP || in_msg[1] != 0 || in_msg[2] != 0 || in_msg[3] != 0)
		return false;

	// Verify mac1
	wg_blake2s (expected_mac1, WG_MAC_LEN, session->local_mac1_key, WG_HASH_LEN, in_msg, 60);

	if (!wg_memcmp_ct (expected_mac1, in_msg + 60, WG_MAC_LEN))
		return false;

	peer_index = load32_le (in_msg + 4);
	recv_index = load32_le (in_msg + 8);

	if (recv_index != session->handshake.local_index)
		return false;

	memcpy (peer_ephemeral, in_msg + 12, WG_KEY_LEN);
	memcpy (ck, session->handshake.chaining_key, WG_HASH_LEN);
	memcpy (h, session->handshake.hash, WG_HASH_LEN);

	// e
	wg_kdf1 (ck, ck, peer_ephemeral, WG_KEY_LEN);
	wg_mix_hash (h, peer_ephemeral, WG_KEY_LEN);

	// ee
	if (!wg_x25519 (dh_tmp, session->handshake.local_ephemeral_priv, peer_ephemeral))
		goto fail;

	wg_kdf1 (ck, ck, dh_tmp, WG_KEY_LEN);

	// se
	if (!wg_x25519 (dh_tmp, session->local_priv, peer_ephemeral))
		goto fail;

	wg_kdf1 (ck, ck, dh_tmp, WG_KEY_LEN);

	// psk
	wg_kdf3 (ck, tau, k, ck, session->preshared_key, WG_KEY_LEN);
	wg_mix_hash (h, tau, WG_HASH_LEN);

	// encrypted_nothing
	if (!wg_aead_decrypt (NULL, in_msg + 44, WG_AEAD_TAG_LEN, h, WG_HASH_LEN, 0, k))
		goto fail;

	wg_mix_hash (h, in_msg + 44, WG_AEAD_TAG_LEN);

	// Rotate keypairs: current -> previous, new -> current
	if (session->current.valid)
		session->previous = session->current;

	memset (&session->current, 0, sizeof (session->current));
	wg_kdf2 (session->current.send_key, session->current.recv_key, ck, NULL, 0);
	session->current.local_index = session->handshake.local_index;
	session->current.remote_index = peer_index;
	session->current.send_nonce = 0;
	session->current.created_sec = now_sec;
	session->current.is_initiator = true;
	session->current.valid = true;

	session->last_handshake_sec = now_sec;
	session->last_rx_sec = now_sec;

	wg_memzero (&session->handshake, sizeof (session->handshake));
	wg_memzero (ck, sizeof (ck));
	wg_memzero (h, sizeof (h));
	wg_memzero (k, sizeof (k));
	wg_memzero (tau, sizeof (tau));
	wg_memzero (dh_tmp, sizeof (dh_tmp));

	return true;

fail:
	wg_memzero (ck, sizeof (ck));
	wg_memzero (h, sizeof (h));
	wg_memzero (k, sizeof (k));
	wg_memzero (tau, sizeof (tau));
	wg_memzero (dh_tmp, sizeof (dh_tmp));
	return false;
}

bool wg_session_consume_cookie (
	PWG_SESSION session,
	const uint8_t in_msg[WG_COOKIE_REPLY_LEN],
	uint64_t now_sec
)
{
	uint8_t decrypted_cookie[WG_COOKIE_LEN];
	uint32_t recv_index;

	if (!session || !in_msg || !session->has_last_mac1)
		return false;

	if (in_msg[0] != WG_MSG_COOKIE_REPLY || in_msg[1] != 0 || in_msg[2] != 0 || in_msg[3] != 0)
		return false;

	recv_index = load32_le (in_msg + 4);

	if (session->handshake.in_progress && recv_index != session->handshake.local_index)
		return false;

	if (!wg_xaead_decrypt (
		decrypted_cookie,
		in_msg + 32,
		WG_COOKIE_LEN + WG_AEAD_TAG_LEN,
		session->last_mac1,
		WG_MAC_LEN,
		in_msg + 8,
		session->peer_cookie_key))
	{
		return false;
	}

	memcpy (session->cookie, decrypted_cookie, WG_COOKIE_LEN);
	session->cookie_time_sec = now_sec;
	session->has_cookie = true;
	wg_memzero (decrypted_cookie, sizeof (decrypted_cookie));

	return true;
}

bool wg_session_is_established (
	const WG_SESSION *session,
	uint64_t now_sec
)
{
	if (!session || !session->current.valid)
		return false;

	if (now_sec < session->current.created_sec)
		return true;

	if ((now_sec - session->current.created_sec) >= WG_REJECT_AFTER_TIME)
		return false;

	if (session->current.send_nonce >= WG_REJECT_AFTER_MESSAGES)
		return false;

	return true;
}

bool wg_session_needs_handshake (
	const WG_SESSION *session,
	uint64_t now_sec
)
{
	if (!session)
		return false;

	// Don't flood handshakes faster than REKEY_TIMEOUT
	if (session->handshake.in_progress &&
		now_sec >= session->handshake.last_sent_sec &&
		(now_sec - session->handshake.last_sent_sec) < WG_REKEY_TIMEOUT)
	{
		return false;
	}

	if (!session->current.valid)
		return true;

	if (now_sec >= session->current.created_sec &&
		(now_sec - session->current.created_sec) >= WG_REKEY_AFTER_TIME)
	{
		return true;
	}

	if (session->current.send_nonce >= WG_REKEY_AFTER_MESSAGES)
		return true;

	return false;
}

size_t wg_session_encrypt_transport (
	PWG_SESSION session,
	uint8_t *out_buf,
	size_t out_cap,
	const uint8_t *plain,
	size_t plain_len,
	uint64_t now_sec
)
{
	size_t padded_len;
	size_t total_len;
	uint64_t counter;

	if (!session || !out_buf)
		return 0;

	if (!wg_session_is_established (session, now_sec))
		return 0;

	// WireGuard pads non-empty packets to 16-byte boundaries
	if (plain_len == 0)
	{
		padded_len = 0;
	}
	else
	{
		padded_len = (plain_len + 15u) & ~(size_t)15u;
	}

	total_len = WG_TRANSPORT_HEADER_LEN + padded_len + WG_AEAD_TAG_LEN;

	if (out_cap < total_len)
		return 0;

	counter = session->current.send_nonce++;

	out_buf[0] = (uint8_t)WG_MSG_TRANSPORT_DATA;
	out_buf[1] = 0;
	out_buf[2] = 0;
	out_buf[3] = 0;
	store32_le (out_buf + 4, session->current.remote_index);
	store64_le (out_buf + 8, counter);

	// Copy plaintext + zero padding into output payload slot and encrypt in-place
	if (plain_len > 0)
	{
		memcpy (out_buf + WG_TRANSPORT_HEADER_LEN, plain, plain_len);

		if (padded_len > plain_len)
			memset (out_buf + WG_TRANSPORT_HEADER_LEN + plain_len, 0, padded_len - plain_len);
	}

	wg_aead_encrypt (
		out_buf + WG_TRANSPORT_HEADER_LEN,
		out_buf + WG_TRANSPORT_HEADER_LEN,
		padded_len,
		NULL,
		0,
		counter,
		session->current.send_key
	);

	session->last_tx_sec = now_sec;

	return total_len;
}

static PWG_KEYPAIR wg_find_recv_keypair (
	PWG_SESSION session,
	uint32_t receiver_index,
	bool *is_next_kp
)
{
	*is_next_kp = false;

	if (session->current.valid && session->current.local_index == receiver_index)
		return &session->current;

	if (session->previous.valid && session->previous.local_index == receiver_index)
		return &session->previous;

	if (session->next.valid && session->next.local_index == receiver_index)
	{
		*is_next_kp = true;
		return &session->next;
	}

	return NULL;
}

bool wg_session_decrypt_transport (
	PWG_SESSION session,
	uint8_t *out_plain,
	size_t out_cap,
	size_t *out_len,
	const uint8_t *in_msg,
	size_t in_len,
	uint64_t now_sec
)
{
	PWG_KEYPAIR kp;
	uint32_t recv_index;
	uint64_t counter;
	size_t enc_len, plain_len;
	bool is_next_kp = false;

	if (!session || !in_msg || !out_len)
		return false;

	if (in_len < WG_TRANSPORT_OVERHEAD)
		return false;

	if (in_msg[0] != WG_MSG_TRANSPORT_DATA || in_msg[1] != 0 || in_msg[2] != 0 || in_msg[3] != 0)
		return false;

	recv_index = load32_le (in_msg + 4);
	counter = load64_le (in_msg + 8);
	enc_len = in_len - WG_TRANSPORT_HEADER_LEN;
	plain_len = enc_len - WG_AEAD_TAG_LEN;

	if (plain_len > out_cap)
		return false;

	kp = wg_find_recv_keypair (session, recv_index, &is_next_kp);

	if (!kp)
		return false;

	if (now_sec >= kp->created_sec && (now_sec - kp->created_sec) >= WG_REJECT_AFTER_TIME)
		return false;

	// Authenticate before touching replay window (prevents DoS on replay state)
	if (!wg_aead_decrypt (out_plain, in_msg + WG_TRANSPORT_HEADER_LEN, enc_len, NULL, 0, counter, kp->recv_key))
		return false;

	if (!wg_replay_check_and_update (&kp->replay, counter))
		return false;

	// Responder promotes `next` -> `current` upon first valid transport packet
	if (is_next_kp)
	{
		if (session->current.valid)
			session->previous = session->current;

		session->current = session->next;
		wg_memzero (&session->next, sizeof (session->next));
		session->last_handshake_sec = now_sec;
	}

	session->last_rx_sec = now_sec;

	// Trim WireGuard padding using actual IPv4/IPv6 payload length if non-empty
	if (plain_len >= 20)
	{
		uint8_t ver = (out_plain[0] >> 4) & 0x0Fu;

		if (ver == 4)
		{
			size_t ip_len = ((size_t)out_plain[2] << 8) | (size_t)out_plain[3];

			if (ip_len >= 20 && ip_len <= plain_len)
				plain_len = ip_len;
		}
		else if (ver == 6 && plain_len >= 40)
		{
			size_t ip6_len = 40u + (((size_t)out_plain[4] << 8) | (size_t)out_plain[5]);

			if (ip6_len <= plain_len)
				plain_len = ip6_len;
		}
	}

	*out_len = plain_len;
	return true;
}
