// simplewall
// Copyright (c) 2016-2026 Henry++
// WireGuard Noise_IKpsk2 handshake & transport session state machine

#pragma once

#include "wg_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WG_MSG_HANDSHAKE_INIT 1u
#define WG_MSG_HANDSHAKE_RESP 2u
#define WG_MSG_COOKIE_REPLY 3u
#define WG_MSG_TRANSPORT_DATA 4u

#define WG_HANDSHAKE_INIT_LEN 148u
#define WG_HANDSHAKE_RESP_LEN 92u
#define WG_COOKIE_REPLY_LEN 64u
#define WG_TRANSPORT_HEADER_LEN 16u
#define WG_TRANSPORT_OVERHEAD (WG_TRANSPORT_HEADER_LEN + WG_AEAD_TAG_LEN)

// WireGuard whitepaper timing constants (seconds)
#define WG_REKEY_AFTER_MESSAGES ((1ULL << 60))
#define WG_REJECT_AFTER_MESSAGES (UINT64_MAX - (1ULL << 13))
#define WG_REKEY_AFTER_TIME 120ULL
#define WG_REJECT_AFTER_TIME 180ULL
#define WG_REKEY_ATTEMPT_TIME 90ULL
#define WG_REKEY_TIMEOUT 5ULL
#define WG_KEEPALIVE_TIMEOUT 10ULL
#define WG_COOKIE_LIFETIME 120ULL

#define WG_REPLAY_WINDOW_BITS 2048u
#define WG_REPLAY_WINDOW_WORDS (WG_REPLAY_WINDOW_BITS / 64u)

typedef struct _WG_REPLAY_FILTER
{
	uint64_t last_counter;
	uint64_t bitmap[WG_REPLAY_WINDOW_WORDS];
	bool initialized;
} WG_REPLAY_FILTER, *PWG_REPLAY_FILTER;

typedef struct _WG_KEYPAIR
{
	uint8_t send_key[WG_KEY_LEN];
	uint8_t recv_key[WG_KEY_LEN];
	uint32_t local_index;
	uint32_t remote_index;
	uint64_t send_nonce;
	uint64_t created_sec;
	WG_REPLAY_FILTER replay;
	bool is_initiator;
	bool valid;
} WG_KEYPAIR, *PWG_KEYPAIR;

typedef struct _WG_HANDSHAKE_STATE
{
	uint8_t chaining_key[WG_HASH_LEN];
	uint8_t hash[WG_HASH_LEN];
	uint8_t local_ephemeral_priv[WG_KEY_LEN];
	uint8_t local_ephemeral_pub[WG_KEY_LEN];
	uint32_t local_index;
	uint64_t last_sent_sec;
	bool in_progress;
} WG_HANDSHAKE_STATE, *PWG_HANDSHAKE_STATE;

typedef struct _WG_SESSION
{
	// Static configuration
	uint8_t local_priv[WG_KEY_LEN];
	uint8_t local_pub[WG_KEY_LEN];
	uint8_t peer_pub[WG_KEY_LEN];
	uint8_t preshared_key[WG_KEY_LEN];
	uint8_t precomputed_ss[WG_KEY_LEN];
	uint8_t peer_mac1_key[WG_HASH_LEN];
	uint8_t local_mac1_key[WG_HASH_LEN];
	uint8_t peer_cookie_key[WG_HASH_LEN];

	// Cookie state (RFC / WireGuard DoS mitigation)
	uint8_t cookie[WG_COOKIE_LEN];
	uint8_t last_mac1[WG_MAC_LEN];
	uint64_t cookie_time_sec;
	bool has_cookie;
	bool has_last_mac1;

	// Replay protection for responder handshake timestamp
	uint8_t last_peer_timestamp[WG_TAI64N_LEN];
	bool has_peer_timestamp;

	// Active handshake & transport keypairs
	WG_HANDSHAKE_STATE handshake;
	WG_KEYPAIR current;
	WG_KEYPAIR previous;
	WG_KEYPAIR next;

	// Session activity timestamps (monotonic seconds)
	uint64_t last_handshake_sec;
	uint64_t last_tx_sec;
	uint64_t last_rx_sec;
	uint32_t next_local_index;
} WG_SESSION, *PWG_SESSION;

// Initialize a WireGuard peer session with static keys
bool wg_session_init (
	PWG_SESSION session,
	const uint8_t local_priv[WG_KEY_LEN],
	const uint8_t peer_pub[WG_KEY_LEN],
	const uint8_t *preshared_key // optional, NULL or 32 bytes
);

// Securely zero all sensitive state in session
void wg_session_destroy (
	PWG_SESSION session
);

// Create Type 1 Handshake Initiation (always writes 148 bytes)
bool wg_session_create_initiation (
	PWG_SESSION session,
	uint8_t out_msg[WG_HANDSHAKE_INIT_LEN],
	uint64_t now_sec
);

// Responder: consume Type 1 Initiation and produce Type 2 Response (92 bytes)
bool wg_session_consume_initiation_and_respond (
	PWG_SESSION session,
	const uint8_t in_msg[WG_HANDSHAKE_INIT_LEN],
	uint8_t out_resp[WG_HANDSHAKE_RESP_LEN],
	uint64_t now_sec
);

// Initiator: consume Type 2 Handshake Response (92 bytes) and establish keypair
bool wg_session_consume_response (
	PWG_SESSION session,
	const uint8_t in_msg[WG_HANDSHAKE_RESP_LEN],
	uint64_t now_sec
);

// Consume Type 3 Cookie Reply (64 bytes)
bool wg_session_consume_cookie (
	PWG_SESSION session,
	const uint8_t in_msg[WG_COOKIE_REPLY_LEN],
	uint64_t now_sec
);

// Encrypt an IP packet (or 0-length keepalive) into a Type 4 Transport packet.
// Returns total output length, or 0 if no valid session / buffer too small.
size_t wg_session_encrypt_transport (
	PWG_SESSION session,
	uint8_t *out_buf,
	size_t out_cap,
	const uint8_t *plain,
	size_t plain_len,
	uint64_t now_sec
);

// Decrypt a Type 4 Transport packet.
// Sets *out_len (may be 0 for keepalive). Returns true if authenticated and not replayed.
bool wg_session_decrypt_transport (
	PWG_SESSION session,
	uint8_t *out_plain,
	size_t out_cap,
	size_t *out_len,
	const uint8_t *in_msg,
	size_t in_len,
	uint64_t now_sec
);

// Check whether session has a valid, non-expired current transport keypair
bool wg_session_is_established (
	const WG_SESSION *session,
	uint64_t now_sec
);

// Check whether a handshake initiation / rekey should be triggered
bool wg_session_needs_handshake (
	const WG_SESSION *session,
	uint64_t now_sec
);

// Check anti-replay filter (exposed for unit tests)
bool wg_replay_check_and_update (
	PWG_REPLAY_FILTER filter,
	uint64_t counter
);

#ifdef __cplusplus
}
#endif
