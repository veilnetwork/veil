/* SPDX-License-Identifier: MIT
 *
 * veil_ffi.h — C ABI for the veil client SDK.
 *
 * AUTO-GENERATED from `crates/veilclient-ffi/src/lib.rs`.
 * DO NOT EDIT BY HAND — regenerate via:
 *
 *     cbindgen --config crates/veilclient-ffi/cbindgen.toml \
 *              --crate veilclient-ffi \
 *              --output crates/veilclient-ffi/include/veil_ffi.h
 *
 * CI gate in `.github/workflows/ci.yml::hygiene` runs the same command
 * and diffs against committed header; PRs that touch FFI signatures must
 * also commit the regenerated header.
 *
 * Memory ownership / lifetime / safety contracts:
 *   * Opaque handles are caller-owned; free via the matching `_close()`
 *     or `_free()` function (e.g. `veil_close`, `veil_stream_close`).
 *   * `err_out` are caller-allocated `*mut *mut c_char`; library writes
 *     a heap-owned C string on error.  Caller frees via `veil_free_string`.
 *   * Buffer pointers + length pairs are caller-allocated; callee never
 *     reallocates them.
 *   * Callbacks may be invoked from arbitrary tokio worker threads; caller
 *     must synchronise by own state.  Callbacks are wrapped in `catch_unwind`;
 *     panics in callback bodies will NOT cross the ABI boundary.
 */


#ifndef VEIL_FFI_H
#define VEIL_FFI_H

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>

/**
 * Operation succeeded.
 */
#define VEIL_OK 0

/**
 * Generic error (see `err_out` for detail).
 */
#define VEIL_ERR -1

/**
 * A required pointer parameter was NULL or invalid UTF-8.
 */
#define VEIL_ERR_INVALID_ARG -2

/**
 * The handle / app / stream has already been closed.
 */
#define VEIL_ERR_CLOSED -3

/**
 * the FFI call was made from inside a Tokio
 * runtime worker thread (e.g. from a recv-handler callback). Calling
 * a `block_on` or `blocking_lock` FFI entry point from such a context
 * would deadlock the worker. Hosts that need to perform another FFI
 * operation from a callback must dispatch it to a different thread
 * (e.g. main UI thread, dedicated worker pool).
 */
#define VEIL_ERR_REENTRANT -4

/**
 * No usable authenticated publication time is currently available.
 */
#define VEIL_ERR_PUBLICATION_TIME_UNAVAILABLE -41

/**
 * Returned when too many runtime threads from previous tunnels never came
 * back, so starting another would strand more.
 *
 * Every tunnel teardown that cannot wake a blocking read abandons the thread
 * parked in it — counted by
 * [`veil_packet_tunnel_abandoned_workers`](crate::packet_tunnel::veil_packet_tunnel_abandoned_workers).
 * The slot was freed regardless, so start/stop in a loop against a wedged
 * reader parked one more thread per cycle with nothing to stop it: threads
 * and their stacks grow until the process dies (report17 V17-M5).
 *
 * Refusing is the honest answer available here. Waking the reader would be
 * better and is not possible from this tree — the blocking read lives in a
 * crate it does not own — so the choice is between a tunnel that will not
 * start and a process that will eventually be killed. The remedy belongs to
 * the host: restart the process.
 */
#define VEIL_ERR_TUNNEL_WORKERS_STRANDED -23

/**
 * hard cap on `data` byte length accepted by
 * FFI calls that allocate from caller-supplied len. Sits BELOW the daemon's
 * `MAX_FRAME_BODY` (16 MiB) by enough headroom for the largest IPC send-payload
 * fixed prefix, so the framed `body_len = FIXED_SIZE + data_len` can never
 * exceed `MAX_FRAME_BODY`. Without this margin a max-size send produced
 * `body_len > MAX_FRAME_BODY`, which `decode_header` rejects → the daemon's
 * read task `return`s and tears down the WHOLE IPC connection (all multiplexed
 * apps/streams), not just the offending send (diff-audit 2026-06-12, defect
 * M25). The largest send prefix is `SendAnonymousDirectPayload::FIXED_SIZE`
 * (136 B); 256 B of headroom covers it plus any reply-aware trailer. Also
 * keeps a huge `len` to [`veil_send`] a clean `VEIL_ERR_INVALID_ARG` rather
 * than an OOM-sized allocation.
 */
#define VEIL_MAX_DATA_LEN (((16 * 1024) * 1024) - 256)

/**
 * Ceiling on the TOTAL payload bytes one mailbox fetch batch can return.
 *
 * The size of the `blob_buf` a caller must hand [`veil_mailbox_fetch_into`].
 * A caller that allocates this much is correct for every possible batch, for
 * every possible backlog, forever — which the record count returned by
 * [`veil_mailbox_fetch_count`] could never tell it, because a record is
 * anything up to [`VEIL_MAILBOX_MAX_BLOB_BYTES`]. Callers that guessed a
 * buffer size instead failed `blob_buf too small` on exactly the backlogs
 * they most needed to drain (audit report7 V-01).
 *
 * Mirrors `veil_mailbox::MAX_FETCH_BYTES`, and the mirror is CHECKED — see
 * `mailbox_abi_constants_track_the_daemon` in this file's test module.
 */
#define VEIL_MAILBOX_MAX_FETCH_BYTES ((8 * 1024) * 1024)

/**
 * Ceiling on the number of records one mailbox fetch batch can return.
 *
 * The number of `VeilMailboxBlob` descriptor slots a caller must hand
 * [`veil_mailbox_fetch_into`]. Mirrors `veil_mailbox::MAX_FETCH_COUNT`
 * (checked — see [`VEIL_MAILBOX_MAX_FETCH_BYTES`]).
 */
#define VEIL_MAILBOX_MAX_FETCH_COUNT 1024

/**
 * Ceiling on a single deposited mailbox blob.
 *
 * The relay rejects a PUT above this, so it is the bound a caller should
 * validate against before calling `veil_mailbox_put*` — NOT
 * [`VEIL_MAX_DATA_LEN`], which is sixteen times larger and governs a
 * different surface (the IPC send payload). Mirrors
 * `veil_mailbox::MAX_BLOB_BYTES` (checked — see
 * [`VEIL_MAILBOX_MAX_FETCH_BYTES`]).
 */
#define VEIL_MAILBOX_MAX_BLOB_BYTES (1024 * 1024)

/**
 * Byte length of the string [`veil_abi_contract_hash`] returns, excluding the
 * NUL. SHA-256 in lowercase hex.
 */
#define VEIL_ABI_CONTRACT_HASH_LEN 64

/**
 * Nothing corroborates `src_node_id`; it is a CLAIM the frame carried. Never a
 * basis for an authorization decision. This is the normal, correct level for
 * the anonymous meta-E2E path and for anything relayed — not a synonym for
 * "hostile". It is also the value a host MUST substitute for any byte it does
 * not recognise.
 */
#define VEIL_PROVENANCE_CLAIMED 0

/**
 * The message never left this device; `src_node_id` is our own node id.
 */
#define VEIL_PROVENANCE_LOCAL_IPC 1

/**
 * `src_node_id` is the authenticated session peer that handed us the frame —
 * the sender speaking for itself, not a name carried through it.
 */
#define VEIL_PROVENANCE_SESSION_PEER 2

/**
 * `src_node_id` is proven by a signature over this very message.
 */
#define VEIL_PROVENANCE_SIGNED 3

/**
 * Maximum plaintext length accepted by the local encrypted blob-piece API.
 * Unlike the IPC bound, this accommodates a complete adaptive file piece.
 */
#define VEIL_MAX_BLOB_PIECE_BYTES ((32 * 1024) * 1024)

/**
 * Background-mode tier values [`veil_set_background_mode`].
 * Mirrors `MobileBackgroundMode` on the wire (0/1/2 byte).
 */
#define VEIL_BG_FOREGROUND 0

#define VEIL_BG_ACTIVE 1

#define VEIL_BG_LOWPOWER 2

/**
 * Network-kind values [`veil_notify_network_changed`].
 */
#define VEIL_NET_OFFLINE 0

#define VEIL_NET_WIFI 1

#define VEIL_NET_CELLULAR 2

#define VEIL_NET_ETHERNET 3

#define VEIL_NET_UNKNOWN 255

/**
 * Push-envelope status return codes [`veil_set_push_envelope`].
 * Mirrors `SetPushEnvelopeStatus` on the wire (0/1/2 byte).
 */
#define VEIL_PUSH_OK 0

#define VEIL_PUSH_NO_RENDEZVOUS 1

#define VEIL_PUSH_TOO_LARGE 2

/**
 * Wake-HMAC verdict codes returned by [`veil_verify_wake_hmac`].
 * Mirrors `veil_crypto::wake_hmac::WakePayloadVerdict` so receiver
 * plugins can branch on each failure mode separately (operators care
 * about clock-skew rate as a distinct signal from active forging).
 *
 * Slice 4.3.3 of Epic 489.10.
 */
#define VEIL_WAKE_VERDICT_VALID 0

#define VEIL_WAKE_VERDICT_TAMPERED 1

#define VEIL_WAKE_VERDICT_EXPIRED 2

#define VEIL_WAKE_VERDICT_MALFORMED 3

/**
 * Wake-HMAC key length (32 bytes).  Pinned to
 * `veil_crypto::wake_hmac::WAKE_HMAC_KEY_LEN`.
 */
#define VEIL_WAKE_HMAC_KEY_LEN 32

/**
 * Wake payload total wire size (72 bytes — `ts u64 BE || content_id 32
 * || hmac_tag 32`).  Pinned to `veil_crypto::wake_hmac::WAKE_PAYLOAD_LEN`.
 */
#define VEIL_WAKE_PAYLOAD_LEN 72

/**
 *.4 P0: outcome [`veil_get_relay_x25519_pubkey`].
 * `VEIL_OK` means the daemon is relay-capable and `out_pubkey_32`
 * was populated. `VEIL_RELAY_X25519_UNAVAILABLE` means the daemon
 * is not relay-capable (operator did not opt into
 * `anonymity.relay_capable`) — apps must pick a different relay for
 * push-envelope sealing. Other negative codes are protocol errors.
 */
#define VEIL_RELAY_X25519_UNAVAILABLE -10

/**
 * Status codes returned by `veil_join_bootstrap_uri` via `out_status`.
 * Mirror `veil_proto::join_status` constants exactly.
 */
#define VEIL_JOIN_OK 0

#define VEIL_JOIN_INVALID_URI 1

#define VEIL_JOIN_PASSWORD_REQUIRED 2

#define VEIL_JOIN_PASSWORD_WRONG 3

#define VEIL_JOIN_SIGNATURE_INVALID 4

#define VEIL_JOIN_INTERNAL_ERROR 5

#define VEIL_JOIN_ALREADY_REGISTERED 6

/**
 * Explicit hole-punch outcome codes (real-P2P epic, Stage B).
 * Mirror `veil_proto::hole_punch_status`.
 */
#define VEIL_HOLE_PUNCH_CONNECTED 0

#define VEIL_HOLE_PUNCH_NO_REFLECTOR 1

#define VEIL_HOLE_PUNCH_SIGNALING_TIMEOUT 2

#define VEIL_HOLE_PUNCH_MAPPING_UNUSABLE 3

#define VEIL_HOLE_PUNCH_PUNCH_TIMEOUT 4

#define VEIL_HOLE_PUNCH_QUIC_FAILED 5

#define VEIL_HOLE_PUNCH_REFUSED_ANONYMOUS 6

#define VEIL_HOLE_PUNCH_UNKNOWN_PEER 7

#define VEIL_HOLE_PUNCH_UNSUPPORTED 8

/**
 * The daemon could not read its own config to answer the request.
 */
#define VEIL_HOLE_PUNCH_CONFIG_UNAVAILABLE 9

/**
 * Create-bootstrap-invite status codes (Epic 489.7 generator side).
 * Mirror `veil_proto::create_invite_status`.
 */
#define VEIL_CREATE_INVITE_OK 0

#define VEIL_CREATE_INVITE_NOT_CONFIGURED 1

#define VEIL_CREATE_INVITE_BAD_PASSWORD 2

#define VEIL_CREATE_INVITE_INTERNAL_ERROR 3

/**
 * Capability bit for `VeilPeerCb::caps`: the peer opted in to relaying
 * anonymity circuits, so it can host a rendezvous — and with it a mailbox
 * publisher. Mirrors `veil_proto::session::cap_flags::ANONYMITY_RELAY`.
 */
#define VEIL_PEER_CAP_ANONYMITY_RELAY 4

/**
 * Wire-byte session-state values for `VeilPeerCb::state`.
 */
#define VEIL_PEER_STATE_CONNECTING 0

#define VEIL_PEER_STATE_ACTIVE 1

#define VEIL_PEER_STATE_CLOSED 2

#define VEIL_PEER_STATE_UNKNOWN 255

/**
 * Wire-byte direction values for `VeilPeerCb::direction`.
 */
#define VEIL_PEER_DIR_INBOUND 0

#define VEIL_PEER_DIR_OUTBOUND 1

/**
 * Per-envelope wire overhead (`eph_pk + nonce + tag`).  Pre-allocate
 * `token_len + VEIL_PUSH_ENVELOPE_OVERHEAD` bytes on the caller
 * side to receive the sealed bytes.  Mirrors
 * `veil_anonymity::push_envelope::PUSH_ENVELOPE_OVERHEAD`.
 */
#define VEIL_PUSH_ENVELOPE_OVERHEAD 60

/**
 * Hard cap on inner token length (mirrors MAX_PUSH_TOKEN_LEN).
 */
#define VEIL_MAX_PUSH_TOKEN_LEN 384

/**
 * Hard cap on sealed envelope length (mirrors MAX_PUSH_ENVELOPE_LEN).
 */
#define VEIL_MAX_PUSH_ENVELOPE_LEN 512

/**
 * Event-kind wire bytes mirroring `veil_proto::event_kind::*`.
 * Hosts dispatch on `kind` to know how to interpret `payload`. Keep
 * in lockstep with the server-side constants — adding new kinds is
 * forward-compatible (older C consumers see an unknown kind and
 * fall back to a noop handler).
 */
#define VEIL_EVENT_SESSIONS_CHANGED 0

#define VEIL_EVENT_MOBILE_TIER_CHANGED 1

#define VEIL_EVENT_IDENTITY_ROTATED 2

/**
 * Mailbox drain (fetch) completed.  Payload: `[u32 BE drained_count]`.
 * BG-handler consumers (iOS BGProcessingTask, Android background workers)
 * subscribe so they can complete precisely at drain completion instead of
 * padding to a hardcoded fallback timeout.
 */
#define VEIL_EVENT_MAILBOX_DRAINED 3

/**
 * A mailbox relay signalled over our live session that it just stored a
 * deposit for us (in-network wake — no third-party push). Empty payload;
 * the client should drain its mailbox promptly. Best-effort hint.
 */
#define VEIL_EVENT_MAILBOX_WAKE 5

/**
 * Maximum freshness window for a restored IdentityDocument — 30 days.
 * Mirrors `veil_identity::MAX_FRESHNESS_WINDOW_SECS`. Restored
 * devices typically request the full window so the doc lives through
 * the next routine document republish (default ~half-life).
 */
#define VEIL_DEFAULT_RESTORE_VALIDITY_SECS ((30 * 24) * 3600)

#if defined(VEIL_FFI_NODE_EMBEDDED)
#define STREAM_ENDPOINT_ID 12
#endif

/**
 * First byte of every media cell on the onion transport. Distinct from
 * `veil_onion_stream::wire::PROTO_VER` (= 1), so a media cell is already an
 * invalid stream frame (`Frame::decode` → `None`) and the reliable demux would
 * reject it outright — media and stream coexist on one circuit with zero
 * collision, separated only by this byte.
 */
#define MEDIA_MAGIC 77

/**
 * First byte of a *plaintext* media cell containing several RTP/RTCP
 * datagrams. It lives INSIDE the seal: a batch envelope is media content, not
 * routing, so no one on the path may see it, rewrite it, or fan it out.
 * Distinct from the 0x80..0xBF range that opens a real RTP/RTCP packet, so the
 * receiver can tell a batch from a lone datagram by this byte alone.
 */
#define MEDIA_BATCH_MAGIC 66

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * `veil_nickname_resolve`: positive verdict for "the name is free" (no valid
 * owner record found) — not an error.
 */
#define NICKNAME_FREE 1
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
#define VEIL_TUNNEL_STOPPED 0
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
#define VEIL_TUNNEL_STARTING 1
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
#define VEIL_TUNNEL_RUNNING 2
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
#define VEIL_TUNNEL_ERROR 3
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Maximum opaque payload of an ephemeral call-state update, before sealing.
 */
#define VEIL_CALL_CONTROL_MAX_BYTES 768
#endif

/**
 * Status return codes [`veil_mailbox_put`]. Mirrors
 * `MailboxPutStatus` on the wire (0..8 byte).
 */
#define VEIL_MAILBOX_PUT_STORED 0

#define VEIL_MAILBOX_PUT_DUPLICATE 1

#define VEIL_MAILBOX_PUT_QUOTA_PER_RECEIVER 2

#define VEIL_MAILBOX_PUT_QUOTA_GLOBAL 3

#define VEIL_MAILBOX_PUT_RATE_LIMITED 4

#define VEIL_MAILBOX_PUT_NOT_RELAY 5

/**
 * relay configured with
 * `require_capability_token = true` rejected a PUT that arrived
 * without a capability token.
 */
#define VEIL_MAILBOX_PUT_CAPABILITY_REQUIRED 6

/**
 * capability token decode or verify
 * failed (expired, wrong receiver, or bad signature).
 */
#define VEIL_MAILBOX_PUT_CAPABILITY_INVALID 7

/**
 * per-sender byte cap exceeded.
 */
#define VEIL_MAILBOX_PUT_QUOTA_PER_SENDER 8

/**
 * Wire-byte status codes for Source-side pairing ops.  Mirror
 * `veil_proto::pair_source_status`.
 */
#define VEIL_PAIR_SOURCE_OK 0

#define VEIL_PAIR_SOURCE_NOT_CONFIGURED 1

#define VEIL_PAIR_SOURCE_ALREADY_IN_PROGRESS 2

#define VEIL_PAIR_SOURCE_INTERNAL_ERROR 3

#define VEIL_PAIR_SOURCE_WRONG_STATE 4

#define VEIL_PAIR_SOURCE_BAD_HELLO 5

#define VEIL_PAIR_SOURCE_USER_ABORTED 6

#define VEIL_PAIR_SOURCE_BAD_CONFIRM 7

/**
 * Wire-byte status codes for Target-side pairing ops.  Mirror
 * `veil_proto::pair_target_status`.
 */
#define VEIL_PAIR_TARGET_OK 0

#define VEIL_PAIR_TARGET_BAD_URI 1

#define VEIL_PAIR_TARGET_EXPIRED 2

#define VEIL_PAIR_TARGET_ALREADY_IN_PROGRESS 3

#define VEIL_PAIR_TARGET_BAD_CERT 4

#define VEIL_PAIR_TARGET_WRONG_STATE 5

#define VEIL_PAIR_TARGET_INTERNAL_ERROR 6

/**
 * Hard cap on ceremony frame size (mirrors
 * `veil_proto::MAX_PAIR_CEREMONY_BYTES`).  Callers can pre-
 * allocate a buffer of this size to safely receive Hello / Cert /
 * Confirm bytes without two-call sizing.
 */
#define VEIL_MAX_PAIR_CEREMONY_BYTES (64 * 1024)

/**
 * OOB code length (always 6 ASCII digits).
 */
#define VEIL_PAIR_OOB_CODE_LEN 6

/**
 * Host buffer ceiling for signed peer authorization documents. The data
 * contains peer identifiers: retain it only in the host's encrypted space.
 */
#define VEIL_PEER_AUTHORIZATION_MAX_STATE_LEN ((12 * 1024) * 1024)

/**
 * Export wrote no payload. Retry with `*out_length` bytes of capacity.
 */
#define VEIL_ERR_PEER_AUTHORIZATION_BUFFER_TOO_SMALL -40

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Byte length of a conversation key.
 */
#define VEIL_RATCHET_KEY_LEN 64
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Upper bound on one conversation's exported state.
 *
 * Ordinary state is about 1.4 kB. A crossed initiation retains at most two
 * primitive sessions, each bounded by skipped-key and tree-node limits. One
 * MiB covers both worst-case banks and prologues; it is a buffer ceiling,
 * not an allocation made for every conversation.
 */
#define VEIL_RATCHET_MAX_STATE_LEN (1024 * 1024)
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Returned when a conversation key names nothing this node holds.
 */
#define VEIL_ERR_RATCHET_NO_CONVERSATION -20
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Returned when the caller's buffer is too small for the conversation's state.
 * Nothing was written and nothing was consumed; retry with a larger buffer.
 */
#define VEIL_ERR_RATCHET_BUFFER_TOO_SMALL -21
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Returned when the store is at [`VEIL_RATCHET_MAX_CONVERSATIONS`] and every
 * conversation held is one this device has spoken on, so none can be dropped
 * without permanently stranding it and its peer.
 *
 * Distinct from a malformed argument because the remedy is different and
 * belongs to the host: forget conversations the user no longer wants. It is
 * not reachable by a peer — everything a stranger can plant is unproven, and
 * unproven conversations are exactly what the quota evicts on its own.
 */
#define VEIL_ERR_RATCHET_STORE_FULL -22
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Most conversations one device holds at once, and so the most
 * [`veil_ratchet_list_page`] can ever walk.
 *
 * Spelled as a literal because cbindgen emits `#define`s only for literals: a
 * `= veil_e2e::MAX_CONVERSATIONS` here compiles perfectly well and then simply
 * does not appear in the header, which is the same "header drifts from
 * lib.rs" failure the regeneration gate exists to stop — except that a
 * MISSING constant produces no diff for the gate to catch. The assertion
 * below is what keeps the literal honest: move the store's ceiling without
 * moving this and the build stops here rather than shipping two numbers.
 */
#define VEIL_RATCHET_MAX_CONVERSATIONS 1024
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Most conversation keys one [`veil_ratchet_ack_dirty`] call may name.
 *
 * A host acknowledges what it peeked, so this is far above any real batch. It
 * exists because the count decides how many bytes are read from the caller's
 * buffer, and a bogus one must be refused rather than followed.
 */
#define VEIL_RATCHET_MAX_ACK_KEYS 4096
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Maximum number of sending positions returned by the snapshot helpers.
 */
#define VEIL_RATCHET_MAX_SEND_POSITIONS 2
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * The queried attachment is retired or has been superseded.
 */
#define VEIL_RATCHET_HOST_RETIRED 0
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * The queried attachment is active and no chain currently needs a floor.
 */
#define VEIL_RATCHET_HOST_IDLE 1
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * At least one encryption is waiting for a committed reservation.
 */
#define VEIL_RATCHET_HOST_NEEDS_RESERVATION 2
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Another owner has replaced this attachment; its state must not be saved
 * into the retired owner's container.
 */
#define VEIL_RATCHET_HOST_SUPERSEDED 3
#endif

typedef struct Option_MediaRecvFn Option_MediaRecvFn;

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Handle to one ANONYMOUS reliable byte-stream (onion-routed, congestion-
 * controlled — see [`anon_stream`]). Split read/write halves so a caller can
 * read + write concurrently without one mutex deadlocking a blocking read
 * against a write.
 */
typedef struct VeilAnonStreamFfi VeilAnonStreamFfi;
#endif

/**
 * Opaque app endpoint.
 *
 * split into a `AppSender` (always present
 * while the app is bound) and an optional `AppReceiver` (moved out
 * when `set_recv_handler` installs the recv loop). Previously we
 * stored a single `Option<AppHandle>` and `set_recv_handler` did a
 * `take`, which left `veil_send` permanently returning
 * `VEIL_ERR_CLOSED` despite the daemon-side binding still being
 * alive — directly contradicting the documented contract. Now
 * `veil_send` always works through the still-resident `AppSender`
 * regardless of whether a recv handler is installed.
 */
typedef struct VeilApp VeilApp;

/**
 * An open file, held by descriptor. The name it was opened by is not kept:
 * nothing here ever looks at a path again.
 *
 * `Debug` prints only the length, never a path or the saved-copy timestamp.
 */
typedef struct VeilFsFile VeilFsFile;

/**
 * An opaque caller-owned folder admission. Keep it alive across recovery AND
 * enumeration. Every publisher of this folder must acquire the same admission.
 * Child paths are walked from its pinned directory, never by reopening root.
 * One admission belongs to one serialized host sequence: never enumerate
 * while a publication on that same handle is in flight.
 */
typedef struct VeilFsFolder VeilFsFolder;

/**
 * Opaque connection handle returned by [`veil_connect`].
 *
 * Wraps a strong `Arc` over [`RuntimeBundle`]; cloning an internal `Arc`
 * from this is what allows apps and streams to outlive the caller's
 * own `VeilHandle*` if they so choose (although the typical pattern
 * is to keep the handle alive for the whole session).
 */
typedef struct VeilHandle VeilHandle;

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Opaque handle to a running embedded node.
 */
typedef struct VeilNode VeilNode;
#endif

/**
 * Short-lived sovereign signing burst opened from a recovery phrase. The
 * derived seed never crosses the FFI boundary and is zeroized when the last
 * in-flight operation releases this handle.
 */
typedef struct VeilSovereignSigner VeilSovereignSigner;

/**
 * Opaque veil stream — reliable ordered byte channel.
 *
 * The SDK stream is split into independent read/write halves under SEPARATE
 * mutexes (diff-audit H4): the old single `Mutex<Option<SdkStream>>` meant a
 * thread parked in `veil_stream_read` (which holds the lock across a blocking,
 * timeout-less read) blocked any concurrent `veil_stream_write` forever — a
 * half-duplex deadlock for request/response protocols. `tokio::io::split`
 * lets read and write lock disjoint halves. Dropping the struct drops both
 * halves → the underlying stream → its `Drop` sends STREAM_CLOSE.
 */
typedef struct VeilStreamFfi VeilStreamFfi;

/**
 * Recv callback signature — invoked from a tokio worker thread.
 *
 * BUFFER OWNERSHIP (cycle-7 H6): the three pointers (`src_node_id`,
 * `src_app_id`, `data`) are offsets into ONE heap buffer the callee now OWNS:
 * `src_node_id` is the base, laid out `[node_id(32) | app_id(32) | data]`. The
 * host MAY retain the pointers past this synchronous call (e.g. marshal them to
 * another thread/isolate and copy later) and MUST, exactly once per non-NULL
 * invocation, call `veil_free_buf(src_node_id, 64 + data_len)` after copying.
 * This replaces the old "valid for the call only; copy synchronously" contract
 * that a deferred host (Dart `NativeCallable.listener`) could not honour
 * without a use-after-free.
 *
 * `provenance` (X/V-01) is what the node KNOWS about `src_node_id`, as one of
 * the [`VEIL_PROVENANCE_*`](VEIL_PROVENANCE_CLAIMED) bytes. It sits next to
 * `src_node_id` because it is a property OF those 32 bytes, not a separate
 * fact: without it a contact's message and a stranger's frame that merely
 * NAMED that contact arrive identically, which is exactly the defect this
 * parameter closes. Anything the host does not recognise MUST be read as
 * [`VEIL_PROVENANCE_CLAIMED`] — fail closed, never up.
 *
 * `reply_id` is a by-value scalar (NOT part of the owned buffer — it has no
 * lifetime to manage): non-zero when this message arrived over the
 * authenticated anonymous transport WITH a one-time reply block. Pass it to
 * [`veil_send_reply`] to answer without either side publishing a public
 * rendezvous ad. `0` means "not repliable".
 *
 * wrapped in `Option<...>` so a NULL
 * function pointer passed from C/Swift/Kotlin is a valid `None`
 * representation that Rust matches and rejects gracefully — instead
 * of being silently treated as a valid `unsafe extern "C" fn(...)`
 * (which Rust assumes non-nullable, leading to UB on dereference
 * before `catch_unwind` could intervene).
 */
typedef void (*VeilRecvCb)(void *user,
                           const uint8_t *src_node_id,
                           const uint8_t *src_app_id,
                           uint8_t provenance,
                           uint64_t reply_id,
                           const uint8_t *data,
                           size_t len);

/**
 * [`VeilRecvCb`] plus the DEVICE the node proved the datagram came from.
 *
 * `src_node_id` names an identity — a family of devices. `src_device` names
 * which member to ANSWER (the session peer of a direct session, whose key the
 * handshake proved), so a host can send its acknowledgement to the device
 * that is waiting for it rather than to whichever sibling routing picks.
 * NULL when the carrying path could not say. For replies only, never for
 * authorization — that is `provenance`.
 *
 * Installed with [`veil_app_set_recv_handler_v2`]. The buffer contract
 * differs from v1's: ONE owned buffer laid out
 * `[src_node_id(32) | src_app_id(32) | src_device(32) | data]`, the pointers
 * offsets into it (`src_device` points into it even when the device is
 * unknown, and is then passed as NULL), freed with
 * `veil_free_buf(src_node_id, 96 + len)`.
 */
typedef void (*VeilRecvCbV2)(void *user,
                             const uint8_t *src_node_id,
                             const uint8_t *src_app_id,
                             const uint8_t *src_device,
                             uint8_t provenance,
                             uint64_t reply_id,
                             const uint8_t *data,
                             size_t len);

/**
 * Snapshot of the daemon's mobile/battery state, populated by
 * `veil_get_mobile_status`. All fields are scalar wire bytes;
 * apps interpret sentinels themselves (`battery_level_pct == 100`
 * could mean "literal 100%" or "AC / unknown").
 */
typedef struct {
  /**
   * 0 = Foreground / 1 = Active / 2 = LowPower.
   */
  uint8_t background_tier;
  uint8_t _pad1[3];
  /**
   * Configured `mobile.background_keepalive_multiplier`.
   */
  uint32_t background_keepalive_multiplier;
  /**
   * Effective background-keepalive factor RIGHT NOW.
   */
  uint32_t background_keepalive_factor;
  /**
   * Battery reading 0-100 (100 = AC / unknown).
   */
  uint8_t battery_level_pct;
  /**
   * Configured threshold for route-probe throttling (255 = disabled).
   */
  uint8_t low_battery_threshold_pct;
  uint8_t _pad2[2];
  /**
   * Configured route-probe multiplier on low-battery.
   */
  uint32_t low_battery_multiplier;
  /**
   * Effective route-probe factor RIGHT NOW.
   */
  uint32_t battery_route_probe_factor;
} VeilMobileStatus;

/**
 * Peer-list iteration callback.
 *
 * Invoked once per peer entry from `veil_peers_list`. All buffer
 * pointers are valid only for the duration of the call — copy out
 * anything you need to keep.
 *
 * user — the opaque pointer passed to `veil_peers_list`.
 * node_id — pointer to 32 bytes; peer's identity.
 * state — wire-byte session state (see VEIL_PEER_STATE_*).
 * direction — wire-byte direction (see VEIL_PEER_DIR_*).
 * transport — UTF-8 transport URI (NOT null-terminated; use len).
 * transport_len — byte length of `transport`.
 * caps — the capability flags the peer advertised in its handshake
 * (see VEIL_PEER_CAP_*), or -1 when the daemon does not know them.
 * Unknown is not "advertised nothing": a caller filtering on a flag
 * should keep a peer whose flags are unknown.
 * wrapped in `Option<...>` for safe
 * NULL-pointer rejection at the FFI boundary. See [`VeilRecvCb`]
 * docs.
 */
typedef void (*VeilPeerCb)(void *user,
                           const uint8_t *node_id,
                           uint8_t state,
                           uint8_t direction,
                           const uint8_t *transport,
                           size_t transport_len,
                           int32_t caps);

/**
 * Push-event callback. Invoked from a tokio worker thread for every
 * `LocalAppMsg::Event` frame the daemon emits while this handler is
 * installed. `payload`+`payload_len` describe the per-kind opaque
 * bytes (see. `veil_proto::event_kind` for wire format per kind).
 *
 * BUFFER OWNERSHIP (cycle-7 H6): for a non-empty payload the pointer is an
 * OWNED heap buffer the callee must free via `veil_free_buf(payload,
 * payload_len)` after copying — it MAY be retained past this synchronous call
 * (Dart `NativeCallable.listener`). An empty payload passes a NULL pointer with
 * `payload_len == 0` (nothing to free).
 *
 * wrapped in `Option<...>` for safe
 * NULL-pointer rejection at the FFI boundary. See [`VeilRecvCb`]
 * docs.
 */
typedef void (*VeilEventCb)(void *user, uint8_t kind, const uint8_t *payload, size_t payload_len);

#if defined(VEIL_FFI_PACKET_TUNNEL)
/**
 * Host callback for one raw IP packet emitted by the userspace stack.
 *
 * `data` is borrowed only for the duration of the callback. The callback may
 * run on the tunnel's Rust worker thread and must copy/enqueue the packet
 * without blocking. `ctx` must remain valid until
 * [`veil_packet_tunnel_stop`] returns.
 */
typedef void (*PacketWriteFn)(void*, const uint8_t*, uintptr_t);
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Stable C snapshot returned by `veil_media_channel_get_stats`. All fields
 * are cumulative channel-lifetime counters/maxima except `video_queue_depth`.
 * Keep this plain-u64 layout in lockstep with Dart's FFI struct.
 */
typedef struct {
  uint64_t video_frames_enqueued;
  uint64_t video_frames_started;
  uint64_t video_queue_depth;
  uint64_t video_queue_max_depth;
  uint64_t video_queue_age_max_ms;
  uint64_t video_queue_holds_75ms;
  uint64_t sender_lock_max_ms;
  uint64_t sender_lock_holds_16ms;
  uint64_t video_frame_ipc_max_ms;
  uint64_t video_frame_ipc_holds_33ms;
  uint64_t ipc_cell_max_ms;
  uint64_t ipc_cell_holds_16ms;
  uint64_t ipc_send_failures;
} VeilMediaChannelStats;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Trusted host configuration, never read from a network envelope.
 */
typedef struct {
  VeilApp *app;
  uint8_t peer_node_id[32];
  uint8_t peer_app_id[32];
  uint32_t peer_endpoint_id;
} VeilMediaProbePath;
#endif

/**
 * Mailbox blob descriptor returned by [`veil_mailbox_fetch_into`].
 * `blob` is a borrow into a buffer the caller provided to the fetch
 * call; valid until the caller frees that buffer.
 */
typedef struct {
  uint8_t sender_id[32];
  uint8_t content_id[32];
  uint64_t deposited_at;
  /**
   * Pointer into caller-provided `blob_buf` (NOT separately allocated).
   */
  const uint8_t *blob;
  uint32_t blob_len;
  uint32_t _reserved;
} VeilMailboxBlob;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * This build's ABI contract hash: the SHA-256 of the generated
 * `veil_ffi.h`, as a static NUL-terminated lowercase hex string.
 *
 * **Call this before anything else, and refuse to load the library when it
 * does not match the value your bindings were generated from.**
 *
 * A missing symbol is a loud, safe failure — the loader reports it and
 * nothing runs. The dangerous case is a symbol that is still THERE and no
 * longer means what the caller thinks: commit `78d57520` inserted a
 * trust-level parameter into the MIDDLE of the receive callback's signature,
 * next to the identifier it qualifies. A caller built against the older
 * header keeps calling `veil_bind` under its old name and reads the message
 * pointer out of a register that now holds one byte. That is memory
 * corruption, and no amount of symbol-presence checking sees it coming.
 *
 * So the check is on CONTENT, not on a version number a distracted author
 * forgets to bump: the hash covers every exported signature, struct layout
 * and constant in the header, and is regenerated by the script CI already
 * diffs (`scripts/regen-ffi-header.sh`).
 *
 * The returned pointer is `'static` — do NOT pass it to
 * [`veil_free_string`].
 */
 const char *veil_abi_contract_hash(void) ;

/**
 * Runtime toggle for the slow-inbound-dispatch trace
 * (`veil_session::rt_trace`) — the embedded-node twin of the
 * `VEIL_RT_TRACE=1` environment gate on CLI deployments. Driven by the
 * xVeil debug hook during live call-RTT investigations; slow dispatches
 * surface in the node log as `session.rt_trace.slow_dispatch`. Free when
 * off; always succeeds. Explicit enabling also installs the existing console
 * bridge for a client-only process without replacing a host-owned logger.
 */
 void veil_debug_set_rt_trace(int on) ;

/**
 * Diagnostic/shutdown barrier for prior accepted console records. Never call
 * from a realtime callback. 0 = flushed, 1 = deadline/I/O failure. Rejection
 * and I/O counters below must also be checked before qualifying a capture.
 */
 int veil_debug_flush_console_logs(uint64_t timeout_ms) ;

 uint64_t veil_debug_console_log_dropped(void) ;

 uint64_t veil_debug_console_log_write_errors(void) ;

/**
 * Retired experiment entry point, retained as an inert C compatibility symbol.
 * The argument is ignored; rendezvous refresh and DHT republishing cannot be
 * paused through this function.
 */
 void veil_debug_set_publish_pause(int on) ;

/**
 * Free a C string returned by this library (error messages, etc.).
 * Safe to call on NULL.
 */
 void veil_free_string(char *s) ;

/**
 * Connect to an veil daemon's IPC socket and perform the APP_HELLO
 * handshake. Returns an opaque [`VeilHandle`] on success, NULL on
 * failure (with `*err_out` set).
 *
 * `socket_path` is treated as an anchor — see
 * [`veilclient::VeilClient::connect`] for backend discovery rules.
 */
 VeilHandle *veil_connect(const uint8_t *socket_path, uintptr_t socket_path_len, char **err_out) ;

/**
 * Release the handle. Outstanding apps / streams keep the runtime
 * alive via their own `Arc`; the runtime is dropped only when the last
 * reference goes away. Safe to call on NULL.
 *
 * Defends against double-free. A NULL / already-freed / garbage / wrong-type
 * token is absent from the generational handle table → safe no-op; the
 * (opaque, non-pointer) token is never dereferenced (see [`HandleTable`]).
 *
 * # Callback quiescence (audit V-01)
 *
 * On return from a non-reentrant call this function guarantees that the
 * event trampoline will NEVER be entered again, so the host is free to
 * deallocate it immediately. Two steps, in this order, are what buy that:
 *
 * 1. **Retire the callback slot.** An event the task has already dequeued but
 *    not yet dispatched reads `None` and drops the event — no call, and no
 *    orphaned callee-owned payload buffer.
 * 2. **Abort, then JOIN.** `abort()` alone is a *request*: the recv/event
 *    loops run whole dispatch sections (slot copy → buffer alloc → C call)
 *    with no `.await` in them, so a cancellation landing inside such a
 *    section takes effect only at the NEXT await point — after the callback
 *    has already run. Awaiting the aborted `JoinHandle` resolves exactly when
 *    the task has actually stopped, which is the only observation that closes
 *    the window. The two `await Future.delayed(Duration.zero)` yields the
 *    Dart wrapper used to paper over this are removed accordingly.
 *
 * The join is skipped when called from inside a Tokio runtime — joining a
 * task of the very runtime driving the caller would deadlock. That path
 * defers abort+join+drop onto the runtime instead; step 1 has already run
 * synchronously, so no NEW dispatch can start, but a dispatch already past
 * the slot copy may still complete after this returns. No supported host
 * takes that path (Dart runs FFI on its isolate thread, never a tokio
 * worker); it exists so a misuse degrades instead of deadlocking.
 */
 void veil_close(VeilHandle *handle) ;

/**
 * Bind an ephemeral application endpoint. Returns NULL on failure
 * (see `*err_out`).
 */

VeilApp *veil_bind(VeilHandle *handle,
                   const uint8_t *namespace_,
                   uintptr_t namespace_len,
                   const uint8_t *name,
                   uintptr_t name_len,
                   uint32_t endpoint_id,
                   char **err_out)
;

/**
 * Bind a well-known persistent application endpoint. Returns NULL on
 * failure (see `*err_out`).
 */

VeilApp *veil_bind_named(VeilHandle *handle,
                         const uint8_t *namespace_,
                         uintptr_t namespace_len,
                         const uint8_t *name,
                         uintptr_t name_len,
                         uint32_t endpoint_id,
                         char **err_out)
;

/**
 * Bind a stable high-entropy capability alias whose app id is independent of
 * the local sovereign node id. Returns NULL on failure.
 */

VeilApp *veil_bind_capability(VeilHandle *handle,
                              const uint8_t *namespace_,
                              uintptr_t namespace_len,
                              const uint8_t *name,
                              uintptr_t name_len,
                              uint32_t endpoint_id,
                              char **err_out)
;

/**
 * Bind a well-known persistent endpoint under this node's DEVICE id rather
 * than the sovereign identity it publishes. Returns NULL on failure.
 *
 * A NEW SYMBOL rather than a flag on `veil_bind_named`: this ABI is
 * positional, and a caller built against the old signature that reaches a new
 * library would read one argument past the end of what it passed.
 *
 * Bind this BESIDE the identity endpoint. A sibling device has no other name
 * to address — an identity is shared by every device of one person — and
 * nothing a contact holds changes.
 */

VeilApp *veil_bind_device_scoped(VeilHandle *handle,
                                 const uint8_t *namespace_,
                                 uintptr_t namespace_len,
                                 const uint8_t *name,
                                 uintptr_t name_len,
                                 uint32_t endpoint_id,
                                 char **err_out)
;

/**
 * Copy the bound `app_id` (32 bytes) into `out`.
 */
 int veil_app_get_app_id(const VeilApp *app, uint8_t *out) ;

/**
 * Return the bound endpoint id.
 */
 uint32_t veil_app_get_endpoint_id(const VeilApp *app) ;

/**
 * Close an app endpoint. Aborts any active recv loop and releases
 * resources. Safe to call on NULL.
 *
 * Same callback-quiescence contract as [`veil_close`] (audit V-01), applied
 * to the recv trampoline: the `recv_cb` slot is retired first, then the recv
 * task is aborted AND JOINED, so on return no further recv callback can fire
 * and no callee-owned `[node_id|app_id|data]` buffer is left unfreed. See
 * [`veil_close`] for why the join — not the abort — is the part that closes
 * the window, and for the reentrant-caller fallback.
 */
 void veil_app_close(VeilApp *app) ;

/**
 * Publish measured pressure to this host's own source admission only.
 * `pressured` must be 0/1; `sampled_at_unix_ms` is the original host sampling
 * time, not the time a delayed FFI worker started. Nothing is sent to peers.
 * Returns 0 if queued, 1 if unsupported, 2 if expired/stale or the local
 * reporting deadline elapsed; negative on error. Only 1 permits a legacy
 * healthy-report fallback. Queued
 * does not mean the daemon has already applied the observation.
 */

int veil_app_report_local_source_pressure(VeilApp *app,
                                          uint8_t pressured,
                                          uint64_t sampled_at_unix_ms,
                                          char **err_out)
;

/**
 * Submit a fresh observation of a stable audio reserve for a bounded
 * local lossy probe. Return 0 if queued or 1 if unsupported or expired.
 */

int veil_app_report_local_source_recovery_probe(VeilApp *app,
                                                uint64_t sampled_at_unix_ms,
                                                char **err_out)
;

/**
 * Keep current local DATA admission while pausing source growth. The current
 * measurement and original hold event are separate host timestamps. Repeated
 * observations cannot extend the original three-second hold. Never forwarded.
 * Returns 0 if queued, 1 if unsupported, 2 if expired/stale or the local
 * reporting deadline elapsed; negative on error. Only 1 permits a legacy
 * healthy-report fallback.
 */

int veil_app_hold_local_source_growth(VeilApp *app,
                                      uint64_t sampled_at_unix_ms,
                                      uint64_t hold_started_at_unix_ms,
                                      char **err_out)
;

/**
 * Send a datagram from `app` to `(dst_node_id, dst_app_id, dst_endpoint_id)`.
 */

int veil_send(VeilApp *app,
              const uint8_t *dst_node_id,
              const uint8_t *dst_app_id,
              uint32_t dst_endpoint_id,
              const uint8_t *data,
              size_t len,
              char **err_out)
;

/**
 * Submit a reliable live copy with bounded local queue and first-hop wait.
 * The application keeps delivery state and retries on missing peer receipt.
 * Only non-anonymous, ACK-free payloads up to 4096 bytes are supported.
 * The deadline is local to the sender, with the ordinary sealed wire format.
 * Each ID must address 32 readable bytes.
 */

int veil_send_bounded_reliable(VeilApp *app,
                               const uint8_t *dst_node_id,
                               const uint8_t *dst_app_id,
                               uint32_t dst_endpoint_id,
                               const uint8_t *data,
                               size_t len,
                               char **err_out)
;

/**
 * Submit an application retry, preferring an independent reliable relay
 * over an existing direct session. Uses the same limits as a bounded send.
 */

int veil_send_retry_via_relay(VeilApp *app,
                              const uint8_t *dst_node_id,
                              const uint8_t *dst_app_id,
                              uint32_t dst_endpoint_id,
                              const uint8_t *data,
                              size_t len,
                              char **err_out)
;

/**
 * Send with a process-local queue (0..4). Selector 4 isolates recoverable DATA.
 * The lane is never a relay priority.
 * `anonymous_authenticated=1` retains authenticated onion-only routing; 0 is
 * the ordinary sealed delivery path. IDs must each address 32 readable bytes.
 * Invalid lanes/flags fail before touching the app or input pointers.
 */

int veil_send_on_local_lane(VeilApp *app,
                            const uint8_t *dst_node_id,
                            const uint8_t *dst_app_id,
                            uint32_t dst_endpoint_id,
                            const uint8_t *data,
                            size_t len,
                            uint8_t local_lane,
                            uint8_t anonymous_authenticated,
                            char **err_out)
;

/**
 * Send to the OTHER DEVICES of this identity.
 *
 * `my_node_id` is our own identity address. Every device of an identity
 * answers to it, so a plain [`veil_send`] addressed there is short-circuited
 * into a local delivery that never leaves the machine — right when an app
 * addresses itself, wrong for a device sync. This says which is meant, and
 * the node seals a copy per sibling instance with ours left out.
 *
 * A named export rather than a flags argument, following the other send
 * classes here: the operation is different, not the same one qualified.
 */

int veil_send_to_my_devices(VeilApp *app,
                            const uint8_t *my_node_id,
                            const uint8_t *dst_app_id,
                            uint32_t dst_endpoint_id,
                            const uint8_t *data,
                            size_t len,
                            char **err_out)
;

/**
 * Send a loss-tolerant signaling datagram over an active direct peer session.
 * Its endpoint-local signaling queue is separate from audio, camera video,
 * screen sharing and recoverable payloads, matching relay call control.
 * The legacy REALTIME wire classifier is unchanged; no source lane is sent.
 *
 * Unlike [`veil_send`], this never performs route discovery and never falls
 * back to a relay. `VEIL_ERR` therefore means there is no usable direct
 * session (or the realtime queue rejected the frame); callers that require
 * durability must retain their ordinary/mailbox fallback.
 */

int veil_send_realtime(VeilApp *app,
                       const uint8_t *dst_node_id,
                       const uint8_t *dst_app_id,
                       uint32_t dst_endpoint_id,
                       const uint8_t *data,
                       size_t len,
                       char **err_out)
;

/**
 * Send a loss-tolerant datagram through the non-onion Delivery relay path on
 * the endpoint-local signaling queue. Unlike [`veil_send_realtime`], this does
 * not require a direct session: the daemon selects an already-active
 * overlay peer as the first relay hop. The call is fire-and-forget; callers
 * that need eventual delivery must retain their durable fallback.
 */

int veil_send_relay_realtime(VeilApp *app,
                             const uint8_t *dst_node_id,
                             const uint8_t *dst_app_id,
                             uint32_t dst_endpoint_id,
                             const uint8_t *data,
                             size_t len,
                             char **err_out)
;

/**
 * Send an AUTHENTICATED anonymous datagram from `app` to
 * `(dst_node_id, dst_app_id, dst_endpoint_id)`.
 *
 * Like [`veil_send`], but routed over the onion/rendezvous transport: no
 * relay learns the sender's network location, while the recipient
 * cryptographically verifies WHO sent it. v1: one-way; fire-and-forget
 * (`VEIL_OK` means accepted + handed to the first hop, NOT delivery-
 * confirmed); the recipient must have opted in to receiving
 * (`[anonymity].receive_anonymous`). The sender node needs a sovereign
 * identity. Large messages are fragmented up to a fixed ceiling.
 *
 * Because the return value reports only local acceptance, an asynchronous
 * send failure (no route, terminal NACK) surfaces LATER as an
 * `ANON_SEND_FAILED` event (diff-audit L7), not as an error return here.
 * There is no end-to-end ACK, so absence of that event is not proof of
 * delivery.
 */

int veil_send_anonymous_authenticated(VeilApp *app,
                                      const uint8_t *dst_node_id,
                                      const uint8_t *dst_app_id,
                                      uint32_t dst_endpoint_id,
                                      const uint8_t *data,
                                      size_t len,
                                      char **err_out)
;

/**
 * Like [`veil_send_anonymous_authenticated`], but additionally attach a
 * one-time reply block so the recipient can answer WITHOUT either side
 * publishing a public rendezvous ad (no presence leak). The reply is delivered
 * back to `(this app, reply_endpoint_id)` and surfaces to the recipient as a
 * non-zero `reply_id` in the recv callback. Pass the endpoint you receive on
 * for `reply_endpoint_id`. Same fire-and-forget semantics as the plain
 * authenticated send.
 */

int veil_send_anonymous_authenticated_with_reply(VeilApp *app,
                                                 const uint8_t *dst_node_id,
                                                 const uint8_t *dst_app_id,
                                                 uint32_t dst_endpoint_id,
                                                 uint32_t reply_endpoint_id,
                                                 const uint8_t *data,
                                                 size_t len,
                                                 char **err_out)
;

/**
 * Like [`veil_send_anonymous_authenticated_with_reply`], but the caller GIVES
 * the relay's KEM key (`dst_x25519_pk`, 32 bytes) directly — so the daemon
 * routes the source-routed onion straight to `(dst_node_id, dst_x25519_pk)`
 * with NO rendezvous-ad self-resolve (the flaky lookup that returned
 * `NoRendezvous`). Still authenticated (the relay verifies the sender). This is
 * the KEM-key-given mailbox FETCH and ACK; `dst_x25519_pk` is a PUBLIC key (the
 * relay's published KEM key). All three `dst_*` arrays are 32 bytes.
 *
 * A non-zero `reply_endpoint_id` attaches a one-time reply block delivered back
 * to `(this app, reply_endpoint_id)`. Pass **0** when the target never answers
 * (the mailbox ACK): no block is attached and no ephemeral reply circuit is
 * built for it. Endpoint 0 receives nothing, so a block addressed there could
 * not be delivered in any case.
 */

int veil_send_anonymous_authenticated_direct_with_reply(VeilApp *app,
                                                        const uint8_t *dst_node_id,
                                                        const uint8_t *dst_x25519_pk,
                                                        const uint8_t *dst_app_id,
                                                        uint32_t dst_endpoint_id,
                                                        uint32_t reply_endpoint_id,
                                                        const uint8_t *data,
                                                        size_t len,
                                                        char **err_out)
;

/**
 * Reply to a message received over the authenticated anonymous transport,
 * addressing it by the opaque `reply_id` from the recv callback. The daemon
 * routes the reply back over the original sender's rendezvous path — no public
 * ad on either side. `reply_id` is TTL-bounded daemon-side and may be replied
 * to MORE THAN ONCE until it expires (the daemon peeks the reply block, it does
 * not consume it) — deduplicate at the app layer if needed; a stale/unknown id
 * returns `VEIL_ERR` with a "reply unknown" detail. Same fire-and-forget
 * semantics as the other authenticated sends.
 */

int veil_send_reply(VeilApp *app,
                    uint64_t reply_id,
                    const uint8_t *data,
                    size_t len,
                    char **err_out)
;

/**
 * Install a recv handler that calls `cb` for every incoming datagram on this
 * app. Returns [`VEIL_OK`] once the handler is installed.
 *
 * A single persistent recv loop runs on the runtime and dispatches to the
 * currently-installed callback. Calling `set_recv_handler` again REPLACES the
 * handler while the receive channel is live (the callback is swapped
 * atomically; there is no loss of in-flight messages). An ended channel
 * rejects replacement with VEIL_ERR_CLOSED. [`veil_send`] continues
 * to work throughout via the bundle reference while the connection is live.
 *
 * `user` is an opaque pointer passed to every callback invocation. The caller
 * MUST keep EVERY `user` it ever passes to `set_recv_handler` valid until
 * [`veil_app_close`] — NOT merely until the next `set_recv_handler` call.
 * Replacing the handler swaps the slot, but a message dispatch that already
 * copied the *previous* `(cb, user)` may still be running on a runtime thread
 * when the replacing call returns; that in-flight callback dereferences the
 * old `user`. There is no signal back to the caller for when such a dispatch
 * completes, so the only safe contract is "valid until close". (This is the
 * same exposure the pre-swap design had — `abort()` was never synchronous —
 * now stated precisely.)
 */
 int veil_app_set_recv_handler(VeilApp *app, VeilRecvCb cb, void *user, char **err_out) ;

/**
 * [`veil_app_set_recv_handler`] for a [`VeilRecvCbV2`] callback, which is
 * also told the device the datagram came from. Same replace-on-every-call and
 * `user`-lifetime contract; the buffer handed to the callback has the v2
 * layout and MUST be freed as `veil_free_buf(src_node_id, 96 + len)`.
 *
 * # Safety
 * As [`veil_app_set_recv_handler`].
 */
 int veil_app_set_recv_handler_v2(VeilApp *app, VeilRecvCbV2 cb, void *user, char **err_out) ;

/**
 * The v2 callback contract with one addition: after the receive channel
 * has drained and ended, the callback is invoked once with all data
 * pointers NULL and all scalar fields zero. No buffer is allocated for
 * this terminal notification. An explicit app close retires the callback
 * before cancelling its task; it need not generate a terminal callback.
 * The v1 and v2 contracts are unchanged.
 *
 * # Safety
 * As [veil_app_set_recv_handler_v2].
 */
 int veil_app_set_recv_handler_v3(VeilApp *app, VeilRecvCbV2 cb, void *user, char **err_out) ;

/**
 * Open a reliable byte-stream to a remote endpoint.
 */

VeilStreamFfi *veil_stream_open(VeilApp *app,
                                const uint8_t *dst_node_id,
                                const uint8_t *dst_app_id,
                                uint32_t dst_endpoint_id,
                                uint32_t initial_window,
                                char **err_out)
;

/**
 * Block up to `timeout_ms` for a remote peer to open an inbound byte-stream to
 * a bound endpoint. On success returns an owned stream handle (drive it with
 * `veil_stream_read`/`veil_stream_write`/`veil_stream_close`) and writes the
 * initiator's 32-byte node_id into `out_src_node_id` (caller-allocated, 32 B)
 * plus what the node KNOWS about it into `out_provenance` (caller-allocated,
 * 1 B — one of the `VEIL_PROVENANCE_*` values; see [`VeilRecvCb`]).
 * Returns NULL on TIMEOUT with NO error written, so the caller can poll in a
 * loop; returns NULL WITH an error on a fatal condition (app closed / the
 * inbound-stream channel went away). This is the receive-side counterpart to
 * `veil_stream_open` — without it an inbound stream is stranded in the SDK.
 *
 * X/V-01: both of today's open paths authenticate the initiator, so this
 * normally reports `VEIL_PROVENANCE_SESSION_PEER` (a remote `APP_OPEN` over an
 * authenticated session) or `VEIL_PROVENANCE_LOCAL_IPC` (an opener on this
 * device). It is reported rather than assumed because "the comment said it was
 * authenticated" is precisely how the datagram path stayed spoofable: a caller
 * that gates on the initiator must read this, not `out_src_node_id` alone.
 */

VeilStreamFfi *veil_stream_accept(VeilApp *app,
                                  uint64_t timeout_ms,
                                  uint8_t *out_src_node_id,
                                  uint8_t *out_provenance,
                                  char **err_out)
;

/**
 * XChaCha20-Poly1305 AEAD seal of `plaintext` under a 32-byte `key` + 24-byte
 * `nonce` (no associated data). Writes the ciphertext+tag to a freshly
 * allocated buffer (`*out_buf`/`*out_len`); free it with `veil_free_buf`. Used
 * by the host to encrypt large file blobs stored OUTSIDE the deniable container
 * under a key derived from the unlocked container — the blob is opaque
 * ciphertext at rest. Crypto stays in audited Rust; the key never persists.
 */

int veil_seal(const uint8_t *key,
              const uint8_t *nonce,
              const uint8_t *plaintext,
              size_t plaintext_len,
              uint8_t **out_buf,
              size_t *out_len,
              char **err_out)
;

/**
 * Inverse of [`veil_seal`]: XChaCha20-Poly1305 open. Fails (VEIL_ERR) on a bad
 * key/nonce/tag. Output (plaintext) buffer freed via `veil_free_buf`.
 */

int veil_unseal(const uint8_t *key,
                const uint8_t *nonce,
                const uint8_t *ciphertext,
                size_t ciphertext_len,
                uint8_t **out_buf,
                size_t *out_len,
                char **err_out)
;

/**
 * Seal a stored file piece as XChaCha20-Poly1305 ciphertext + 16-byte tag.
 * `key` is 32 bytes, `nonce` is 24 bytes. Associated data is exactly the
 * little-endian 64-bit piece index followed by four zero bytes, matching the
 * existing xVeil on-disk format. The nonce is generated and stored by the host.
 * Free the result with `veil_free_buf`, using the returned length.
 */

int veil_blob_piece_seal(const uint8_t *key,
                         const uint8_t *nonce,
                         uint64_t index,
                         const uint8_t *plaintext,
                         size_t plaintext_len,
                         uint8_t **out_buf,
                         size_t *out_len,
                         char **err_out)
;

/**
 * Authenticate and open a blob piece using the same index and nonce as seal.
 * Returns VEIL_ERR on authentication failure, with no plaintext output.
 */

int veil_blob_piece_open(const uint8_t *key,
                         const uint8_t *nonce,
                         uint64_t index,
                         const uint8_t *ciphertext,
                         size_t ciphertext_len,
                         uint8_t **out_buf,
                         size_t *out_len,
                         char **err_out)
;

/**
 * Write `len` bytes to the stream.
 */
 int veil_stream_write(VeilStreamFfi *stream, const uint8_t *data, size_t len, char **err_out) ;

/**
 * Write bytes, reporting the cumulative locally admitted prefix after each
 * successful native write. This is not an acknowledgement by the peer.
 * The optional callback runs synchronously on the calling thread, is never
 * retained beyond this call, and must not re-enter the same stream.
 */

int veil_stream_write_progress(VeilStreamFfi *stream,
                               const uint8_t *data,
                               size_t len,
                               void (*progress)(size_t),
                               char **err_out)
;

/**
 * Read up to `cap` bytes from the stream into `buf`. Returns the
 * number of bytes read, 0 on EOF, or a negative error code.
 */
 ssize_t veil_stream_read(VeilStreamFfi *stream, uint8_t *buf, size_t cap, char **err_out) ;

/**
 * Close the stream and free its resources. Safe to call on NULL.
 */
 void veil_stream_close(VeilStreamFfi *stream) ;

/**
 * Read the daemon's relay-side X25519 public key into `out_pubkey_32`.
 * This is the seal-target for push-envelopes — apps that want to
 * register a sealed FCM/APNs token [`veil_set_push_envelope`]
 * must seal it against THIS exact key.
 *
 * Returns:
 * [`VEIL_OK`] — `out_pubkey_32` populated with 32 bytes.
 * [`VEIL_RELAY_X25519_UNAVAILABLE`] — daemon is not relay-
 * capable; pick a different relay or skip push-wake.
 * other negative codes — connection/protocol errors.
 *
 * Stable for the lifetime of the daemon process: the relay X25519 key
 * is persisted on disk (`<veil_dir>/device_anonymity_x25519_sk.bin`)
 * and survives restarts. Apps can cache the result.
 *
 * # Safety
 * `handle` must be a live `VeilHandle*` from `veil_connect`.
 * `out_pubkey_32` must point to writable storage for at least 32 bytes.
 */
 int veil_get_relay_x25519_pubkey(VeilHandle *handle, uint8_t *out_pubkey_32, char **err_out) ;

/**
 * Resolve ANOTHER node's relay X25519 KEM public key by its `node_id`, over the
 * DHT. Unlike [`veil_get_relay_x25519_pubkey`] (which returns the LOCAL node's
 * own key), this asks the daemon to fetch + verify the target's signed
 * `RelayKeyRecord` against its identity document. Lets a receiver advertise an
 * always-on third-party relay as its mailbox host knowing only its node_id.
 *
 * Returns:
 * [`VEIL_OK`] — `out_pubkey_32` populated with the verified 32-byte key.
 * [`VEIL_RELAY_X25519_UNAVAILABLE`] — unresolved (DHT miss / no record /
 *   verification failed); the node advertises no relay key.
 * other negative codes — connection/protocol errors.
 *
 * # Safety
 * `handle` must be a live `VeilHandle*` from `veil_connect`.
 * `node_id_32` must point to 32 readable bytes; `out_pubkey_32` to 32 writable.
 */

int veil_lookup_relay_x25519(VeilHandle *handle,
                             const uint8_t *node_id_32,
                             uint8_t *out_pubkey_32,
                             char **err_out)
;

/**
 * [`veil_lookup_relay_x25519`], plus the moment that key stops being the
 * relay's.
 *
 * A separate export rather than a wider one: the shorter form is already
 * compiled into shipped callers, and widening it would be a flag day on the
 * wrong side of the boundary.
 *
 * The stamp matters because the ad built from this key can be valid for
 * thirty days while the key is not. Pass it to
 * [`veil_register_rendezvous_publisher_with_expiry`] and the daemon clips the
 * ad to it, so a key resolved shortly before an expiry or a revocation is not
 * advertised for the month afterwards — which either sends deposits to
 * whoever holds the old private key, or to nobody at all (report17 V17-M1).
 *
 * `0` in `out_valid_until_unix` means the daemon did not say — an older one,
 * or a record with no window the verifier could compute.
 *
 * # Safety
 * `handle` must be a live `VeilHandle*` from `veil_connect`.
 * `node_id_32` must point to 32 readable bytes; `out_pubkey_32` to 32
 * writable; `out_valid_until_unix` to 8 writable.
 */

int veil_lookup_relay_x25519_with_expiry(VeilHandle *handle,
                                         const uint8_t *node_id_32,
                                         uint8_t *out_pubkey_32,
                                         uint64_t *out_valid_until_unix,
                                         char **err_out)
;

/**
 * Send `data` to a LOCATION-anonymous (onion) service addressed by its Ed25519
 * IDENTITY key (`service_identity_vk`, 32 bytes — a `.onion`-like handle), NOT
 * its node_id. The daemon resolves the service's unlinkable per-period blinded
 * descriptor, decrypts it (the caller knows the identity), and routes the
 * message over an onion circuit. `hop_count` is clamped to ≥ 2 by the daemon.
 *
 * `VEIL_OK` once the daemon hands the cell to the first hop (fire-and-forget —
 * NOT delivery-confirmed); `VEIL_ERR` with a detail otherwise (e.g. no
 * resolvable descriptor — the service is offline or hasn't published).
 *
 * # Safety
 * `handle` must be a live `VeilHandle*`; `service_identity_vk` and
 * `target_app_id` must each be readable for 32 bytes; `data` must be readable
 * for `len` bytes (or NULL iff `len == 0`).
 */

int veil_send_to_onion_service(VeilHandle *handle,
                               const uint8_t *service_identity_vk,
                               const uint8_t *target_app_id,
                               uint32_t target_endpoint_id,
                               uint32_t hop_count,
                               const uint8_t *data,
                               size_t len,
                               char **err_out)
;

/**
 * Like [`veil_send_to_onion_service`], but UNAUTHENTICATED: the service receives
 * `src_node_id = [0;32]` and never learns who sent the message. Combined with the
 * unlinkable descriptor, neither the relays, the rendezvous relay, nor the
 * service learn the sender's location or identity. `src_app_id` (32 bytes) rides
 * inside the sealed payload for the service's app-level routing only.
 *
 * # Safety
 * `handle` must be a live `VeilHandle*`; `service_identity_vk`, `target_app_id`,
 * and `src_app_id` must each be readable for 32 bytes; `data` must be readable
 * for `len` bytes (or NULL iff `len == 0`).
 */

int veil_send_to_onion_service_anonymous(VeilHandle *handle,
                                         const uint8_t *service_identity_vk,
                                         const uint8_t *target_app_id,
                                         uint32_t target_endpoint_id,
                                         const uint8_t *src_app_id,
                                         uint32_t hop_count,
                                         const uint8_t *data,
                                         size_t len,
                                         char **err_out)
;

/**
 * DIRECT (non-rendezvous) sender-anonymous send to a KNOWN peer addressed by its
 * `(target_node_id, target_x25519_pk)` (each 32 bytes). The source-routed onion
 * hides the sender's location from every relay; the receiver sees
 * `src_node_id = [0;32]` and never learns who sent it. For reaching a peer whose
 * transport node_id + anonymity x25519 the caller already knows — NOT a
 * location-anonymous service (use `veil_send_to_onion_service` for those).
 * `hop_count` is clamped to ≥ 1 by the daemon.
 *
 * `VEIL_OK` once handed to the first hop (fire-and-forget, NOT delivery-
 * confirmed); `VEIL_ERR` with a detail otherwise.
 *
 * # Safety
 * `handle` must be a live `VeilHandle*`; `target_node_id`, `target_x25519_pk`,
 * `target_app_id`, and `src_app_id` must each be readable for 32 bytes; `data`
 * must be readable for `len` bytes (or NULL iff `len == 0`).
 */

int veil_send_anonymous_direct(VeilHandle *handle,
                               const uint8_t *target_node_id,
                               const uint8_t *target_x25519_pk,
                               const uint8_t *target_app_id,
                               uint32_t target_endpoint_id,
                               const uint8_t *src_app_id,
                               uint32_t hop_count,
                               const uint8_t *data,
                               size_t len,
                               char **err_out)
;

/**
 * Look up candidate mailbox-relays for `receiver_id` and return each
 * verified replica's relay id, ad-expiry, and the three sealed blobs a
 * sender forwards on the put: `push_envelope`, `capability_token`, and
 * (Epic 489.10 slice 4.3.4 — the whole point of this export) the
 * `wake_hmac_envelope`.  Round-trips to the daemon via IPC; resolves
 * the receiver's `RendezvousAd` from the local DHT cache.
 *
 * `max_replicas == 0` means "all up to the daemon's cap"
 * (`MAX_RENDEZVOUS_REPLICAS = 8`; single-key publication returns ≤ 1).
 *
 * On success returns [`VEIL_OK`] (0) and writes a heap-allocated,
 * length-prefixed buffer to `*out_buf` (its length to `*out_len`).  The
 * caller OWNS that buffer and MUST free it with
 * [`veil_free_replica_buf`] (NOT `free` / `veil_free_string`).
 * An empty result (no cached ad / no replicas) still returns
 * [`VEIL_OK`] with `*out_len == 4` (just the `count = 0` header) and
 * a non-NULL `*out_buf` the caller must still free.  On error returns a
 * negative `VEIL_ERR_*`, sets `*err_out`, and leaves `*out_buf =
 * NULL` / `*out_len = 0`.
 *
 * Wire layout (all integers little-endian) — hand this to the Dart side:
 *   count: u32
 *   then `count` entries, each:
 *     relay_node_id:          [u8; 32]
 *     valid_until_unix:       u64
 *     push_envelope_len:      u16, push_envelope:      [u8; len]
 *     capability_token_len:   u16, capability_token:   [u8; len]
 *     wake_hmac_envelope_len: u16, wake_hmac_envelope: [u8; len]
 *     rendezvous_kem_algo:    u8
 *     rendezvous_kem_pk_len:  u16, rendezvous_kem_pk:  [u8; len]
 * (Per-blob length is u16; every blob is backend-capped well under
 * 64 KiB — push ≤ 512 B, cap-token / wake-HMAC / relay-KEM-pk likewise.)
 *
 * # Safety
 * `handle` MUST be a live `VeilHandle*` from `veil_connect`.
 * `receiver_id` MUST point to ≥32 readable bytes.  `out_buf` and
 * `out_len` MUST be valid, writable pointers.
 */

int veil_lookup_rendezvous_replicas(VeilHandle *handle,
                                    const uint8_t *receiver_id,
                                    uint8_t max_replicas,
                                    uint8_t **out_buf,
                                    size_t *out_len,
                                    char **err_out)
;

/**
 * Free a replica buffer returned by
 * [`veil_lookup_rendezvous_replicas`].  `ptr` / `len` MUST be the
 * exact `*out_buf` / `*out_len` pair that call produced — passing any
 * other pointer, or a mismatched length, is undefined behaviour.  Safe
 * to call on `ptr == NULL` (no-op).
 *
 * # Safety
 * `ptr` MUST be either NULL or a pointer previously returned by
 * `veil_lookup_rendezvous_replicas` that has NOT already been freed,
 * and `len` MUST equal the length that call wrote.
 */
 void veil_free_replica_buf(uint8_t *ptr, size_t len) ;

/**
 * Free a callback buffer handed to a recv- or event-handler callback.
 * `ptr` MUST be the base pointer the callback received — for recv that is the
 * `src_node_id` pointer (layout `[node_id(32) | app_id(32) | data]`); for
 * events it is the `payload` pointer. `len` MUST be the total buffer length.
 * Safe to call on `ptr == NULL` (no-op).
 *
 * The host must call this exactly once per callback invocation that received a
 * non-NULL pointer, after copying the bytes it needs.
 *
 * # Safety
 * `ptr` MUST be NULL or the exact base pointer a recv/event callback received
 * and has NOT already freed, and `len` MUST equal that buffer's total length.
 */
 void veil_free_buf(uint8_t *ptr, size_t len) ;

/**
 * Read the daemon's own `node_id` (32 bytes) into `out`. Returns
 * [`VEIL_OK`] or a negative error code. Round-trips to the daemon
 * via the IPC `GetNodeIdentity` request — call once at app startup
 * and cache; the value never changes for the lifetime of the daemon
 * process.
 *
 * Useful for displaying the user's identity in UI ("you are: 0xABC…")
 * without scraping `VEIL_LOCAL_NODE_ID` env or shelling out to
 * `veil-cli node show`.
 */
 int veil_get_node_id(VeilHandle *handle, uint8_t *out_node_id_32, char **err_out) ;

/**
 * Snapshot the daemon's current mobile/battery state into `out`.
 * Returns [`VEIL_OK`] or a negative error code. Round-trips to the
 * daemon via IPC `GetMobileStatus`; cheap (~1 ms) so apps can call
 * this every few seconds for live UI updates.
 */
 int veil_get_mobile_status(VeilHandle *handle, VeilMobileStatus *out, char **err_out) ;

/**
 * Decode a bootstrap-invite URI and register the peer for outbound dial
 *. Forwards the URI bytes to the daemon, which decodes
 * them through the standard plain / encrypted / signed-invite paths.
 *
 * `uri` is `(ptr, len)` UTF-8 (no NUL terminator). `password` and
 * `expected_issuer_pk` may be NULL (for plain URIs / unsigned) — pass a NULL
 * pointer (length ignored) — or `(ptr, len)` UTF-8.
 *
 * On success / `VEIL_JOIN_ALREADY_REGISTERED`, `out_node_id_32` is
 * populated with the decoded peer's node_id. On any error status it is
 * zero-filled. `out_status` always carries the wire-byte status code
 * (one of `VEIL_JOIN_*`). Returns [`VEIL_OK`] iff the IPC
 * round-trip itself succeeded; the actual decode/verify outcome lives
 * in `out_status`.
 *
 * Because the outcome is in `out_status`, this call returns `VEIL_OK`
 * for *every* completed round-trip — including failure statuses
 * (`VEIL_JOIN_PASSWORD_WRONG`, …) and successes that carry an
 * informational note. In all of those cases `*err_out` is set to the
 * detail string for `out_status`, so `*err_out` may be non-NULL even
 * on `VEIL_OK`. Callers MUST free `*err_out` with `veil_free_string`
 * whenever it is non-NULL — see the crate-level "Error model".
 */

int veil_join_bootstrap_uri(VeilHandle *handle,
                            const uint8_t *uri,
                            uintptr_t uri_len,
                            const uint8_t *password,
                            uintptr_t password_len,
                            const uint8_t *expected_issuer_pk,
                            uintptr_t expected_issuer_pk_len,
                            uint8_t *out_node_id_32,
                            uint8_t *out_status,
                            char **err_out)
;

/**
 * Query the daemon's P-Net/session status for a peer (P2P direct-session
 * epic). `out_admitted` = 1 iff the node currently holds a live, handshaked
 * direct session to `peer_node_id_32` — the same authoritative gate
 * `veil_media_open_direct_channel` enforces, exposed so the host can (a) poll
 * for a just-dialed direct session to come up and (b) decide p2p-vs-relay
 * BEFORE committing a call route. `out_has_cert` = 1 iff a MembershipCert was
 * verified for that peer at handshake (P-Net deployments; 0 in public mode).
 *
 * Bounded at 2 s (covers a busy shared-client mutex — same rationale as the
 * media-open probe); a timeout returns `VEIL_ERR` with `err_out` set.
 *
 * # Safety
 * `handle` must be a live connect handle; `peer_node_id_32` must point to 32
 * readable bytes; `out_admitted`/`out_has_cert` must be writable; `err_out`
 * (if non-null) must be a writable `*mut c_char` slot.
 */

int veil_peer_pnet_status(VeilHandle *handle,
                          const uint8_t *peer_node_id_32,
                          uint8_t *out_admitted,
                          uint8_t *out_has_cert,
                          char **err_out)
;

/**
 * Snapshot the daemon's current listener URIs (real-P2P epic, Stage B).
 * After a server-reflexive NAT probe the daemon rewrites wildcard listener
 * hosts (`0.0.0.0`) to the observed external IP, so the host can mine this
 * list for its own external `ip:port` candidates when minting
 * direct-endpoint URIs. Output is a newline-joined UTF-8 string in a
 * caller-owned heap allocation returned through `out_uris` — caller MUST
 * free it via [`veil_free_string`]. An empty list yields an empty string.
 *
 * Bounded at 2 s (same rationale as the pnet-status probe); a timeout
 * returns `VEIL_ERR` with `err_out` set.
 *
 * # Safety
 * `handle` must be a live connect handle; `out_uris` must be a writable
 * `*mut c_char` slot; `err_out` (if non-null) must be a writable
 * `*mut c_char` slot.
 */
 int veil_listen_transports(VeilHandle *handle, char **out_uris, char **err_out) ;

/**
 * Run one explicit, bounded UDP hole-punch attempt toward a registered
 * peer (real-P2P epic, Stage B: punch in the call path). The daemon
 * drives reflector mapping discovery + coordinator signaling +
 * token-authenticated simultaneous punch + same-socket QUIC promotion +
 * normal session registration under one 5-second budget
 * (`HOLE_PUNCH_ATTEMPT_BUDGET_MS`); on `VEIL_HOLE_PUNCH_CONNECTED` the
 * direct session is registered and `veil_peer_pnet_status` flips
 * `admitted` the standard way. Repeat calls are idempotent; concurrent
 * calls for the same peer join the in-flight attempt daemon-side.
 *
 * Returns [`VEIL_OK`] iff the IPC round-trip itself succeeded; the
 * structured outcome lives in `out_status` (one of `VEIL_HOLE_PUNCH_*`).
 * Bounded at 10 s total (8 s client RPC budget + shared-client mutex
 * slack); a timeout returns `VEIL_ERR` with `err_out` set. The RPC
 * holds this handle's shared client mutex for the attempt's duration —
 * callers should use a handle whose mutex is not on a latency-critical
 * path (xVeil calls it from the endpoint-service client, sequenced
 * before its admitted-polls).
 *
 * # Safety
 * `handle` must be a live connect handle; `peer_node_id_32` must point
 * to 32 readable bytes; `out_status` must be writable; `err_out` (if
 * non-null) must be a writable `*mut c_char` slot.
 */

int veil_attempt_p2p_hole_punch(VeilHandle *handle,
                                const uint8_t *peer_node_id_32,
                                uint8_t *out_status,
                                char **err_out)
;

/**
 * Build a bootstrap-invite URI from the daemon's own identity and
 * listen-address config (Epic 489.7 generator side, "share my invite"
 * flow).  Output goes to a caller-owned heap-allocated UTF-8 string
 * the FFI returns through `out_uri` — caller MUST free it via
 * [`veil_free_string`] after consuming.
 *
 * `password` may be `NULL` (plain `veil:bootstrap?…` URI) — pass a NULL
 * pointer (length ignored) — or `(ptr, len)` UTF-8 (encrypted `veil:pair?…`
 * envelope). Empty / whitespace-only passwords are rejected with status
 * `VEIL_CREATE_INVITE_BAD_PASSWORD` so callers can re-prompt rather
 * than emitting an envelope encrypted under a trivial key.
 *
 * On non-OK status, `out_uri` is set to NULL and `err_out` (if non-NULL)
 * carries a human-readable detail message.
 *
 * Returns [`VEIL_OK`] iff the IPC round-trip itself succeeded; the
 * actual outcome lives in `out_status` (one of `VEIL_CREATE_INVITE_*`).
 *
 * # Safety
 * `handle` must be a live `VeilHandle*` from `veil_connect`.
 * `out_status` must be writable.  `out_uri` must be writable; on
 * success it receives a pointer to a malloc'd NUL-terminated UTF-8
 * string — caller frees with [`veil_free_string`].
 */

int veil_create_bootstrap_invite(VeilHandle *handle,
                                 const uint8_t *password,
                                 uintptr_t password_len,
                                 uint8_t *out_status,
                                 char **out_uri,
                                 char **err_out)
;

/**
 * Snapshot the daemon's currently-active peer sessions. Calls `cb`
 * once per peer, passing `user` through unchanged. Returns
 * [`VEIL_OK`] on success or a negative error code.
 *
 * The list is bounded at 256 entries server-side — apps with thousands
 * of active sessions on a relay should treat the result as a snapshot
 * (not exhaustive).
 */
 int veil_peers_list(VeilHandle *handle, VeilPeerCb cb, void *user, char **err_out) ;

/**
 * Tell the daemon what background-mode tier the app is currently in.
 * Daemon scales keepalive cadence (and, in a future revision, suspends
 * route probes on `LowPower`) so sessions survive OS-level Doze / iOS
 * background-task suspension.
 *
 * `mode` must be one of `VEIL_BG_FOREGROUND`, `VEIL_BG_ACTIVE`
 * `VEIL_BG_LOWPOWER`. Returns [`VEIL_OK`] or a negative error.
 */
 int veil_set_background_mode(VeilHandle *handle, int mode, char **err_out) ;

/**
 * Tell the daemon that the local network attachment changed. Triggers
 * an eager gateway-reconnect attempt so the app doesn't have to wait
 * for the keepalive timeout to detect that warm sessions are doomed.
 * Returns after the daemon's inline dispatch barrier, so a temporary handle
 * can be closed immediately. This does not wait for remote peer recovery.
 *
 * `kind` must be one of `VEIL_NET_*`. `mtu_hint = 0` means "use
 * default" (advisory only).
 */
 int veil_notify_network_changed(VeilHandle *handle, int kind, uint16_t mtu_hint, char **err_out) ;

/**
 * Register a sealed FCM/APNs push-token envelope on a rendezvous-publisher
 * entry.
 *
 * `rendezvous_node_id` (32 bytes) and `auth_cookie` (16 bytes) must match an
 * entry the daemon has already registered via
 * `register_rendezvous_publisher_with_push`. `envelope` carries opaque
 * sealed bytes (use `veil_anonymity::push_envelope::seal_push_envelope`
 * client-side BEFORE calling this — daemon never sees raw token).
 * `envelope_len = 0` clears the registration.
 *
 * Returns one of:
 * * [`VEIL_PUSH_OK`] — envelope set / cleared successfully.
 * * [`VEIL_PUSH_NO_RENDEZVOUS`] — no matching entry registered (caller
 *   should call register_rendezvous_publisher_with_push first OR ignore
 *   if the daemon isn't running rendezvous).
 * * [`VEIL_PUSH_TOO_LARGE`] — envelope exceeds 512 B cap.
 * * [`VEIL_ERR`] / [`VEIL_ERR_INVALID_ARG`] / [`VEIL_ERR_REENTRANT`]
 *   per the standard FFI error model.
 *
 * # Safety
 *
 * `rendezvous_node_id` MUST point to an exactly 32-byte buffer. `auth_cookie`
 * to exactly 16. `envelope` to a buffer of length `envelope_len`. All
 * pointers may be NULL only when their corresponding length is 0. Caller
 * retains ownership of all input buffers; the function copies the envelope
 * internally (returning before write completes to the daemon's state).
 */

int veil_set_push_envelope(VeilHandle *handle,
                           const uint8_t *rendezvous_node_id,
                           const uint8_t *auth_cookie,
                           const uint8_t *envelope,
                           size_t envelope_len,
                           char **err_out)
;

/**
 * SHA-256 of `data` (`len` bytes) written to the caller-owned 32-byte
 * buffer `out32`.  Stateless — does not need a `VeilHandle`.  Exposed for
 * the app's content-manifest hashing: Dart's pure `package:crypto` digest
 * runs at ~35 MB/s on a phone, so hashing a large file before its offer
 * dominated the send latency; the native digest is ~30-50x faster.
 * Returns [`VEIL_OK`] or [`VEIL_ERR_INVALID_ARG`].
 *
 * # Safety
 *
 * `data` must point to `len` readable bytes (or be NULL only when `len`
 * is 0).  `out32` MUST point to at least 32 writable bytes.
 */
 int veil_sha256(const uint8_t *data, size_t len, uint8_t *out32) ;

/**
 * Seal a raw FCM/APNs token to the push-relay identified by a 32-byte
 * X25519 public key.  Stateless — does not need an `VeilHandle`.
 * The relay pubkey is typically obtained from `veil_get_node_id` of
 * the relay daemon (which surfaces it as
 * [`veil_get_relay_x25519_pubkey`]), then transferred OOB to the
 * sender (typically baked into the app via a build-time constant
 * per push-relay deployment).
 *
 * Output goes to caller-owned buffer `out_buf` of length `out_buf_cap`.
 * On success `*out_len` receives the actual sealed length (always
 * `token_len + VEIL_PUSH_ENVELOPE_OVERHEAD`).  Returns
 * [`VEIL_OK`] / [`VEIL_PUSH_TOO_LARGE`] / [`VEIL_ERR_INVALID_ARG`]
 * / [`VEIL_ERR`].
 *
 * # Safety
 *
 * `token` must point to `token_len` readable bytes (or NULL if 0).
 * `relay_pk_32` MUST point to exactly 32 readable bytes.  `out_buf`
 * MUST be writable for at least `out_buf_cap` bytes.  `out_len` MUST
 * be a writable pointer.
 */

int veil_seal_push_envelope(const uint8_t *token,
                            size_t token_len,
                            const uint8_t *relay_pk_32,
                            uint8_t *out_buf,
                            size_t out_buf_cap,
                            size_t *out_len,
                            char **err_out)
;

/**
 * Upload a sealed wake-HMAC envelope to the daemon's rendezvous-publisher
 * entry matched by `(rendezvous_node_id, auth_cookie)` (Epic 489.10
 * slice 4.3.4 — analog to [`veil_set_push_envelope`]).
 *
 * Empty `envelope` (`envelope_len == 0`) clears the registration —
 * the receiver falls back to the legacy rate-limited wake path.  Use
 * when toggling HMAC authentication on/off.
 *
 * Returns:
 * * [`VEIL_PUSH_OK`] — envelope set / cleared successfully.
 * * [`VEIL_PUSH_NO_RENDEZVOUS`] — no matching publisher entry
 *   (caller should `register_rendezvous_publisher` first).
 * * [`VEIL_PUSH_TOO_LARGE`] — `envelope_len` exceeds
 *   `MAX_WAKE_HMAC_ENVELOPE_BYTES`.
 * * Other negative codes — connection / protocol errors.
 *
 * # Safety
 *
 * `handle` MUST be a live `VeilHandle*`.  `rendezvous_node_id`
 * MUST point to 32 readable bytes.  `auth_cookie` MUST point to 16
 * readable bytes.  `envelope` MUST point to `envelope_len` readable
 * bytes (or NULL if 0).
 */

int veil_set_wake_hmac_envelope(VeilHandle *handle,
                                const uint8_t *rendezvous_node_id,
                                const uint8_t *auth_cookie,
                                const uint8_t *envelope,
                                size_t envelope_len,
                                char **err_out)
;

/**
 * Fill `out_key_32` with a fresh 32-byte wake-HMAC key from the OS CSPRNG.
 *
 * Receivers generate one key per identity rotation epoch and persist it
 * platform-side (iOS Keychain / Android Keystore — sibling slice).
 * The key is sealed to the chosen push-relay via [`veil_seal_push_envelope`]
 * — same envelope shape as a push token — and embedded in the receiver's
 * rendezvous ad as `wake_hmac_envelope` (slice 4.3.2 wire bump).
 *
 * # Safety
 *
 * `out_key_32` MUST point to exactly 32 writable bytes.
 */
 int veil_generate_wake_hmac_key(uint8_t *out_key_32, char **err_out) ;

/**
 * Verify a wake-up payload delivered via OS push (FCM / APNs body).
 * Receiver's plugin calls this inside `handleWakeup` BEFORE doing any
 * expensive veil work (daemon reconnect, mailbox drain).
 *
 * Returns one of [`VEIL_WAKE_VERDICT_*`] codes via `out_verdict`:
 *
 * * `VALID` — payload matches; proceed to drain.
 * * `TAMPERED` — HMAC mismatch.  Silent no-op; no observable network
 *   reaction (defeats presence oracle).
 * * `EXPIRED` — `ts` outside ±5-min freshness window.  Silent no-op;
 *   distinguish from tampering so operators can track clock-skew
 *   rate separately.
 * * `MALFORMED` — `payload_len != 72`.  Silent no-op; logs locally.
 *
 * On any [`VEIL_OK`] return the verdict byte is meaningful (≤ 3).
 * Other return codes indicate input-validation errors.
 *
 * # Safety
 *
 * `key_32` and `receiver_id_32` MUST each point to exactly 32 readable
 * bytes.  `payload` MUST point to `payload_len` readable bytes (or
 * NULL if 0).  `out_verdict` MUST be a writable pointer.
 */

int veil_verify_wake_hmac(const uint8_t *key_32,
                          const uint8_t *payload,
                          size_t payload_len,
                          const uint8_t *receiver_id_32,
                          uint64_t now_secs,
                          int *out_verdict,
                          char **err_out)
;

/**
 * Install a push-event handler on this veil connection
 *. The handler runs on a private tokio task and is
 * torn down when the handle is closed or `set_event_handler` is
 * called again. Returns [`VEIL_OK`] iff a fresh handler was
 * installed; [`VEIL_ERR_INVALID_ARG`] if `handle` is NULL.
 *
 * Single-subscriber semantics — calling this twice replaces the
 * previous handler (the prior task is aborted). Pass NULL `user`
 * if the C side does not need the opaque pointer; otherwise the
 * caller must keep `user` valid until the handler is replaced or
 * the handle is closed.
 *
 * Threading note: the callback fires on a tokio worker thread.
 * Hosts that marshal to a single-threaded UI loop (Flutter
 * dart:ffi, Swift, Kotlin) should wrap their callback in a
 * listener-style trampoline that wakes the UI isolate/queue.
 */
 int veil_set_event_handler(VeilHandle *handle, VeilEventCb cb, void *user, char **err_out) ;

/**
 * Generate a FRESH master identity phrase: a new random 32-byte master seed
 * encoded as the 24-word English mnemonic (veil master-phrase checksum). The
 * seed material lives only inside this call and zeroizes on drop — the
 * returned phrase is its ONLY representation. Flow: show it to the user for
 * the paper backup, confirm, then create the identity DETERMINISTICALLY via
 * `veil_restore_identity_from_phrase_zeroize` with this same phrase, so a
 * fresh onboarding and a later disaster-recovery restore agree on node_id.
 *
 * On success writes a NUL-terminated UTF-8 phrase into `*phrase_out`; the
 * caller MUST free it with `veil_free_string`, and should zero the buffer
 * first (the Dart wrapper copies into an immutable String and scrubs the
 * native bytes — same posture as the validate/restore zeroize variants).
 */
 int veil_generate_master_phrase(char **phrase_out, char **err_out) ;

/**
 * Validate a BIP-39 master phrase, zeroizing the caller's buffer on consume.
 *
 * Returns `VEIL_OK` iff the phrase is exactly 24 words from the English BIP-39
 * wordlist AND the checksum verifies. The `(phrase, phrase_len)` buffer is
 * overwritten with `0` before returning, on every path. UI uses this for live
 * feedback as the user types.
 *
 * Reads the phrase, runs the same validation, and unconditionally
 * overwrites the buffer bytes with `0` before returning — regardless
 * of success or failure. Caller MUST guarantee `phrase` points to a
 * writable, NUL-terminated UTF-8 buffer (typical: malloc'd from C, or
 * `String.toNativeUtf8` in Dart).
 */
 int veil_validate_bip39_phrase_zeroize(uint8_t *phrase, uintptr_t phrase_len, char **err_out) ;

/**
 * Restore an identity from a BIP-39 phrase, generating this device's key.
 *
 * The original entry point, unchanged, for a host with no node identity of its
 * own to offer. Every host that has already mined a node has one — see
 * `veil_restore_identity_from_phrase_zeroize_with_node_key`.
 *
 * # Safety
 * As the with-node-key form, minus the TOML argument.
 */

int veil_restore_identity_from_phrase_zeroize(uint8_t *phrase,
                                              uintptr_t phrase_len,
                                              const uint8_t *veil_dir,
                                              uintptr_t veil_dir_len,
                                              const uint8_t *instance_label,
                                              uintptr_t instance_label_len,
                                              char **err_out)
;

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Restore an identity and name THE HOST'S OWN NODE KEY as this device's
 * subkey, taken from `identity_toml` — the config the node boots on.
 *
 * A restore otherwise mints a fresh random device key, which on a host that
 * has already mined a node identity leaves TWO keys for one device: the node
 * signs and handshakes with one, the identity document vouches for the other.
 * Every signature the device makes then fails its own author binding, and does
 * so in silence — the message is stored, filtered out of every read and
 * skipped by every send, with nothing saying why. Measured on a two-device
 * stand as a device whose own posts were invisible on the device that wrote
 * them.
 *
 * Naming the node's key collapses the two, so "this device" stops meaning two
 * different things. Nothing about the identity changes: the node_id is still
 * BLAKE3(master_pk) and the master still signs the subkey — only WHICH subkey.
 *
 * `identity_toml` carries the node's private key and is NOT zeroized here: the
 * caller owns those bytes and holds them for the life of the node anyway.
 * `phrase` is zeroized exactly as in the other entry point.
 *
 * # Safety
 * `phrase` must be writable for `phrase_len`; `veil_dir`, `instance_label` and
 * `identity_toml` readable for their lengths; `err_out` a writable slot.
 * Provision this device under a HYBRID sovereign identity, taking the master
 * from the identity's encrypted credential.
 *
 * The identity this writes is named by the WHOLE master — `node_id` is
 * BLAKE3 over `ed25519 ‖ falcon512`, 929 bytes — so it is a different
 * identity from the one the same phrase produces on its own. That is the
 * point: the Ed25519 half is reproducible from the phrase and the Falcon half
 * is not, so an identity rooted in both cannot be restored from the words
 * alone, and the credential is what restores it.
 *
 * The credential goes in, not the key. `credential` is the stored XVSB or
 * XVRC blob and `secret` the phrase or recovery code that opens it; the
 * master is assembled inside and never crosses back. `secret` is a writable
 * buffer, wiped on every return path, exactly like `phrase` elsewhere.
 *
 * `identity_toml` is THE KEY THIS DEVICE ALREADY RUNS ON — the same reason
 * `veil_restore_identity_from_phrase_zeroize_with_node_key` takes it. Without
 * it the provisioning mints a second device key and names that one, while the
 * node goes on signing with its own, and every signature fails its own author
 * binding in silence.
 *
 * # Safety
 * `credential` readable for `credential_len`; `secret` writable for
 * `secret_len`; `veil_dir`, `instance_label` and `identity_toml` readable for
 * their lengths; `err_out` a writable slot.
 */

int veil_provision_hybrid_identity_from_credential_zeroize(const uint8_t *credential,
                                                           uintptr_t credential_len,
                                                           uint8_t *secret,
                                                           uintptr_t secret_len,
                                                           const uint8_t *veil_dir,
                                                           uintptr_t veil_dir_len,
                                                           const uint8_t *instance_label,
                                                           uintptr_t instance_label_len,
                                                           const uint8_t *identity_toml,
                                                           uintptr_t identity_toml_len,
                                                           char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Provision this device under the identity a RECOVERY CERTIFICATE names.
 *
 * The half that made a certificate a keepsake rather than a recovery medium.
 * An XVRC is re-wrapped under its own high-entropy code precisely so the
 * exported file is not openable by the words — and every provisioning path
 * opened credentials with the PHRASE, so a device that stored a certificate
 * booted DEGENERATE: no sovereign document, and the identity's address gone
 * while the certificate sat right there. Measured against the real library on
 * 2026-09-12: `ensureSovereignIdentity` returned null for exactly the blob
 * the app writes when someone recovers.
 *
 * It works because the certificate carries the WHOLE master. What it does not
 * carry is the BIP-39 seed behind the Ed25519 half — `derive_master_sk_ed25519`
 * is one-way — so this restores the identity exactly, same `node_id`, and
 * cannot write a `master.enc`. [`MasterRecovery`] is where that distinction
 * lives.
 *
 * `identity_toml` names the key THIS device signs with, exactly as the
 * phrase-taking sibling uses it: the device key is the host's, the identity is
 * the certificate's.
 *
 * `code` is the certificate's own recovery code, SECRET, and wiped in place
 * before return on every path. It is not a phrase and is never decoded as one.
 *
 * # Safety
 * `certificate` readable for its length; `code` writable for `code_len` and
 * wiped on every path; `veil_dir`, `instance_label` and `identity_toml`
 * readable for their lengths; `err_out` a writable slot.
 */

int veil_provision_identity_from_certificate_zeroize(const uint8_t *certificate,
                                                     uintptr_t certificate_len,
                                                     uint8_t *code,
                                                     uintptr_t code_len,
                                                     const uint8_t *veil_dir,
                                                     uintptr_t veil_dir_len,
                                                     const uint8_t *instance_label,
                                                     uintptr_t instance_label_len,
                                                     const uint8_t *identity_toml,
                                                     uintptr_t identity_toml_len,
                                                     char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)

int veil_restore_identity_from_phrase_zeroize_with_node_key(uint8_t *phrase,
                                                            uintptr_t phrase_len,
                                                            const uint8_t *veil_dir,
                                                            uintptr_t veil_dir_len,
                                                            const uint8_t *instance_label,
                                                            uintptr_t instance_label_len,
                                                            const uint8_t *identity_toml,
                                                            uintptr_t identity_toml_len,
                                                            char **err_out)
;
#endif

/**
 * Admit a device to the identity whose `identity_document.bin` is in
 * `veil_dir`, appending its key under the master derived from `phrase` and
 * rewriting the document in place.
 *
 * This is what lets one identity hold several devices, and the alternative is
 * not "one document each". `node_id` is BLAKE3(master_pk), so two devices
 * restored from one phrase publish two single-key documents under the SAME id;
 * the later publisher displaces the earlier, and the displaced device stays
 * online believing it is reachable.
 *
 * `device_pubkey` may be NULL, and for an embedding application that is the
 * usual call: it means "this device's own key", read from
 * `device_identity_sk.bin` in `veil_dir`, so the caller never handles key
 * material at all. The flow it serves is a merge — a device restored from the
 * phrase receives the other device's document, drops it into `veil_dir`, and
 * calls this to add itself. The previous signer's secret is on the other
 * machine, so the document is re-signed by the newly delegated key and
 * `sig_key_idx` moves to it; every subkey is master-signed, so a verifier
 * accepts either.
 *
 * `phrase` is a SECRET, passed as a writable `(*mut u8, len)` buffer that is
 * overwritten with `0` before return on EVERY path. Returns `VEIL_OK` on
 * success; on failure sets `*err_out` and returns `VEIL_ERR`. Refuses, rather
 * than guesses, when the phrase belongs to a different identity than the
 * document does.
 */

int veil_delegate_device_from_phrase_zeroize(uint8_t *phrase,
                                             uintptr_t phrase_len,
                                             const uint8_t *veil_dir,
                                             uintptr_t veil_dir_len,
                                             const uint8_t *device_pubkey,
                                             uintptr_t device_pubkey_len,
                                             char **err_out)
;

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Move a device's delegation window forward, re-signed by the master.
 *
 * What a device needs when it comes back from a week offline, and it is not
 * a re-enrolment: the device keeps its key, its `device_id` and its address,
 * and only the window and the master's certificate over it move. Nothing
 * else on the device changes, and no other device has to be present.
 *
 * Which master signs follows the same rule the boot uses to decide which
 * identity a phrase names: a `credential` means the hybrid master, and it is
 * opened here with `secret`; without one the master is the Ed25519 key
 * `secret` derives as a phrase. Passing a credential that does not belong to
 * this document is refused rather than guessed.
 *
 * `device_pubkey` may be NULL, and for an application that is the usual call:
 * it means this device's own key, read from `device_identity_sk.bin`, so the
 * caller never handles key material.
 *
 * Refuses a device the document does not name (renewal never admits one), a
 * revoked device, and a window that does not move forward.
 *
 * # Safety
 * `credential` readable for `credential_len` or NULL; `secret` writable for
 * `secret_len` and wiped on every path; `veil_dir` readable for its length;
 * `device_pubkey` readable for its length or NULL; `err_out` a writable slot.
 */

int veil_reissue_device_delegation_zeroize(const uint8_t *credential,
                                           uintptr_t credential_len,
                                           uint8_t *secret,
                                           uintptr_t secret_len,
                                           const uint8_t *veil_dir,
                                           uintptr_t veil_dir_len,
                                           const uint8_t *device_pubkey,
                                           uintptr_t device_pubkey_len,
                                           char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Renew the local device using signed time from explicitly configured
 * publication witnesses. This call performs network I/O and belongs on a
 * worker thread. Failure leaves the existing document untouched.
 *
 * The JSON contains a 32-byte hex `scope` and exactly three `witnesses`,
 * each with a socket `address` and 32-byte hex `public_key`.
 *
 * # Safety
 * `credential` readable for its length or NULL; `secret` writable for
 * its length and wiped on every path; `veil_dir` and `configuration`
 * readable for their lengths; `err_out` a writable error slot.
 */

int veil_reissue_device_delegation_at_publication_time_zeroize(const uint8_t *credential,
                                                               uintptr_t credential_len,
                                                               uint8_t *secret,
                                                               uintptr_t secret_len,
                                                               const uint8_t *veil_dir,
                                                               uintptr_t veil_dir_len,
                                                               const uint8_t *configuration,
                                                               uintptr_t configuration_len,
                                                               char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Issue a new device delegation using explicitly pinned publication witnesses.
 * `credential` may be an XVSB bundle, an XVRC recovery certificate, or NULL
 * for a classic phrase. Run on a worker thread. A failed quorum leaves the
 * destination untouched.
 *
 * # Safety
 * `credential` readable for its length or NULL; `secret` writable for its
 * length and wiped on every path; the other inputs readable for their lengths;
 * `err_out` a writable error slot.
 */

int veil_provision_identity_at_publication_time_zeroize(const uint8_t *credential,
                                                        uintptr_t credential_len,
                                                        uint8_t *secret,
                                                        uintptr_t secret_len,
                                                        const uint8_t *veil_dir,
                                                        uintptr_t veil_dir_len,
                                                        const uint8_t *instance_label,
                                                        uintptr_t instance_label_len,
                                                        const uint8_t *identity_toml,
                                                        uintptr_t identity_toml_len,
                                                        const uint8_t *configuration,
                                                        uintptr_t configuration_len,
                                                        char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Resolve the unkeyed production publication routes on a host worker.
 * Flags are explicit consent for Nostr (1) and Mainline (2), zero is offline.
 * Returns JSON with no private material. Free with veil_free_string.
 * A null result means invalid input or local failure, never use a fallback clock.
 *
 * # Safety
 * All three input slices must remain readable for this call. The caller must
 * wipe the identity and PSK buffers after return.
 */

char *veil_discover_publication_routes(const uint8_t *identity_toml,
                                       uintptr_t identity_toml_len,
                                       const uint8_t *configuration,
                                       uintptr_t configuration_len,
                                       const uint8_t *psk,
                                       uintptr_t psk_len,
                                       uint32_t flags)
;
#endif

/**
 * Admit a device into this identity's document under the master — hybrid or
 * classic.
 *
 * The call an application should make. Everything
 * `veil_delegate_device_from_phrase_zeroize` documents holds here; the one
 * difference is WHICH master signs the new subkey's certificate, and it
 * follows the credential exactly as renewal and the boot decide it. The
 * phrase-only sibling stays for a classic identity and forwards here with no
 * credential, so the two can no longer disagree.
 *
 * `credential` may be NULL (a classic identity, `secret` is the phrase) or a
 * sovereign bundle / `XVRC` recovery certificate, which `secret` opens.
 *
 * `device_pubkey` may be NULL, and for an embedding application that is the
 * usual call: it means "this device's own key", read from
 * `device_identity_sk.bin` in `veil_dir`.
 *
 * `secret` is SECRET — a writable `(*mut u8, len)` buffer, overwritten with
 * `0` before return on EVERY path.
 *
 * # Safety
 * `credential` readable for `credential_len` or NULL; `secret` writable for
 * `secret_len` and wiped on every path; `veil_dir` readable for its length;
 * `device_pubkey` readable for its length or NULL; `err_out` a writable slot.
 */

int veil_delegate_device_zeroize(const uint8_t *credential,
                                 uintptr_t credential_len,
                                 uint8_t *secret,
                                 uintptr_t secret_len,
                                 const uint8_t *veil_dir,
                                 uintptr_t veil_dir_len,
                                 const uint8_t *device_pubkey,
                                 uintptr_t device_pubkey_len,
                                 char **err_out)
;

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Certify a device key using the pinned publication witnesses.
 * Run on a worker thread. Failure to obtain a quorum leaves the document intact.
 *
 * # Safety
 * In addition to the requirements of [`veil_delegate_device_zeroize`],
 * `configuration` must be readable for `configuration_len` bytes.
 */

int veil_delegate_device_at_publication_time_zeroize(const uint8_t *credential,
                                                     uintptr_t credential_len,
                                                     uint8_t *secret,
                                                     uintptr_t secret_len,
                                                     const uint8_t *veil_dir,
                                                     uintptr_t veil_dir_len,
                                                     const uint8_t *device_pubkey,
                                                     uintptr_t device_pubkey_len,
                                                     const uint8_t *configuration,
                                                     uintptr_t configuration_len,
                                                     char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * When THIS device's delegation runs out, in Unix seconds.
 *
 * The one question a host needs to answer both of its own: whether to renew
 * now, and whether to warn. Asked here rather than parsed in the host because
 * the document's layout is veil's, and a second reader of a wire format is a
 * second thing to keep in step — the drift would be silent and the symptom
 * would be a device that went quiet.
 *
 * Writes `0` when this device is not named by the document at all, which is
 * not an error: a node with no sovereign identity has no delegation to
 * expire.
 *
 * # Safety
 * `veil_dir` readable for its length; `out_valid_until_unix` a writable
 * `u64` slot; `err_out` a writable slot.
 */

int veil_device_delegation_valid_until(const uint8_t *veil_dir,
                                       uintptr_t veil_dir_len,
                                       uint64_t *out_valid_until_unix,
                                       char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Admit a device using the master secret an application already holds: the
 * `[identity]` keypair of its own node config.
 *
 * The sibling that takes a phrase is for an operator with a paper backup. An
 * application has no phrase — it is consumed at setup and never stored — and
 * asking for it again at the moment a second device is linked, possibly days
 * later, means there is nothing to prompt from. What it does have is the node
 * config, and for a phrase-provisioned identity that config's private key IS
 * the master secret: `veil_config_init_from_phrase_zeroize` writes
 * `derive_master_sk_ed25519(master_seed)` into it. So the same authority is
 * already in the caller's hands, in a different shape.
 *
 * `config_toml` is a SECRET — it carries that key — and is wiped in place
 * before return on every path. `device_pubkey` may be NULL, meaning this
 * device's own key from `device_identity_sk.bin` in `veil_dir`. Returns
 * `VEIL_OK`, or sets `*err_out` and returns `VEIL_ERR`.
 *
 * Behind `node-embedded`: reading a node config needs `veil-cfg`, which is
 * pulled in by that feature. The callers that have a node config are exactly
 * the hosts that embed a node.
 */

int veil_delegate_device_from_config_zeroize(uint8_t *config_toml,
                                             uintptr_t config_toml_len,
                                             const uint8_t *veil_dir,
                                             uintptr_t veil_dir_len,
                                             const uint8_t *device_pubkey,
                                             uintptr_t device_pubkey_len,
                                             char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Merge an identity document received from another device of this identity
 * into `veil_dir`, using the master secret in this node's own config.
 *
 * ONE call for both directions, because they are not symmetric and getting
 * only one of them right leaves the other device exactly where it started.
 * The device that merges first receives a document naming only the other and
 * appends itself. The device that merges second receives one that already
 * names it — nothing to append. Either way this records
 * `device_sig_key_idx.bin`: `sig_key_idx` inside the document names whichever
 * subkey signed it, so a device that stores such a document without recording
 * its OWN index signs with a key it does not have, the loader rejects the
 * mismatch, and the node comes up with no identity at all.
 *
 * Refuses — writing nothing — a document that does not decode, does not
 * verify, or belongs to a different identity.
 *
 * `config_toml` is a SECRET and is wiped in place before return on every
 * path. On success writes the resulting subkey index to `*key_idx_out` when
 * that pointer is non-NULL. Behind `node-embedded`, like its sibling.
 */

int veil_adopt_identity_document_from_config_zeroize(uint8_t *config_toml,
                                                     uintptr_t config_toml_len,
                                                     const uint8_t *veil_dir,
                                                     uintptr_t veil_dir_len,
                                                     const uint8_t *document,
                                                     uintptr_t document_len,
                                                     uint16_t *key_idx_out,
                                                     char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Adopt a document that already names THIS device, authorising with nothing
 * but the device's own key out of its node config.
 *
 * The third entry point, for the one caller the other two fail: a freshly
 * linked device. Its config is not the master (`from_config` demands that),
 * and the phrase left with the ceremony (`from_master` needs those 32
 * bytes). What it does hold is its own device key — and the incoming
 * document carries a master-signed cert for exactly that key, so the
 * master's authority arrives INSIDE the document. Verify it, find our key
 * in it, store it. A document that does not name us is refused, which is
 * what keeps this from being an accept-anything hole.
 *
 * `config_toml` is SECRET (carries the device private key) and is wiped in
 * place before return, success or failure.
 */

int veil_adopt_identity_document_named_zeroize(uint8_t *config_toml,
                                               uintptr_t config_toml_len,
                                               const uint8_t *veil_dir,
                                               uintptr_t veil_dir_len,
                                               const uint8_t *document,
                                               uintptr_t document_len,
                                               uint16_t *key_idx_out,
                                               char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Adopt a signed identity document using pinned publication witnesses.
 * With `allow_append`, try the supplied classic master (or the config key)
 * before trying the named-device path with the config key. One witness
 * interval covers both attempts. Call on a worker thread.
 *
 * # Safety
 * `config_toml` is NULL or writable for its length, `master_sk` is NULL or
 * writable for 32 bytes. Both are wiped before returning. Other input
 * pointers must be readable for their lengths, `err_out` a writable slot.
 */

int veil_adopt_identity_document_at_publication_time_zeroize(uint8_t *config_toml,
                                                             uintptr_t config_toml_len,
                                                             uint8_t *master_sk,
                                                             uint8_t allow_append,
                                                             const uint8_t *veil_dir,
                                                             uintptr_t veil_dir_len,
                                                             const uint8_t *document,
                                                             uintptr_t document_len,
                                                             const uint8_t *configuration,
                                                             uintptr_t configuration_len,
                                                             char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Revoke a device's key from the identity document, with the master derived
 * from `phrase`. The cryptographic half of device revocation: the group
 * membership half already exists, but the document kept VOUCHING for the
 * revoked key until its cert aged out. Removes the key, adds a
 * master-signed tombstone the document merge can never resurrect, and
 * re-signs with this device's own key.
 *
 * `phrase` is SECRET and wiped in place before return. `device_id` is the
 * 32-byte device address (BLAKE3 of its pubkey). Writes 1 to `changed_out`
 * when the document changed, 0 when the device was already tombstoned.
 */

int veil_revoke_identity_device_from_phrase_zeroize(uint8_t *phrase,
                                                    uintptr_t phrase_len,
                                                    const uint8_t *veil_dir,
                                                    uintptr_t veil_dir_len,
                                                    const uint8_t *device_id,
                                                    uint8_t *changed_out,
                                                    char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Tombstone a device in this identity's document under the master — hybrid or
 * classic.
 *
 * The call an application should make, and the twin of
 * [`veil_delegate_device_zeroize`]: everything
 * `veil_revoke_identity_device_from_phrase_zeroize` documents holds, and the
 * master that signs the tombstone follows the credential rather than being
 * assumed to be a phrase. Revoking a stolen device is the operation an
 * identity can least afford to refuse, and on a hybrid identity it did.
 *
 * `credential` may be NULL (a classic identity, `secret` is the phrase) or a
 * sovereign bundle / `XVRC` recovery certificate, which `secret` opens.
 * `device_id` is the 32-byte device address (BLAKE3 of its pubkey). Writes 1
 * to `changed_out` when the document changed, 0 when the device was already
 * tombstoned.
 *
 * # Safety
 * `credential` readable for `credential_len` or NULL; `secret` writable for
 * `secret_len` and wiped on every path; `veil_dir` readable for its length;
 * `device_id` readable for 32 bytes; `changed_out` a writable byte or NULL;
 * `err_out` a writable slot.
 */

int veil_revoke_identity_device_zeroize(const uint8_t *credential,
                                        uintptr_t credential_len,
                                        uint8_t *secret,
                                        uintptr_t secret_len,
                                        const uint8_t *veil_dir,
                                        uintptr_t veil_dir_len,
                                        const uint8_t *device_id,
                                        uint8_t *changed_out,
                                        char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Retire a device key using the pinned publication witnesses.
 * Run on a worker thread. Failure to obtain a quorum leaves the document intact.
 *
 * # Safety
 * In addition to the requirements of [`veil_revoke_identity_device_zeroize`],
 * `configuration` must be readable for `configuration_len` bytes.
 */

int veil_revoke_identity_device_at_publication_time_zeroize(const uint8_t *credential,
                                                            uintptr_t credential_len,
                                                            uint8_t *secret,
                                                            uintptr_t secret_len,
                                                            const uint8_t *veil_dir,
                                                            uintptr_t veil_dir_len,
                                                            const uint8_t *device_id,
                                                            uint8_t *changed_out,
                                                            const uint8_t *configuration,
                                                            uintptr_t configuration_len,
                                                            char **err_out)
;
#endif

/**
 * Derive the master signing key from a BIP-39 phrase, writing 32 bytes to
 * `out_master_sk`. No mining, no disk, no config.
 *
 * An application that gives each device a transport key of its own can no
 * longer treat its node config as the master — the config becomes a device
 * key — but it still needs the master to admit further devices, at a moment
 * (days later, from a Devices screen) when the phrase is long gone. So it
 * keeps THIS instead: the same 32 bytes the config used to carry, in the same
 * container, at the same exposure as before.
 *
 * A SECRET both ways: `phrase` is wiped in place on every path, and the caller
 * owns what lands in `out_master_sk`.
 */

int veil_master_signing_key_from_phrase_zeroize(uint8_t *phrase,
                                                uintptr_t phrase_len,
                                                uint8_t *out_master_sk,
                                                char **err_out)
;

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Merge a document received from another device, authorising with the master
 * key directly rather than with a node config.
 *
 * The sibling that reads the master out of a config works only while the
 * config IS the master. Once a device has a transport key of its own — the
 * change that stops two devices restored from one phrase being one node — the
 * config is a device key and cannot authorise anything.
 *
 * `master_sk` is 32 SECRET bytes and is wiped in place before return.
 * `document` may name this device already (adopt) or not (delegate); both are
 * handled, and this device's own subkey index is recorded either way.
 */

int veil_adopt_identity_document_from_master_zeroize(uint8_t *master_sk,
                                                     const uint8_t *veil_dir,
                                                     uintptr_t veil_dir_len,
                                                     const uint8_t *document,
                                                     uintptr_t document_len,
                                                     uint16_t *key_idx_out,
                                                     char **err_out)
;
#endif

/**
 * The identity address a signed document names — `BLAKE3(master_pubkey)`,
 * written to `out_node_id` (32 bytes).
 *
 * This is the address an identity RECEIVES under, and it is not always the
 * address its node speaks under. A host whose config keypair IS the master —
 * every identity in the field today — sees the same 32 bytes both ways. A host
 * whose device has a transport key of its own does not, and it has to publish
 * its rendezvous ad and poll its mailbox under THIS one, or it waits at an
 * address nobody sends to while looking perfectly reachable.
 *
 * Decodes and verifies nothing beyond the encoding: the caller is reading its
 * OWN stored document, which it wrote itself.
 */

int veil_identity_document_node_id(const uint8_t *document,
                                   uintptr_t document_len,
                                   uint8_t *out_node_id,
                                   char **err_out)
;

/**
 * The MASTER a signed document is named by — its algorithm and its public key.
 *
 * The invite a person hands out carries a KEY, and whoever redeems it computes
 * `BLAKE3(key)` to get the address. That arithmetic only works if the key is
 * the one the identity is named by. For a classic identity it always was: the
 * master IS the 32-byte Ed25519 key the node config holds. For a HYBRID
 * identity the master is 929 bytes and the app had no way to reach it at boot
 * — so the invite carried the Ed25519 half (or, for a created identity with no
 * master config at all, the DEVICE's own key), and a contact addressed
 * somewhere the identity does not listen. Measured on one identity:
 * contacts sent to e794a118…, the mailbox was registered at d7a78850…
 *
 * Reading it from the DOCUMENT rather than re-deriving it: the document is
 * what the network was told, so it is what an invite must agree with. Handed
 * out here rather than parsed in the host — the layout is veil's, and a second
 * reader of a wire format is a second thing to keep in step.
 *
 * Writes the algorithm byte to `out_algo` and up to `out_cap` key bytes to
 * `out_pubkey`, with the true length in `out_len`. A `out_cap` too small is an
 * error and writes nothing, so a caller cannot mistake a truncated key for a
 * short one.
 *
 * # Safety
 * `document` readable for its length; `out_algo` a writable byte; `out_pubkey`
 * writable for `out_cap`; `out_len` a writable `usize`; `err_out` a writable
 * slot.
 */

int veil_identity_document_master(const uint8_t *document,
                                  uintptr_t document_len,
                                  uint8_t *out_algo,
                                  uint8_t *out_pubkey,
                                  uintptr_t out_cap,
                                  uintptr_t *out_len,
                                  char **err_out)
;

/**
 * Restore identity AND write an encrypted master-seed backup
 * ([`veil_restore_identity_from_phrase_zeroize`] + passphrase-protected
 * `master.enc` file in `veil_dir`).
 *
 * Both `phrase` AND `password` buffers are zeroed in place before this
 * function returns (on every code path — success, validation error,
 * I/O error, or panic).  Caller still owns the allocations and frees
 * them after this call.
 *
 * `password` may be NULL — equivalent to calling
 * [`veil_restore_identity_from_phrase_zeroize`] without the encrypted-
 * master file.  This is provided as a convenience so consumer Flutter
 * apps can branch on "user-supplied passphrase or not" without
 * switching FFI symbols.
 *
 * The Argon2id parameters are the spec-production default (64 MiB,
 * t=3, p=4).  Test code wanting cheaper KDF must use the lower-level
 * `veil_identity::sovereign_flow::restore_identity` directly with
 * `argon2_params_override`.
 *
 * # Safety
 * `phrase` and (if non-NULL) `password` must each point to a writable buffer
 * of at least the given length.  `veil_dir` and `instance_label` are read-only
 * `(*const u8, len)` UTF-8.  `err_out` must be writable; on non-OK returns it
 * receives a pointer to a malloc'd UTF-8 string — caller frees with
 * [`veil_free_string`].
 */

int veil_restore_identity_from_phrase_zeroize_with_password(uint8_t *phrase,
                                                            uintptr_t phrase_len,
                                                            const uint8_t *veil_dir,
                                                            uintptr_t veil_dir_len,
                                                            const uint8_t *instance_label,
                                                            uintptr_t instance_label_len,
                                                            uint8_t *password,
                                                            uintptr_t password_len,
                                                            char **err_out)
;

/**
 * Open `relative` beneath `root`, following no symlink on the way.
 *
 * `root` is opened by name — it is the anchor the caller already trusts and
 * re-validates, and a root that is itself a symlink is an ordinary
 * configuration. Everything below it is walked by descriptor.
 *
 * Returns null and writes `*err_out` on any refusal. Writes the file's size
 * to `*out_len` on success, read from the DESCRIPTOR, so it describes the
 * object this call is returning rather than whatever the name means later.
 *
 * # Safety
 * `root` and `relative` must be NUL-terminated C strings; `out_len` and
 * `err_out` must be writable or null. The returned handle is freed with
 * [`veil_fs_close`].
 */

VeilFsFile *veil_fs_open_beneath(const char *root,
                                 const char *relative,
                                 uint64_t *out_len,
                                 char **err_out)
;

/**
 * Create `relative` beneath `root` for writing, following no symlink and
 * refusing a name that already exists.
 *
 * The write side of the same gap. Folder sync checks that a mirrored path is
 * inside its root and then opens it — and `File.open` follows a link, so a
 * component turned into a symlink between the check and the open sent the
 * download outside the mirrored tree, truncating whatever it aimed at. The
 * scratch file has the same shape and documents the same remainder: it wants
 * `O_NOFOLLOW` with `O_EXCL`, which `dart:io` does not expose.
 *
 * `O_EXCL` is not an optimisation here. Without it a name an attacker
 * pre-created is opened and truncated; with it the create fails and the caller
 * picks another name, which is what the random scratch name was already for.
 *
 * # Safety
 * Same contract as [`veil_fs_open_beneath`].
 */
 VeilFsFile *veil_fs_create_beneath(const char *root, const char *relative, char **err_out) ;

/**
 * Write `len` bytes at `offset` through an open handle. Returns the number
 * written, or -1 with `*err_out` set.
 *
 * # Safety
 * `handle` must come from [`veil_fs_create_beneath`]; `buf` must be readable
 * for `len` bytes.
 */

intptr_t veil_fs_write(VeilFsFile *handle,
                       uint64_t offset,
                       const uint8_t *buf,
                       size_t len,
                       char **err_out)
;

/**
 * Ask the operating system to put what was written on the DISK. Returns true,
 * or false with `*err_out` set.
 *
 * `veil_fs_write` is a positional write: it reaches the kernel, and the kernel
 * decides when it reaches the platter. That distinction is the whole of this
 * function. A downloader writes a scratch file, flushes it and renames it over
 * the real name — and without a barrier between the writes and the rename, a
 * power loss can leave the new NAME pointing at a file whose contents were
 * never written, which is the one outcome the rename dance exists to prevent.
 *
 * The Dart sink this replaced called `RandomAccessFile.flush`, which does the
 * same thing; when the writes moved to descriptors the barrier was quietly
 * dropped and the flush became a no-op that still looked like one
 * (report24 XV24-04).
 *
 * # Safety
 * `handle` must come from [`veil_fs_create_beneath`] or
 * [`veil_fs_open_beneath`] and not have been closed.
 */
 bool veil_fs_sync(VeilFsFile *handle, char **err_out) ;

/**
 * Read up to `len` bytes at `offset` from an open handle. Returns the number
 * read, or -1 with `*err_out` set.
 *
 * Positional, so concurrent reads on one handle cannot move each other's
 * cursor — the host serves ranges out of order.
 *
 * # Safety
 * `handle` must come from [`veil_fs_open_beneath`] and not have been closed;
 * `buf` must be writable for `len` bytes.
 */

intptr_t veil_fs_read(VeilFsFile *handle,
                      uint64_t offset,
                      uint8_t *buf,
                      size_t len,
                      char **err_out)
;

/**
 * Close a handle from [`veil_fs_open_beneath`]. Null is a no-op.
 *
 * # Safety
 * `handle` must not be used again.
 */
 void veil_fs_close(VeilFsFile *handle) ;

/**
 * Acquire an exclusive folder admission, or return NULL with `*err_out` set.
 * Acquisition never waits for another owner: a busy owner returns the exact
 * diagnostic `folder publication is busy`. Other failures are final refusals.
 * Release with `veil_fs_folder_close`, including on host exceptions.
 *
 * # Safety
 * `root` must be a live NUL-terminated UTF-8 string. `err_out` must be writable
 * or NULL. The handle must not be closed concurrently with any operation.
 */
 VeilFsFolder *veil_fs_folder_open(const char *root, char **err_out) ;

/**
 * Exclusively create a `.xveil-<32 lowercase hex>.incoming` file beneath the
 * admitted root, creating missing parent directories without following links.
 * Returns a file handle for veil_fs_write/sync/close, or NULL with an error.
 * Flush and close that file before publishing. Keep the folder admission
 * across the local write/publication; do not hold it across network waits.
 * This never creates or replaces a user target directly.
 *
 * # Safety
 * `folder` must be an unclosed folder handle; `incoming` is live NUL-terminated
 * UTF-8. `err_out` is writable or NULL. Do not close folder concurrently.
 */

VeilFsFile *veil_fs_folder_create_incoming(VeilFsFolder *folder,
                                           const char *incoming,
                                           char **err_out)
;

/**
 * Open a protocol `.previous`, `.incoming` or `.intent` through the admitted
 * root without following links. NULL with no error means absent. Otherwise
 * returns a read descriptor for veil_fs_read/close and its size/mtime.
 * The file descriptor outlives the folder admission: release the admission
 * before showing a user chooser. Never treat intent contents as an open path.
 *
 * # Safety
 * folder/relative must be live; both outputs non-NULL and writable; err_out
 * writable or NULL. Do not close the folder concurrently.
 */

VeilFsFile *veil_fs_folder_open_saved(VeilFsFolder *folder,
                                      const char *relative,
                                      uint64_t *size_out,
                                      int64_t *modified_ms_out,
                                      char **err_out)
;

/**
 * Check saved-copy size and full-resolution mtime on the descriptor, not by
 * pathname and not rounded to the display timestamp. Returns 1 unchanged,
 * 0 changed, -1 error. Ordinary file handles have no saved-copy witness.
 * This detects normal concurrent writes, not deliberately restored timestamps.
 *
 * # Safety
 * handle must be live from open_saved and not closed concurrently; err_out
 * writable or NULL. A closed handle is invalid, even if its pointer is non-NULL.
 */
 int32_t veil_fs_saved_unchanged(VeilFsFile *handle, char **err_out) ;

/**
 * Explicitly discard a confirmed saved copy. `saved` is the still-live
 * descriptor returned by open_saved; replacements/changes are refused.
 * `quarantine` must name a fresh protocol incoming sibling. Pending/corrupt
 * journals and orphan previous files require recovery rather than deletion.
 * Returns 1 removed, 0 changed, -1 refused. A refused/interrupted operation
 * can leave its captured copy at quarantine, available for list/export.
 *
 * # Safety
 * Both handles must be live, paths valid C strings, err_out writable or NULL.
 * Do not close or mutate either handle concurrently with this operation.
 */

int32_t veil_fs_folder_discard_saved(VeilFsFolder *folder,
                                     const char *relative,
                                     VeilFsFile *saved,
                                     const char *quarantine,
                                     char **err_out)
;

/**
 * Check that a host pathname still names the admitted root. A false result
 * must refuse the host's scan, rather than interpret a moved folder as empty.
 * This check does not turn a host scan into an atomic filesystem snapshot.
 *
 * # Safety
 * `folder` must be a live unclosed handle from `veil_fs_folder_open`; `root`
 * must be NUL-terminated UTF-8; `err_out` must be writable or NULL.
 */
 bool veil_fs_folder_matches_root(VeilFsFolder *folder, const char *root, char **err_out) ;

/**
 * Recover one discovered relative `.intent` before ordinary enumeration.
 * Returns 1 if it was unsettled and recovered, 0 if already settled, -1 on a
 * refusal. A refusal must stop the scan; it never means "there are no files".
 * Keeps newer occupied names and all recovery copies. Never falls back to an
 * ordinary rename. The root admission remains held after this call returns.
 *
 * # Safety
 * `folder` must be an unclosed admitted handle; `relative_intent` must be a
 * live NUL-terminated UTF-8 string. `err_out` must be writable or NULL.
 */
 int32_t veil_fs_folder_recover(VeilFsFolder *folder, const char *relative_intent, char **err_out) ;

/**
 * Install a prepared `.xveil-<32 lowercase hex>.incoming` sibling, preserving
 * the displaced version and an intent for process-interruption recovery.
 * Returns 1 on publication (writing the incoming version's stamp to outputs),
 * 0 when the local version changed, -1 on error. With `expected_present=false`
 * the size/mtime inputs are ignored and an occupied destination wins its name.
 * A stamp is size plus Unix-epoch milliseconds, not an immutable snapshot.
 * Previous copies are retained for explicit user review/cleanup.
 *
 * # Safety
 * `folder` must remain live; paths must be NUL-terminated UTF-8. Both output
 * pointers must be writable and non-NULL. `err_out` is writable or NULL.
 */

int32_t veil_fs_folder_publish(VeilFsFolder *folder,
                               const char *target,
                               const char *incoming,
                               bool expected_present,
                               uint64_t expected_size,
                               int64_t expected_modified_ms,
                               uint64_t *size_out,
                               int64_t *modified_ms_out,
                               char **err_out)
;

/**
 * Release a folder admission. NULL is harmless. No outstanding operation may
 * still reference the handle.
 *
 * # Safety
 * A non-NULL handle must be caller-owned, unclosed and returned by
 * `veil_fs_folder_open`. It must never be closed twice.
 */
 void veil_fs_folder_close(VeilFsFolder *folder) ;

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Sign `message` with the Ed25519 identity in `identity_toml` (the config the
 * host stores in its deniable container). Writes the 64-byte signature to
 * `out_sig_64` and the 32-byte public key to `out_pubkey_32` (so the verifier
 * can bind it to the author's node_id). Returns 0 on success, -1 on error with
 * `*err_out` set (free with `veil_free_string`).
 *
 * # Safety
 * `identity_toml_ptr`/`msg_ptr` must point to their respective readable byte
 * lengths; `out_sig_64` must be writable for 64 bytes and `out_pubkey_32` for
 * 32; `err_out` (if non-null) must be a writable `*mut c_char` slot.
 */

int veil_identity_sign(const uint8_t *identity_toml_ptr,
                       size_t identity_toml_len,
                       const uint8_t *msg_ptr,
                       size_t msg_len,
                       uint8_t *out_sig_64,
                       uint8_t *out_pubkey_32,
                       char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Verify a message-authorship signature. Checks BOTH that `pubkey_32` really
 * belongs to `node_id_32` (`node_id = BLAKE3(pubkey)` — so a forged pubkey for
 * a claimed author is rejected) AND that `sig_64` is a valid Ed25519 signature
 * over `message` by that key.
 *
 * Returns 0 (`VERIFY_VALID`) if authentic, 1 (`VERIFY_INVALID`) if the node_id
 * binding or the signature fails, -1 on a bad argument (null pointer).
 *
 * # Safety
 * `node_id_32`/`pubkey_32` must be readable for 32 bytes, `sig_64` for 64, and
 * `msg_ptr` for `msg_len` bytes.
 */

int veil_identity_verify(const uint8_t *node_id_32,
                         const uint8_t *pubkey_32,
                         const uint8_t *msg_ptr,
                         size_t msg_len,
                         const uint8_t *sig_64)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Does the identity document in `doc` authorise `pubkey_32` to speak for
 * `node_id_32`?
 *
 * The question a device's signature raises and `veil_identity_verify` cannot
 * answer. That one binds a key to an author by hash — `node_id = BLAKE3(key)` —
 * which is exactly right when the author signs with their own key and exactly
 * wrong for an identity with several devices: the author is the IDENTITY, the
 * key is the DEVICE's, and the two hashes differ by construction. A device
 * therefore rejected its own messages, and every peer rejected them too.
 *
 * The identity document is what closes that gap: the master signs each device
 * subkey, so a subkey speaks for the identity without the master being present
 * anywhere near the message. Answering here rather than handing the document
 * out keeps every check on this side of the boundary — the master binding, the
 * validity window, the per-device certificate — where they are already audited
 * and cannot be half-applied by a caller.
 *
 * Returns 0 when the document verifies, names `node_id_32`, and lists
 * `pubkey_32` among its identity keys; 1 when any of those is false — which
 * includes a REVOKED subkey, because a document that no longer lists a key no
 * longer speaks for it; -1 on a bad argument.
 *
 * # Safety
 * `doc_ptr` must be readable for `doc_len` bytes; `node_id_32` and
 * `pubkey_32` for 32 bytes each.
 */

int veil_identity_document_authorizes(const uint8_t *doc_ptr,
                                      size_t doc_len,
                                      const uint8_t *node_id_32,
                                      const uint8_t *pubkey_32)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Local time used for portable certificate checks, in Unix seconds.
 */
 uint64_t veil_local_certificate_unix(void) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Read the calendar bounds of this device's locally held, signed document.
 * This is diagnostic metadata only, never an authorization verdict. It
 * intersects the document, its signer and the named physical device, using
 * the existing protocol lower-bound tolerance. All live operations must
 * still perform the ordinary time-checked verification.
 *
 * Returns 0 on a verified local window, -1 if the document or bindings
 * cannot be read. Outputs are Unix seconds.
 *
 * # Safety
 * The document and both 32-byte inputs must be readable; both output
 * pointers must be writable u64 slots.
 */

int veil_local_delegation_calendar_window(const uint8_t *doc_ptr,
                                          size_t doc_len,
                                          const uint8_t *node_id_32,
                                          const uint8_t *pubkey_32,
                                          uint64_t *out_not_before,
                                          uint64_t *out_valid_until)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Verify the signed identity and device binding, and report the interval
 * in which the document vouches for historical authorship by this key.
 * The caller must intersect the result with authenticated current time.
 *
 * # Safety
 * Same pointer requirements as [`veil_local_delegation_calendar_window`].
 */

int veil_identity_authorship_window(const uint8_t *doc_ptr,
                                    size_t doc_len,
                                    const uint8_t *node_id_32,
                                    const uint8_t *pubkey_32,
                                    uint64_t *out_not_before,
                                    uint64_t *out_valid_until)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Does the current, verified document of `node_id_32` explicitly revoke
 * `device_id_32`? Returns 1 for a tombstone, 0 otherwise, and -1 for invalid
 * arguments or a document that cannot be verified for this identity.
 *
 * Absence of a tombstone is NOT authorization. In particular, this does not
 * admit an unknown device or replace delegation/session proof checks.
 *
 * # Safety
 * `doc_ptr` must be readable for `doc_len` bytes; both id pointers for 32.
 */

int veil_identity_document_device_revoked(const uint8_t *doc_ptr,
                                          size_t doc_len,
                                          const uint8_t *node_id_32,
                                          const uint8_t *device_id_32)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Verify a permanent tombstone in the identity's locally held document.
 * A positive result can only deny the named device; it grants no access.
 *
 * # Safety
 * Same pointer requirements as [`veil_identity_document_device_revoked`].
 */

int veil_local_identity_document_device_revoked(const uint8_t *doc_ptr,
                                                size_t doc_len,
                                                const uint8_t *node_id_32,
                                                const uint8_t *device_id_32)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Did this document authorise `pubkey_32` for something written at
 * `at_unix_secs`?
 *
 * The receive-time answer to the question [`veil_identity_document_authorizes`]
 * cannot ask. That one checks that the key is LISTED and deliberately ignores
 * its window, because requiring a key to be valid today would reject history
 * that was legitimate when it was written — and the cost of that tolerance is
 * that a device secret keeps its authorship authority forever, long after the
 * delegation that granted it lapsed (report27 V02).
 *
 * The two halves are asked at different times on purpose:
 *
 *   * the DOCUMENT is verified at `now`. It is the identity's current
 *     statement about itself — master binding, its own freshness window, every
 *     certificate — and a document re-issued last week cannot be verified "as
 *     of" last year: `issued_at` bounds it from below.
 *   * the KEY's own window is checked at `at_unix_secs`. That is the question
 *     actually being asked — could this key act THEN — and it survives
 *     renewal, because a renewal moves `valid_until` and leaves `valid_from`
 *     where it was.
 *
 * Revocation still applies at `now`, and still wins: a document that no longer
 * lists a key does not authorise it, whenever the row was written.
 *
 * Returns 0 when it authorises, 1 when it does not, -1 on a bad argument.
 * `at_unix_secs` of 0 means "no receive time recorded" and falls back to the
 * listed-only answer, so a caller with nothing better is no worse off than
 * before.
 *
 * # Safety
 * `doc_ptr` must be readable for `doc_len` bytes; `node_id_32` and `pubkey_32`
 * for 32 bytes each.
 */

int veil_identity_document_authorized_at(const uint8_t *doc_ptr,
                                         size_t doc_len,
                                         const uint8_t *node_id_32,
                                         const uint8_t *pubkey_32,
                                         uint64_t at_unix_secs)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * The node id a nickname must be mined and claimed under: the IDENTITY's,
 * not this device's.
 *
 * The proof-of-work is bound to the owner id (`blake3(name ‖ owner ‖ seed)`),
 * so mining under the wrong one produces seeds that prove nothing for the
 * record that gets published. On a device whose own key is the identity's
 * master the two ids are equal and this is a no-op; on every other device
 * they differ, and that difference is the whole reason a name outlives a
 * device.
 *
 * `node_node_id` is the running node's own id (what the host already knows);
 * the identity's id is written to `out_owner_node_id`.
 *
 * # Safety
 * `node_node_id` must point to 32 readable bytes, `out_owner_node_id` to 32
 * writable bytes; `err_out` (if non-null) a writable `*mut c_char` slot.
 */

int veil_nickname_owner_node_id(const uint8_t *node_node_id,
                                uint8_t *out_owner_node_id,
                                char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Sign an already-mined seed set with the IDENTITY's master key and publish
 * the nickname record to the DHT (store-local + K-closest fan-out;
 * auto-renewal rides the periodic republish). `seeds` is a concatenation of
 * 32-byte seeds from `veil_nickname_mine`. On VEIL_OK writes the published
 * record's cumulative weight to `*out_weight`.
 *
 * `signer` is an open sovereign signer (see
 * `veil_sovereign_signer_open_bundle_zeroize` and friends) holding the
 * identity's MASTER key. The name belongs to the identity, so the master is
 * what signs; a device subkey cannot, on any device. Pass NULL only for an
 * identity whose master IS this node's own key — the node then signs with
 * it, and says so plainly if it turns out not to hold one.
 *
 * No secret crosses this call: the signer stays a handle, and the claim asks
 * it for one signature.
 *
 * Errors (VEIL_ERR, reason in `*err_out` — free with `veil_free_string`):
 * invalid name/seed set, weight under the per-length floor, no embedded node
 * for this identity, a signer that is closed or belongs to a DIFFERENT
 * identity, no signer on a device that does not hold the master, or the name
 * is owned by a heavier foreign record (the message carries the weight to
 * beat).
 *
 * # Safety
 * `owner_node_id` must point to 32 readable bytes; `name` to `name_len`
 * readable bytes; `seeds` to `seeds_len` readable bytes (multiple of 32, may
 * be NULL iff `seeds_len == 0` — though an empty set never clears the
 * floor); `signer` must be a live handle from one of the
 * `veil_sovereign_signer_open_*` calls or NULL; `out_weight` must be a
 * writable `u64` slot; `err_out` (if non-null) a writable `*mut c_char` slot.
 */

int veil_nickname_claim(const uint8_t *owner_node_id,
                        const uint8_t *name,
                        size_t name_len,
                        const uint8_t *seeds,
                        size_t seeds_len,
                        uint64_t timeout_ms,
                        VeilSovereignSigner *signer,
                        uint64_t *out_weight,
                        char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Resolve the current owner of a nickname via the embedded node running as
 * `self_node_id`. Verifies every replica (owner binding + signature +
 * recomputed cumulative PoW + length floor) and picks the record that
 * displaces all others.
 *
 * Returns VEIL_OK with `*out_owner` (32 bytes), `*out_weight` and
 * `*out_issued_at` filled when an owner exists; [`NICKNAME_FREE`] (=1) when
 * the name has no valid owner record (available); negative on error
 * (`*err_out` set — free with `veil_free_string`).
 *
 * # Safety
 * `self_node_id` must point to 32 readable bytes; `name` to `name_len`
 * readable bytes; `out_owner` must be writable for 32 bytes; `out_weight` /
 * `out_issued_at` writable `u64` slots; `err_out` (if non-null) a writable
 * `*mut c_char` slot.
 */

int veil_nickname_resolve(const uint8_t *self_node_id,
                          const uint8_t *name,
                          size_t name_len,
                          uint64_t timeout_ms,
                          uint8_t *out_owner,
                          uint64_t *out_weight,
                          uint64_t *out_issued_at,
                          char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Restore a previous snapshot from the same profile before applying config.
 * Returns false on invalid input, stale handles or an already active search.
 *
 * # Safety
 * `data` must be readable for `len` bytes.
 */
 bool veil_node_restore_mainline_contacts(const VeilNode *node, const uint8_t *data, size_t len) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Return the node's Mainline snapshot for encrypted storage, or NULL if empty.
 * Free the returned string with veil_free_string.
 */
 char *veil_node_mainline_contacts(const VeilNode *node) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Provision a fresh node identity IN-PROCESS — generate an Ed25519 keypair and
 * mine its proof-of-work nonce — and return a ready-to-use config (TOML)
 * carrying that identity, WITHOUT writing anything to disk. The host stores the
 * returned bytes inside its own (deniable) container, so nothing
 * identity-bearing (private key, node_id) ever touches the filesystem. This is
 * the in-process replacement for `veil-cli config init` on mobile / sandboxed
 * hosts.
 *
 * `difficulty` is the PoW difficulty in leading zero bits; pass `0` for the
 * canonical default. Mining runs synchronously on the calling thread (it can
 * take a while), so call this off the host's UI thread.
 *
 * Returns a newly allocated C string (free it with `veil_free_string`) on
 * success, or NULL with `*err_out` set on failure.
 *
 * # Safety
 * `err_out` (if non-null) must be a writable `*mut c_char` slot.
 */
 char *veil_config_init(uint32_t difficulty, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Mine a fresh canonical identity for a temporary relay without occupying
 * every host core. The first parameter limits worker threads, not difficulty.
 *
 * # Safety
 * `err_out` must be null or writable. Release the result via veil_free_string.
 */
 char *veil_config_init_volunteer(uint32_t threads, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Like `veil_config_init`, but the Ed25519 identity is DERIVED FROM A MASTER
 * PHRASE instead of random (onboarding-phrase epic P2): phrase → master seed
 * (checksum verified) → the SAME HKDF the sovereign restore uses
 * (`veil_crypto::identity::derive_master_sk_ed25519`) → keypair; only the
 * anti-sybil nonce is searched. `node_id` depends only on the public key, so
 * the identity is deterministic in the phrase — a later disaster-recovery
 * restore lands on the SAME node_id — while the nonce is simply re-mined.
 *
 * The caller's `(phrase, phrase_len)` buffer is overwritten with `0` before
 * returning on EVERY path (same contract as the validate/restore zeroize
 * variants); the decoded seed and derived secret zeroize on drop. Returns
 * the rendered config TOML (free with `veil_free_string`), or NULL with
 * `err_out` set. `difficulty` 0 = canonical.
 */

char *veil_config_init_from_phrase_zeroize(uint8_t *phrase,
                                           size_t phrase_len,
                                           uint32_t difficulty,
                                           char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Compose a full, bootable node config by combining a stored identity (the
 * config TOML from `veil_config_init`, kept in the host's deniable container)
 * with EPHEMERAL runtime endpoints chosen per launch: `listen_transport` (e.g.
 * `tcp://127.0.0.1:9931`), `ipc_socket`, and `admin_socket` (filesystem paths,
 * wrapped as `unix://`). None of these endpoints are identity-bearing, so they
 * are not stored — only the identity is. Returns the merged config as TOML
 * (free with `veil_free_string`), or NULL with `*err_out` set.
 *
 * # Safety
 * Each `*_ptr` must point to its `*_len` readable bytes; `err_out` (if non-null)
 * must be a writable `*mut c_char` slot.
 */

char *veil_config_compose(const uint8_t *identity_toml_ptr,
                          size_t identity_toml_len,
                          const uint8_t *listen_transport_ptr,
                          size_t listen_transport_len,
                          const uint8_t *ipc_socket_ptr,
                          size_t ipc_socket_len,
                          const uint8_t *admin_socket_ptr,
                          size_t admin_socket_len,
                          char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Start an embedded node from a config file at `config_path` (`(ptr,len)`,
 * UTF-8). Non-blocking. Returns an opaque handle, or null with `*err_out` set
 * (free it with `veil_free_string`).
 * The host retains its SIGINT/SIGTERM/SIGHUP handlers; use `veil_node_stop*`
 * to stop this node without affecting the host process or sibling nodes.
 *
 * # Safety
 * `config_path_ptr` must point to `config_path_len` readable bytes; `err_out`
 * (if non-null) must be a writable `*mut c_char` slot.
 */
 VeilNode *veil_node_start(const uint8_t *config_path_ptr, size_t config_path_len, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Start an embedded node in deferred-init mode: it boots under an ephemeral
 * throwaway identity, binds ONLY the admin endpoint at `admin_socket` (`(ptr,
 * len)`, UTF-8 Unix path or authenticated loopback-TCP URI), and waits. Promote it to its real identity by
 * pushing a config with `veil_node_apply_config` — so the real private key
 * never has to be written to a config file on disk.
 *
 * Pick an ephemeral, identity-free endpoint for `admin_socket` (e.g. a path
 * under a per-launch temp dir, or `tcp://127.0.0.1:0?runtime_dir=...`).
 * Non-blocking; returns an opaque handle or null + err.
 *
 * `anonymous` arms `[anonymity]` in the stub boot config so the node is
 * actually onion-reachable once its real identity is applied. It MUST be set
 * here (at boot) rather than via `veil_node_apply_config`: anonymity is pinned
 * at startup and the later apply-config (a reload) does not re-apply it. The
 * published onion descriptor is sealed against the live identity, so it
 * resolves to the real identity once `veil_node_apply_config` promotes it.
 *
 * # Safety
 * `admin_socket_ptr` must point to `admin_socket_len` readable bytes; `err_out`
 * (if non-null) must be a writable `*mut c_char` slot.
 */

VeilNode *veil_node_start_deferred(const uint8_t *admin_socket_ptr,
                                   size_t admin_socket_len,
                                   bool anonymous,
                                   char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Start a deferred embedded node with an explicit diagnostic file sink.
 * Unlike the applied configuration, this selects the logger before the
 * runtime and its services are constructed. A failure to open the diagnostic
 * file falls back to the default console sink; it cannot prevent node boot.
 *
 * # Safety
 * Both input pointers must refer to their respective readable UTF-8 byte
 * lengths. The log path must be an absolute local path selected by the host.
 * `err_out` (if non-null) must be a writable `*mut c_char` slot.
 */

VeilNode *veil_node_start_deferred_with_log(const uint8_t *admin_socket_ptr,
                                            size_t admin_socket_len,
                                            bool anonymous,
                                            const uint8_t *log_path_ptr,
                                            size_t log_path_len,
                                            char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Start a separate deferred forwarding node for an explicit, time-limited
 * volunteer session. The host must apply a matching ephemeral relay config
 * and release the node handle even after automatic shutdown.
 *
 * # Safety
 * Same pointer contract as veil_node_start_deferred.
 */

VeilNode *veil_node_start_volunteer(const uint8_t *admin_socket_ptr,
                                    size_t admin_socket_len,
                                    uint32_t lifetime_seconds,
                                    char **err_out)
;
#endif

#if (defined(VEIL_FFI_NODE_EMBEDDED) && defined(VEIL_FFI_PACKET_TUNNEL))
/**
 * Start a dedicated, ephemeral Veil node that owns the SOCKS5 upstream for an
 * Apple Packet Tunnel extension.
 *
 * The messaging identity is deliberately not accepted by this API. A fresh
 * leaf identity lives only in a mode-0700 temporary runtime directory; the
 * already-bundled deployment-wide obfs4 key is copied there mode 0600.
 * Persistence is disabled and the directory is removed on stop. This keeps
 * iOS host suspension from killing the upstream
 * and keeps the extension's own overlay sockets outside its default route.
 * `listen_out` receives the selected loopback `host:port` and must be freed
 * with [`crate::veil_free_string`].
 *
 * # Safety
 * `exit_node_id_ptr` accepts either one node ID or a comma-separated ordered
 * failover chain. The node-id chain and PSK pointers must point to their
 * respective readable UTF-8 byte lengths; `listen_out` and `err_out` must be
 * writable pointer slots when non-null.
 */

VeilNode *veil_vpn_upstream_start(const uint8_t *exit_node_id_ptr,
                                  size_t exit_node_id_len,
                                  const uint8_t *obfs4_psk_ptr,
                                  size_t obfs4_psk_len,
                                  char **listen_out,
                                  char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Promote a deferred-init node to its real identity by applying `config_toml`
 * (`(ptr, len)`, UTF-8 — e.g. the bytes returned by `veil_config_init` and
 * kept in the host's deniable storage) over the node's admin socket, IN MEMORY
 * (`persist = false`, so nothing is written to disk). Retries briefly while the
 * deferred node finishes binding its admin socket.
 *
 * The node must have been started with `veil_node_start_deferred`. Returns 0 on
 * success, -1 on failure with `*err_out` set (free it with `veil_free_string`).
 *
 * # Safety
 * `node` must be a live handle from `veil_node_start_deferred`; `config_ptr`
 * must point to `config_len` readable bytes; `err_out` (if non-null) must be a
 * writable `*mut c_char` slot.
 */

int veil_node_apply_config(const VeilNode *node,
                           const uint8_t *config_ptr,
                           size_t config_len,
                           char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Install an Android application's local boot digest before starting a node.
 * The application must derive it from a per-installation nonce and Android's
 * current OS boot count. Returns 0 on installation or an identical retry and
 * -1 on unsupported platforms or invalid input.
 *
 * # Safety
 * `marker_16` must be null or point to 16 readable bytes during the call.
 */
 int veil_install_android_boot_marker(const uint8_t *marker_16) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Read the live node's cached publication-time interval. Returns 0 with
 * both bounds, 1 while the node has no verified time, or -1 on local failure.
 * A pending refresh runs on the node without delaying this call.
 *
 * # Safety
 * `node` must be a live opaque handle. Both output pointers must be writable.
 */

int veil_node_publication_time(const VeilNode *node,
                               uint64_t *earliest_unix,
                               uint64_t *latest_unix)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Read verified calendar bounds valid for a host-side elapsed-time window.
 * The horizon is at most 30 seconds. Measure its deadline from before this
 * call. Return codes match [`veil_node_publication_time`].
 *
 * # Safety
 * `node` is a live opaque handle. Both output pointers must be writable.
 */

int veil_node_publication_time_window(const VeilNode *node,
                                      uint64_t horizon_ms,
                                      uint64_t *earliest_unix,
                                      uint64_t *latest_unix)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Tell a running node to re-read `identity_document.bin` and republish, WITHOUT
 * restarting anything.
 *
 * The counterpart to [`veil_node_apply_config`] for the one thing that is not a
 * reconfiguration: a host that merges another device's document into the
 * identity directory has changed a file the node already read, and the node has
 * to read it again. Applying a config does that as a side effect of stopping
 * and restarting every service — which drops every client's IPC connection, so
 * the mailbox, chat and media clients all fail their next call. Measured on a
 * two-device stand: the link succeeded and each deposit after it failed with
 * `connection closed`.
 *
 * Returns 0 on success, -1 on failure with `*err_out` set (free it with
 * `veil_free_string`). A document naming a DIFFERENT identity is a failure, not
 * a silent no-op.
 *
 * # Safety
 * `node` must be a live handle from `veil_node_start_deferred`; `err_out` (if
 * non-null) must be a writable `*mut c_char` slot.
 */
 int veil_node_reload_identity(const VeilNode *node, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Change the target for optional mobile discovery without restarting the node.
 * Returns 0 on success or -1 with an error freed by `veil_free_string`.
 *
 * # Safety
 * `node` must be a live deferred node. `err_out`, when non-null, must be
 * writable.
 */
 int veil_node_set_mobile_discovery_economy(const VeilNode *node, bool enabled, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Stop the embedded node with a BOUND on the wait, and say which happened.
 *
 * Returns `0` when the node's thread finished and everything it held was
 * released; `1` when `timeout_ms` passed first and the thread was DETACHED;
 * `-1` for a null handle.
 *
 * ## Why this exists (report9 X-17)
 *
 * [`veil_node_stop`] joins without a bound. A host that gives its teardown a
 * deadline — xVeil gives it fifteen seconds — can abandon the WAIT, but the
 * call stays blocked in `join`, and by then the handle has already been
 * consumed. So there is no second attempt: retrying with the same pointer is
 * a double free, and the app is left saying "locked" while a node it can no
 * longer reach keeps its sockets and its network identity.
 *
 * This does not make a wedged node let go. Its sockets belong to a tokio
 * runtime inside that thread, and the only thing that closes them is that
 * runtime winding down; a thread cannot be killed from outside in Rust.
 * What this buys is that the CALLER stops waiting, learns which of the two
 * things happened, and can stop claiming a lock it does not have.
 *
 * ## What detaching leaks, and why on purpose
 *
 * On the timeout path the handle is deliberately NOT dropped. `VeilNode` owns
 * the node's runtime directory (`owned_runtime_dir`, a `TempDir`), and
 * dropping it DELETES that directory — the config, the identity-derived files
 * and the obfs4 key of a node that is, by construction here, still running.
 * Freeing the handle would take those out from under it. One small struct and
 * one directory guard are leaked per wedged stop instead, and the directory
 * then lives until the process exits, which is exactly as long as the node
 * using it does.
 *
 * # Safety
 * `node` must be a handle returned by `veil_node_start*` and not yet stopped.
 */
 int32_t veil_node_stop_timeout(VeilNode *node, uint64_t timeout_ms) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Stop the embedded node: trigger graceful shutdown and join its thread.
 * Consumes the handle.
 *
 * Waits as long as it takes. A caller that cannot afford that wants
 * [`veil_node_stop_timeout`], which bounds it and reports which way it went.
 *
 * # Safety
 * `node` must be a handle returned by `veil_node_start*` and not yet stopped.
 */
 void veil_node_stop(VeilNode *node) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Sign one pre-encrypted blob as a short-lived Nostr event with a fresh
 * author. Return JSON or NULL. Release the result with veil_free_string.
 * # Safety
 * label must point to 32 readable public routing bytes and blob to len bytes.
 */
 char *veil_nostr_mail_event(const uint8_t *label, const uint8_t *blob, size_t len) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Check the signature, routing label, expiry and bounds. Return base64 sealed
 * bytes or NULL. The recipient MUST authenticate the inner envelope separately.
 * Release the result with veil_free_string.
 * # Safety
 * label must point to 32 readable public routing bytes and json to len bytes.
 */
 char *veil_nostr_mail_verify(const uint8_t *label, const uint8_t *json, size_t len) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Refresh hint in seconds, or zero when no usable window remains.
 * This is not a permission to encrypt, deliver, or accept a message.
 *
 * # Safety
 * peer must point to 32 readable bytes and data to len readable bytes.
 */

uint64_t veil_nostr_mail_checkpoint_lifetime(const uint8_t *peer,
                                             const uint8_t *data,
                                             size_t len)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Transfer public mailbox candidates to/from the host's encrypted profile.
 * Returns bytes written on export, 1 on successful import, 0 on failure.
 * Import with zero length clears the candidate set for the contact.
 *
 * # Safety
 * The handle must be live, peer readable for 32 bytes and buffer readable
 * on import or writable on export for len bytes.
 */

size_t veil_nostr_mail_checkpoint(VeilHandle *handle,
                                  const uint8_t *peer,
                                  uint8_t *buffer,
                                  size_t len,
                                  uint8_t restore)
;
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
/**
 * How many runtime THREADS did not come back, since this process started.
 *
 * One per thread, not one per teardown: a thread that never returns never
 * runs its stop hook, and that is what this counts. See
 * [`ABANDONED_WORKERS`].
 */
 uint32_t veil_packet_tunnel_abandoned_workers(void) ;
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
/**
 * Start a packet engine over an OS-owned TUN file descriptor.
 *
 * The host remains responsible for creating/configuring the interface. The
 * engine duplicates the descriptor before starting its worker, so Android's
 * `ParcelFileDescriptor` and Rust never race over one descriptor lifetime.
 * `proxy_url` must be a loopback SOCKS5 URL; accepting a remote/plain proxy
 * here would bypass veil and make the VPN indicator misleading.
 */

int veil_packet_tunnel_start_fd(int tun_fd,
                                const char *proxy_url,
                                const char *dns_ip,
                                unsigned short mtu,
                                bool ipv6_enabled,
                                bool packet_information,
                                bool route_dns)
;
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
/**
 * Start a TUN engine whose SOCKS5 listener is selected per flow by an
 * authenticated loopback service (Android VpnService UID ownership lookup).
 * A selector failure rejects the new flow instead of leaking it through the
 * default exit.
 */

int veil_packet_tunnel_start_fd_routed(int tun_fd,
                                       const char *proxy_url,
                                       const char *dns_ip,
                                       unsigned short mtu,
                                       bool ipv6_enabled,
                                       bool packet_information,
                                       bool route_dns,
                                       const char *selector_addr,
                                       const char *selector_token)
;
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
/**
 * Start a packet engine over a host-owned packet callback.
 *
 * This is the public Network Extension path for iOS/macOS: the provider feeds
 * each raw IP packet with [`veil_packet_tunnel_send_packet`], while `write_cb`
 * receives each raw IP packet that must be returned through
 * `NEPacketTunnelFlow.writePackets`. It deliberately avoids private access to
 * Network Extension's underlying socket/file descriptor.
 *
 * The ingress queue is bounded to 64 packets. A full queue returns
 * `VEIL_ERR`; the provider should stop reading briefly and retry instead of
 * accumulating unbounded packet memory.
 *
 * The callback context must remain live until [`veil_packet_tunnel_stop`]
 * returns, and that is a contract stop keeps on EVERY return path, including
 * the one where it gives up on the worker and answers `VEIL_ERR`: it retires
 * the callback and waits for any invocation already in flight before it
 * returns, so no call can reach the context afterwards. `write_cb` is
 * required and must not be null (a null C function pointer violates this FFI
 * contract).
 *
 * `write_cb` must NOT call [`veil_packet_tunnel_stop`] on the callback's own
 * thread. The one invocation stop would have to wait for is the caller's, so
 * it cannot honour the promise above and refuses instead, answering
 * `VEIL_ERR_REENTRANT` after requesting cancellation. Hand the stop to
 * another thread — the Apple provider posts it to its packet queue — and the
 * full guarantee applies again.
 */

int veil_packet_tunnel_start_packets(const char *proxy_url,
                                     const char *dns_ip,
                                     unsigned short mtu,
                                     bool ipv6_enabled,
                                     bool route_dns,
                                     PacketWriteFn write_cb,
                                     void *write_ctx)
;
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
/**
 * Queue one raw IP packet read from the host packet-flow API.
 *
 * Returns `VEIL_OK` when accepted, `VEIL_ERR` when the bounded queue is full,
 * `VEIL_ERR_CLOSED` when no callback-backed tunnel is running, or
 * `VEIL_ERR_INVALID_ARG` for null/empty/over-MTU input. The function copies
 * `data` before returning; the host may release its buffer immediately.
 */
 int veil_packet_tunnel_send_packet(const uint8_t *data, uintptr_t len) ;
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
 int veil_packet_tunnel_status(void) ;
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
/**
 * Stop the running tunnel, or `VEIL_OK` when none is running.
 *
 * Returns `VEIL_ERR_REENTRANT` when called from inside the host's packet
 * callback. Cancellation is still requested in that case, so the host's
 * intent is not dropped; only the waiting is skipped, and the caller must not
 * read that code as "nothing happened".
 */
 int veil_packet_tunnel_stop(void) ;
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
/**
 * Latest engine error, allocated with `CString::into_raw`. Free with the
 * existing `veil_free_string` ABI. Returns null when no error is recorded.
 */
 char *veil_packet_tunnel_last_error(void) ;
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
/**
 * Run xVeil's privileged Linux desktop packet-tunnel helper.
 *
 * The normal GUI re-executes the *same xVeil executable* through `pkexec`
 * with a root-owned helper mode; no separately installed VPN binary or daemon
 * is required. `config_path` points to a bounded, owner-checked JSON request.
 * The helper writes one JSON status line to stdout, then remains alive until
 * stdin closes/receives `stop` or SIGINT/SIGTERM arrives. System routes,
 * nftables state, resolver settings, and the GUI's temporary cgroup are
 * restored before the function returns.
 *
 * On non-Linux targets this always returns `VEIL_ERR_INVALID_ARG`.
 *
 * Deprecated request contract: always returns `VEIL_ERR_INVALID_ARG`.
 * Use [`veil_packet_tunnel_run_linux_helper_v2`] with the approved byte digest.
 *
 * # Safety
 * `config_path` must be a live NUL-terminated UTF-8 string for this call.
 */
 int veil_packet_tunnel_run_linux_helper(const char *_config_path) ;
#endif

#if defined(VEIL_FFI_PACKET_TUNNEL)
/**
 * Run a Linux helper request bound to the exact bytes approved by the host.
 * Both arguments must be live NUL-terminated UTF-8 strings for this call;
 * `config_sha256` is the 64-character lowercase SHA-256 of the written JSON.
 */
 int veil_packet_tunnel_run_linux_helper_v2(const char *config_path, const char *config_sha256) ;
#endif

/**
 * Owner and DACL of `path`, read from a handle rather than from the name.
 *
 * Writes a NUL-terminated JSON object to `*out_json` — either
 * `{"owner":…,"finalPath":…,"rules":[…]}` or `{"error":…}` — which the caller
 * frees with `veil_free_string`. A path that is a junction or symbolic link
 * is reported as an error rather than resolved: see the module docs.
 *
 * Returns [`VEIL_OK`] when `*out_json` was written, [`VEIL_ERR`] otherwise.
 *
 * # Safety
 * `path` must point at `path_len` bytes of UTF-8. `out_json` and `err_out`
 * must be valid, writable pointers.
 */

int veil_path_security_facts(const uint8_t *path,
                             uintptr_t path_len,
                             char **out_json,
                             char **err_out)
;

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Publish one already-signed `XS` public-Space discovery carrier through the
 * embedded node. The record is verified, must name `self_node_id` as holder,
 * is stored under its canonical direct/search route key and replicated to the
 * K closest DHT peers.
 *
 * # Safety
 * `self_node_id` must point to exactly 32 readable bytes; `record` must point
 * to `record_len` readable bytes. `err_out`, when non-null, must be a writable
 * pointer slot and its returned string must be freed with `veil_free_string`.
 */

int veil_space_discovery_publish(const uint8_t *self_node_id,
                                 const uint8_t *record,
                                 size_t record_len,
                                 char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Resolve an exact-Space (`route_kind=0`) or search-token (`route_kind=1`)
 * route. On success returns a boxed length-prefixed buffer:
 *
 * `count:u32 LE`, followed by `count × (record_len:u32 LE | record bytes)`.
 *
 * Free the exact `out_buf/out_len` pair with `veil_free_buf`.
 *
 * # Safety
 * `self_node_id` and `route_body` must each point to exactly 32 readable
 * bytes. `out_buf` and `out_len` must be writable pointer slots. `err_out`,
 * when non-null, must be writable and its returned string must be freed with
 * `veil_free_string`.
 */

int veil_space_discovery_resolve(const uint8_t *self_node_id,
                                 uint8_t route_kind,
                                 const uint8_t *route_body,
                                 uint64_t timeout_ms,
                                 uint8_t **out_buf,
                                 size_t *out_len,
                                 char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Open an anonymous reliable byte-stream to a peer. `dst_app_id` is the peer's
 * onion-stream endpoint app id (`deriveAppId(peer_node, "xveil",
 * "onion-stream")` — the Dart caller derives it, mirroring `veil_stream_open`).
 * Returns NULL on error.
 */

VeilAnonStreamFfi *veil_anon_stream_open(VeilHandle *handle,
                                         const uint8_t *dst_node_id,
                                         const uint8_t *dst_app_id,
                                         char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Accept the next inbound anonymous stream, or NULL on timeout (no error) /
 * error. On success writes the initiator's 32-byte node id + onion-stream app
 * id into the out params (caller-allocated, 32 B each).
 */

VeilAnonStreamFfi *veil_anon_stream_accept(VeilHandle *handle,
                                           uint64_t timeout_ms,
                                           uint8_t *out_src_node_id,
                                           uint8_t *out_src_app_id,
                                           char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Pre-warm the anonymous-stream outbound circuit pool toward a peer.
 * Fire-and-forget: kicks the background pool open (resolve ads + open +
 * confirm) and returns immediately, so a freshly-restarted node's first
 * serve/pull does not pay the cold-pool price inside the peer's manifest
 * window. Idempotent; cheap when the pool is already up. Returns 0 on
 * dispatch, -1 on error (NULL args / dead handle / hub bind failure).
 */

int32_t veil_anon_stream_warm_peer(VeilHandle *handle,
                                   const uint8_t *dst_node_id,
                                   char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Nonblocking handshake state: 1 after the peer handshake is accepted, 0 while
 * opening, negative on reset or an invalid/closed handle. Local writes and
 * queue admission do not imply readiness or peer receipt of application bytes.
 */
 int veil_anon_stream_is_connected(VeilAnonStreamFfi *stream, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Read up to `cap` bytes. Returns the count (0 = clean EOF), or a negative
 * error code (the stream was reset → the app should resume).
 */

ssize_t veil_anon_stream_read(VeilAnonStreamFfi *stream,
                              uint8_t *buf,
                              size_t cap,
                              char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Queue `len` bytes for reliable delivery. Returns `VEIL_OK` / a negative code.
 */

int veil_anon_stream_write(VeilAnonStreamFfi *stream,
                           const uint8_t *data,
                           size_t len,
                           char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Half-close the send direction (a FIN follows the last queued byte). The peer
 * reads EOF. Returns `VEIL_OK` / a negative code.
 */
 int veil_anon_stream_finish(VeilAnonStreamFfi *stream, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Close + free the stream handle (idempotent, NULL-safe). This is the graceful
 * resource-release path: dropping the write half closes the command channel, so
 * the driver finishes the send direction rather than resetting normal EOF.
 */
 void veil_anon_stream_close(VeilAnonStreamFfi *stream) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Abort + free the stream handle (idempotent, NULL-safe). Use for timeout /
 * retry cancellation. A Dart timeout may call this while another FFI worker is
 * blocked inside `read()`, and removing the generational handle alone does not
 * wake that already-cloned Arc. First signal the local read half, then send a
 * best-effort RST through the driver so the peer/route settle too.
 */
 void veil_anon_stream_abort(VeilAnonStreamFfi *stream) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Open a lossy MEDIA datagram channel to `peer` over the anonymous circuit
 * (reuses the reliable stream's rendezvous/pool and warms the circuit in the
 * background). Per-packet RTP/RTCP then flows native↔native via
 * [`veil_media_send_datagram`] / [`veil_media_set_recv_callback`], sealed
 * end-to-end with `tx_key`/`rx_key`: two distinct, non-zero 32-byte
 * directional call-media keys, required, copied into zeroizing native state
 * (the caller may wipe its buffers as soon as this returns). Returns an
 * opaque channel id (> 0), or 0 on error.
 */

uint64_t veil_media_open_channel(VeilHandle *handle,
                                 const uint8_t *peer_node_id,
                                 const uint8_t *tx_key,
                                 const uint8_t *rx_key,
                                 char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Open a lossy MEDIA datagram channel to `peer` over a direct app endpoint.
 * Outbound RTP/RTCP is sealed with the required `tx_key`/`rx_key` (see
 * [`veil_media_open_channel`]) and sent from `app` to `(peer_node_id,
 * peer_app_id, peer_endpoint_id)`. Inbound direct media datagrams must be
 * received by the host on the same app endpoint and fed to
 * [`veil_media_dispatch_direct_datagram`].
 *
 * The session under a "direct" channel is encrypted hop-to-hop to whatever
 * node terminates it, which is not the same thing as end-to-end, so this path
 * seals exactly like the other two.
 */

uint64_t veil_media_open_direct_channel(VeilApp *app,
                                        const uint8_t *peer_node_id,
                                        const uint8_t *peer_app_id,
                                        uint32_t peer_endpoint_id,
                                        const uint8_t *tx_key,
                                        const uint8_t *rx_key,
                                        char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Open a lossy MEDIA channel forced through the ordinary Delivery relay path
 * (no onion circuit), sealed end-to-end with the required `tx_key`/`rx_key`
 * (see [`veil_media_open_channel`]). Relay nodes see addressing metadata but
 * never RTP/RTCP bytes. Intended only for direct-identity calls when the
 * preferred P2P route is unavailable.
 */

uint64_t veil_media_open_relay_channel(VeilApp *app,
                                       const uint8_t *peer_node_id,
                                       const uint8_t *peer_app_id,
                                       uint32_t peer_endpoint_id,
                                       const uint8_t *tx_key,
                                       const uint8_t *rx_key,
                                       char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Open the same sealed relay channel, with a shorter preparation scope for
 * callers that currently need only the primary lane. Visual lanes remain
 * available for a later upgrade and still warm when used.
 */

uint64_t veil_media_open_relay_channel_with_preparation(VeilApp *app,
                                                        const uint8_t *peer_node_id,
                                                        const uint8_t *peer_app_id,
                                                        uint32_t peer_endpoint_id,
                                                        const uint8_t *tx_key,
                                                        const uint8_t *rx_key,
                                                        bool primary_only,
                                                        char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Set the channel's secondary local IPC sender before starting media. It must
 * bind the same application identity as the primary sender. No sender role
 * or local endpoint id is added to network packets. Returns 0 on success,
 * -1 on an invalid channel/app or an anonymous channel without this plane.
 */
 int veil_media_channel_set_secondary_sender(uint64_t chan, VeilApp *app, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Set the channel's screen local IPC sender before starting media. It must
 * bind the same application identity as the primary sender. No sender role
 * or local endpoint id is added to network packets. Returns 0 on success,
 * -1 on an invalid channel/app or an anonymous channel without this plane.
 */
 int veil_media_channel_set_screen_sender(uint64_t chan, VeilApp *app, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Select the local screen producer before starting capture; clear after it
 * stops. RTP is still sealed in the same role-free wire format. Returns -1
 * for a closed/invalid channel or a channel without screen ingress.
 */
 int veil_media_channel_set_screen_sharing(uint64_t chan, int on) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Enqueue one media datagram (RTP/RTCP) on `chan`. NON-BLOCKING: returns 0 if
 * queued, 1 if dropped (full queue / busy ingress) — the caller's real-time
 * media thread must never block. Returns -1 on a NULL/zero-length payload or an
 * unknown/closed `chan`.
 */
 int veil_media_send_datagram(uint64_t chan, const uint8_t *ptr, size_t len) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Enqueue video-engine RTCP. Small picture-loss requests use the independent
 * feedback writer when installed. Other reports follow the camera or screen
 * source. This scheduling choice is local to the endpoint.
 * Compound RTCP is validated; RTP and malformed control return -1. Admission
 * remains nonblocking (0 queued, 1 full/busy, -1 invalid/closed), with no
 * fallback into the audio queue when the selected source is full.
 */
 int veil_media_send_video_control_datagram(uint64_t chan, const uint8_t *ptr, size_t len) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Snapshot per-channel relay drain diagnostics. Direct/onion channels return
 * a zeroed snapshot. Returns -1 for an invalid channel or null output.
 */
 int veil_media_channel_get_stats(uint64_t chan, VeilMediaChannelStats *out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Request a make-before-break anonymous route refresh for an open media
 * channel. This is deliberately separate from send success: an onion packet
 * can enter the first-hop queue successfully and still be black-holed farther
 * along the circuit. The peer reports that end-to-end silence over the live
 * call heartbeat, and the host forwards it here. Returns 0 when queued, 1 when
 * an equivalent repair is already pending, and -1 for an unknown/direct
 * channel.
 */
 int veil_media_repair_channel(uint64_t chan) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Select media batching for a direct or relay channel: 0 = off, 1 = legacy
 * audio+video batching, 2 = compact relay batching. Video batches contain
 * only packets from a frame already complete, within the compact cell limit.
 * Mode 2 is
 * rejected for non-relay channels. This is a WIRE-FORMAT selector, not a
 * security one — every mode seals identically, and the batch envelope now
 * travels inside the seal, so a peer on the path cannot see or rewrite it.
 * Returns 0 on success, -1 for an unknown/unsupported channel or mode.
 */
 int veil_media_channel_set_batching(uint64_t chan, int mode) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Feed one direct-P2P media datagram received by the host on the media app
 * endpoint into the shared native media ingress. Whatever the host believes
 * about the source, the cell is opened with the channel's own key before a
 * byte of it reaches the engine.
 */

int veil_media_dispatch_direct_datagram(const uint8_t *peer_node_id,
                                        const uint8_t *ptr,
                                        size_t len)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Drain one bound app endpoint directly into the native media callback
 * registry, bypassing the host language's event loop entirely.
 *
 * `source_namespace` + `source_name` identify the well-known named app that a
 * remote media sender must use. The delivery's `src_node_id` is combined with
 * those names to derive the only accepted `src_app_id`; frames from another
 * app on the same peer are silently dropped. This preserves the source-app
 * check previously performed in Dart without copying every RTP packet through
 * the UI isolate.
 *
 * X/V-01, stated plainly because the sentence above used to call that id "the
 * authenticated session `src_node_id`" and nothing here checks it: the derived
 * app id is a function OF `src_node_id`, so anyone who can claim a node id can
 * also compute its media app id. This demux is not, and never was, a sender
 * gate. `provenance` is deliberately NOT consulted here either — media
 * legitimately arrives over anonymous ingress, which is `Claimed` by design, so
 * refusing it would break calls rather than secure them. What authenticates a
 * media sender is the per-channel `MediaCipher` seal, which every channel now
 * has and which [`media::dispatch_inbound_auto`] applies to every cell on every
 * transport.
 *
 * This function takes exclusive ownership of the app's datagram receiver. It
 * must be called before [`veil_app_set_recv_handler`].
 */

int veil_media_start_direct_receiver(VeilApp *app,
                                     const uint8_t *source_namespace,
                                     size_t source_namespace_len,
                                     const uint8_t *source_name,
                                     size_t source_name_len,
                                     char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Install the C recv callback invoked (native↔native, from a tokio worker)
 * once per authenticated inbound media datagram from `chan`'s peer, with the
 * wire magic already stripped. Configured path probes pin the identity and
 * physical-device addresses of this same call: register both before media
 * starts so the peer may change its sender while ours still uses the old
 * route. Both addresses use one cipher/replay window and callback owner.
 * Replaces prior callbacks; `cb == NULL` clears every alias owned by `chan`.
 * Returns 0, or -1 on an unknown `chan`.
 */
 int veil_media_set_recv_callback(uint64_t chan, Option_MediaRecvFn cb, void *ctx) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Close a media channel: stops all producer tasks, drops the outbound queues, and
 * clears the peer's recv callback. Idempotent (unknown `chan` is a no-op).
 */
 void veil_media_close_channel(uint64_t chan) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Diagnostic: number of inbound media datagrams received from `peer_node_id`
 * (32 bytes) since process start. Lets a host confirm receipt without wiring a
 * cross-thread recv callback (used by the Phase 2 two-node datagram probe).
 * Returns 0 on a NULL pointer.
 */
 uint64_t veil_media_recv_count(const uint8_t *peer_node_id) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Enable delivery probes only on a non-anonymous channel. Reply paths must
 * be pinned from the authenticated call, with the identity app for direct
 * traffic and the physical-device app for relay traffic. Apps must remain
 * open until the channel closes. Returns 0, or -1 without changing a channel.
 */

int veil_media_channel_configure_path_probes(uint64_t chan,
                                             const VeilMediaProbePath *direct,
                                             const VeilMediaProbePath *relay)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Start one candidate observation through its existing primary producer.
 * No recv callback is replaced and no old sender is stopped. Budget must be
 * 100..=1000 ms. Returns 0 queued, 1 busy/full, or -1 unsupported/closed.
 */
 int veil_media_channel_begin_path_probe(uint64_t chan, uint32_t budget_ms) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Poll a candidate without waiting for a network or changing RTP counters.
 * While pending, admit at most two spaced challenge retries to its existing
 * nonblocking primary ingress; the original observation budget stays fixed.
 * 0=pending/busy, 1=qualified and fresh, 2=expired, -1=closed/cancelled.
 */
 int veil_media_channel_poll_path_probe(uint64_t chan) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Consume one recent peer request for the relay route from a live direct
 * channel. The host uses the observation to start its own qualification.
 * Returns 1 for a request, 0 when absent, expired, closed or busy.
 */
 int veil_media_channel_take_relay_probe_request(uint64_t chan) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Install a separate control IPC sender on an existing direct/relay channel.
 * Bind the same app identity on a separate connection, and negotiate peer
 * support first. Anonymous channels retain their existing signaling path.
 * A second configuration is rejected; close/reopen for a new sender.
 */
 int veil_media_channel_set_control_sender(uint64_t chan, VeilApp *app, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Queue one ephemeral state update, up to 768 bytes. Returns 0 queued,
 * 1 full/busy, -1 invalid/closed. This is not a reliable command channel;
 * repeat state periodically and keep setup/end commands on signaling.
 */
 int veil_media_send_call_control(uint64_t chan, const uint8_t *ptr, size_t len) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Queue one short ephemeral update through the established primary relay
 * source. Requires a configured relay channel and retains the independent
 * control sender, encryption epoch and bounded queue. Returns the same
 * status as veil_media_send_call_control.
 */
 int veil_media_send_call_control_on_relay_primary(uint64_t chan, const uint8_t *ptr, size_t len) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Poll authenticated peer state into caller memory. Positive = bytes copied,
 * 0 = no fresh update, -1 = invalid/closed, -2 = output too small (not consumed).
 * Receipt is bound to this channel's cipher. No native callback enters Dart.
 */
 int veil_media_poll_call_control(uint64_t chan, uint8_t *ptr, size_t capacity) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Install a sender-only binding of the same media app on a separate IPC
 * connection. RTP never waits for this queue or sender lock. No peer feature
 * negotiation is needed: the ciphertext and RTCP body format are unchanged.
 * Anonymous channels retain their existing circuit path; close/reopen to
 * replace a sender. The caller owns the binding until channel close.
 */
 int veil_media_channel_set_feedback_sender(uint64_t chan, VeilApp *app, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Snapshot per-path framing and aggregate replication cost for one RTP packet.
 * Unbatched cost bounds compact batching in expectation, without claiming
 * measured savings or a bound on an individual random padding sample.
 * Obfs4 padding is an expectation; QUIC/TCP/IP are excluded. No packets/RPCs
 * are sent. Null means closed/onion/unprepared/unknown embedded node state.
 * Free a non-null string with veil_free_string. This is not delivery proof.
 */
 char *veil_media_channel_packet_cost(uint64_t chan, size_t packet_bytes) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Same local framing model on the selected prepared source: 0 audio, 2 video,
 * 3 screen. These selectors are local only; no media role is sent to relays.
 * Video/screen never inherit audio's small-packet replication policy.
 */

char *veil_media_channel_source_packet_cost(uint64_t chan,
                                            uint8_t local_lane,
                                            size_t packet_bytes)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Owned stand diagnostics when codecs and embedded nodes are in different
 * processes. Call on the NODE's process, using its authenticated local id and
 * the actual destination. Reads the same prepared children as the channel
 * getter; it never prepares a source, probes, sends an RPC or a network frame.
 * Requires local rt_trace opt-in. Returns null for invalid/unknown/unprepared
 * sources. Free a non-null string with veil_free_string. The model excludes
 * QUIC/TCP/IP/ACK bytes and does not prove delivery or available bandwidth.
 *
 * # Safety
 * Non-null node-id pointers must each reference at least 32 readable bytes.
 */

char *veil_debug_media_source_packet_cost(const uint8_t *local_node_id,
                                          const uint8_t *peer_node_id,
                                          uint8_t local_lane,
                                          uint8_t relayed,
                                          size_t packet_bytes)
;
#endif

/**
 * Register this node as a LOCATION-anonymous (onion) service: the daemon picks
 * relays, builds an onion circuit to a rendezvous relay (which never learns
 * this node's location), and publishes the ad so clients can reach this node by
 * its identity. `hop_count` is clamped to ≥ 2 by the daemon (2 = node→mid→relay).
 *
 * `VEIL_OK` once the daemon accepts; `VEIL_ERR` with a detail otherwise (e.g.
 * no relays available yet — retry after a short back-off). Connection-level:
 * hosts the whole node as a service; any bound endpoint can then receive.
 *
 * # Safety
 * `handle` must be a live `VeilHandle*` from `veil_connect`.
 */
 int veil_register_onion_service(VeilHandle *handle, uint32_t hop_count, char **err_out) ;

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Register a location-anonymous service under a caller-owned random Ed25519
 * seed rather than the node's sovereign key. The seed buffer is writable and
 * is ZEROED immediately on every post-validation path. On success writes the
 * corresponding 32-byte public service identity to `out_identity_vk`; this is
 * the only address that belongs in a public capability link. The blinded DHT
 * descriptor and rendezvous advert contain no sovereign public key/node id.
 *
 * Embedded-node only: the service circuit lives in this process's node
 * runtime. Re-register the same seed after restart; registration is idempotent
 * within a descriptor period. At most the runtime's bounded hosted-service cap
 * may be active.
 *
 * # Safety
 * `identity_seed_32` must point to 32 WRITABLE bytes; they are zeroized.
 * `out_identity_vk_32` must point to 32 writable bytes.
 */

int veil_register_ephemeral_onion_service_zeroize(VeilHandle *handle,
                                                  uint8_t *identity_seed_32,
                                                  uint32_t hop_count,
                                                  uint8_t *out_identity_vk_32,
                                                  char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Provider-slotted form of
 * [`veil_register_ephemeral_onion_service_zeroize`]. Linked devices hosting
 * the same capability seed must use distinct slots in `0..8`; the runtime
 * publishes a collision-free descriptor for that slot while retaining the
 * legacy descriptor for old resolvers.
 */

int veil_register_ephemeral_onion_service_zeroize_v2(VeilHandle *handle,
                                                     uint8_t *identity_seed_32,
                                                     uint32_t hop_count,
                                                     uint8_t provider_slot,
                                                     uint8_t *out_identity_vk_32,
                                                     char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Stop maintaining one caller-owned ephemeral onion service. Idempotent:
 * unknown/already-withdrawn public keys return `VEIL_OK` too, so this local
 * lifecycle API never becomes a remote existence oracle. DHT ciphertext and
 * the circuit age out naturally; the host must reject capability requests as
 * soon as its encrypted registry marks the share revoked.
 */

int veil_withdraw_ephemeral_onion_service(VeilHandle *handle,
                                          const uint8_t *identity_vk_32,
                                          char **err_out)
;
#endif

/**
 * Register a PLAIN rendezvous-publisher entry (mailbox-by-discovery): the
 * daemon's maintenance tick signs + publishes a v5 `RendezvousAd` under THIS
 * node's real id at `rendezvous_node_id`'s rendezvous slot, advertising the
 * relay's KEM key so a sender resolving the ad (`veil_lookup_rendezvous_replicas`)
 * can anonymously deposit a mailbox PUT at the relay. Replaces any existing
 * entry with the same `(rendezvous_node_id, auth_cookie)`.
 *
 * `relay_kem_algo` is the KEM tag (`0` = X25519); `relay_kem_pk` / `kem_len`
 * the relay's KEM pubkey (32-byte X25519 for algo 0; obtain a self-relay key
 * via `veil_get_relay_x25519_pubkey`). Pass `kem_len = 0` to advertise no key.
 *
 * `VEIL_OK` once the daemon records the entry; `VEIL_ERR` otherwise.
 *
 * # Safety
 * `handle` must be a live `VeilHandle*`. `rendezvous_node_id` must be readable
 * for 32 bytes, `auth_cookie` for 16. `relay_kem_pk` must be readable for
 * `kem_len` bytes (or NULL iff `kem_len == 0`).
 */

int veil_register_rendezvous_publisher(VeilHandle *handle,
                                       const uint8_t *rendezvous_node_id,
                                       const uint8_t *auth_cookie,
                                       uint64_t validity_window_secs,
                                       uint8_t relay_kem_algo,
                                       const uint8_t *relay_kem_pk,
                                       size_t kem_len,
                                       char **err_out)
;

/**
 * [`veil_register_rendezvous_publisher`], plus the relay key's expiry.
 *
 * The daemon clips the published ad's `valid_until` to
 * `relay_kem_valid_until_unix`, so an ad cannot go on advertising a relay key
 * past the point that key stopped being the relay's — thirty days of deposits
 * to a key nobody holds, or to whoever holds the old private half (report17
 * V17-M1). Take the value from
 * [`veil_lookup_relay_x25519_with_expiry`]; `0` means "not known" and leaves
 * the ad on its own window.
 *
 * A separate export rather than a wider one, for the same reason as its
 * lookup twin: the shorter form is already compiled into shipped callers.
 *
 * # Safety
 * As [`veil_register_rendezvous_publisher`].
 */

int veil_register_rendezvous_publisher_with_expiry(VeilHandle *handle,
                                                   const uint8_t *rendezvous_node_id,
                                                   const uint8_t *auth_cookie,
                                                   uint64_t validity_window_secs,
                                                   uint8_t relay_kem_algo,
                                                   const uint8_t *relay_kem_pk,
                                                   size_t kem_len,
                                                   uint64_t relay_kem_valid_until_unix,
                                                   char **err_out)
;

/**
 * Deposit `blob` for an offline `receiver_id` at the daemon's mailbox
 *. No `auth_cookie` required.
 *
 * `push_envelope` / `push_envelope_len` are optional (pass NULL / 0
 * to skip). When supplied and storage succeeds, the relay fires a
 * wake-push to the receiver after this call returns.
 *
 * Returns one of `VEIL_MAILBOX_PUT_*` (≥0) on a structured outcome
 * or a negative `VEIL_ERR_*` on transport / argument errors.
 * `out_evicted` (may be NULL) receives the count of older blobs the
 * relay had to evict to fit (only nonzero on `VEIL_MAILBOX_PUT_STORED`).
 *
 * # Safety
 * `handle` must be a live `VeilHandle*` from `veil_connect`.
 * `receiver_id`, `content_id`, `sender_id` must each point to ≥32
 * readable bytes. `blob` must point to ≥`blob_len` readable bytes
 * (or NULL if `blob_len == 0`). `push_envelope` must point to
 * ≥`push_envelope_len` readable bytes (or NULL if 0).
 */

int veil_mailbox_put(VeilHandle *handle,
                     const uint8_t *receiver_id,
                     const uint8_t *content_id,
                     const uint8_t *sender_id,
                     const uint8_t *blob,
                     size_t blob_len,
                     const uint8_t *push_envelope,
                     size_t push_envelope_len,
                     uint32_t *out_evicted,
                     char **err_out)
;

/**
 * `veil_mailbox_put` variant that forwards
 * a receiver-signed capability token. Required when targeting a
 * relay running with `MailboxConfig::require_capability_token = true`.
 *
 * `capability_token` / `capability_token_len` are the bytes obtained
 * from the receiver's `RendezvousAd` (surfaced on the SDK side as
 * `RendezvousReplicaInfo::capability_token`). Pass `NULL` / `0` to
 * fall back to the no-token path (equivalent to calling the original
 * `veil_mailbox_put`). Maximum length is
 * [`veilclient::MAX_MAILBOX_CAPABILITY_TOKEN_BYTES`].
 *
 * All other parameters and safety contracts are identical to
 * [`veil_mailbox_put`].
 */

int veil_mailbox_put_with_capability(VeilHandle *handle,
                                     const uint8_t *receiver_id,
                                     const uint8_t *content_id,
                                     const uint8_t *sender_id,
                                     const uint8_t *blob,
                                     size_t blob_len,
                                     const uint8_t *push_envelope,
                                     size_t push_envelope_len,
                                     const uint8_t *capability_token,
                                     size_t capability_token_len,
                                     uint32_t *out_evicted,
                                     char **err_out)
;

/**
 * `veil_mailbox_put` variant that forwards BOTH a receiver-signed
 * capability token AND the receiver's sealed wake-HMAC envelope (Epic
 * 489.10 slice 4.3.4).  This is the export a mobile sender uses to
 * forward the wake-HMAC envelope so the relay can mint a receiver-
 * verifiable wake-HMAC tag on the push.
 *
 * `capability_token` / `capability_token_len` are as in
 * [`veil_mailbox_put_with_capability`] (pass `NULL` / `0` to skip).
 *
 * `wake_hmac_envelope` / `wake_hmac_envelope_len` are the bytes the
 * receiver published in its `RendezvousAd` (surfaced SDK-side as
 * `RendezvousReplicaInfo::wake_hmac_envelope` and returned over the C
 * ABI by [`veil_lookup_rendezvous_replicas`]).  Pass `NULL` / `0`
 * to fall back to an unauthenticated wake (equivalent to
 * [`veil_mailbox_put_with_capability`]).  Maximum length is
 * [`veilclient::MAX_WAKE_HMAC_ENVELOPE_BYTES`]; overflow returns
 * `VEIL_ERR_INVALID_ARG`.
 *
 * All other parameters and safety contracts are identical to
 * [`veil_mailbox_put`].  `wake_hmac_envelope` MUST point to
 * ≥`wake_hmac_envelope_len` readable bytes (or NULL if 0).
 */

int veil_mailbox_put_with_wake_hmac(VeilHandle *handle,
                                    const uint8_t *receiver_id,
                                    const uint8_t *content_id,
                                    const uint8_t *sender_id,
                                    const uint8_t *blob,
                                    size_t blob_len,
                                    const uint8_t *push_envelope,
                                    size_t push_envelope_len,
                                    const uint8_t *capability_token,
                                    size_t capability_token_len,
                                    const uint8_t *wake_hmac_envelope,
                                    size_t wake_hmac_envelope_len,
                                    uint32_t *out_evicted,
                                    char **err_out)
;

/**
 * Seal `data` for `recipient`'s `(app_id, endpoint_id)` into an offline-mailbox
 * blob (node-side E2E crypto: sign + DHT-resolve the recipient cert +
 * fan-out-encrypt). On success returns [`VEIL_OK`] and writes a heap-allocated
 * buffer to `*out_buf` (its length to `*out_len`); free it with
 * [`veil_free_buf`]. On error returns a negative `VEIL_ERR_*`, sets `*err_out`,
 * and leaves `*out_buf = NULL` / `*out_len = 0`.
 *
 * `recipient` and `app_id` MUST point to ≥32 readable bytes; `data` to
 * ≥`data_len` (may be NULL iff `data_len == 0`). `out_buf` / `out_len` MUST be
 * valid writable pointers.
 */

int veil_mailbox_seal(VeilHandle *handle,
                      const uint8_t *recipient,
                      const uint8_t *app_id,
                      uint32_t endpoint_id,
                      const uint8_t *data,
                      size_t data_len,
                      uint8_t **out_buf,
                      size_t *out_len,
                      char **err_out)
;

/**
 * Open + verify a fetched offline-mailbox `blob`, decrypting under our current
 * cert version `our_cert_version`. The sender is RECOVERED from the blob's
 * sidecar (the anonymous mailbox deposit carries no usable wire sender) and,
 * once crypto-verified, written to `out_sender` (32 bytes). On success returns
 * [`VEIL_OK`], writes the verified destination app id to `out_app_id` (32 bytes)
 * and the endpoint id to `*out_endpoint_id`. A heap-allocated data buffer is written
 * to `*out_data` (length to `*out_data_len`); free with [`veil_free_buf`].
 *
 * `blob` MUST point to ≥`blob_len`. `out_sender` / `out_app_id` MUST each point
 * to ≥32 writable bytes; the other out-pointers MUST be writable.
 */

int veil_mailbox_open(VeilHandle *handle,
                      uint64_t our_cert_version,
                      const uint8_t *blob,
                      size_t blob_len,
                      uint8_t *out_sender,
                      uint8_t *out_app_id,
                      uint32_t *out_endpoint_id,
                      uint8_t **out_data,
                      size_t *out_data_len,
                      char **err_out)
;

/**
 * Fetch all blobs currently stored for `receiver_id`. `auth_cookie`
 * must match a previously-registered rendezvous-publisher entry.
 *
 * On success returns ≥0 (the count of blobs returned) and populates
 * `out_blobs` (allocated via `veil_mailbox_blobs_alloc`-style
 * caller-managed buffer). Apps fetch blobs into a length-aware
 * container by calling [`veil_mailbox_fetch_count`] first to size
 * their array, then [`veil_mailbox_fetch_into`] to copy.
 *
 * Two-call API avoids hidden allocations through the FFI boundary —
 * callers control all memory lifetimes.
 *
 * # Safety
 * `handle`, `receiver_id` (32 B), `auth_cookie` (16 B), `out_count`
 * must all be valid pointers. `out_count` receives the count.
 */

int veil_mailbox_fetch_count(VeilHandle *handle,
                             const uint8_t *receiver_id,
                             const uint8_t *auth_cookie,
                             uint32_t *out_count,
                             char **err_out)
;

/**
 * Copy the most-recently-fetched blob list (cached by
 * [`veil_mailbox_fetch_count`]) into caller-provided buffers.
 *
 * `descriptors_out` must point to ≥`max_descriptors` `VeilMailboxBlob`
 * slots. `blob_buf` is a contiguous byte buffer where blob payloads
 * are concatenated; descriptors' `blob` pointers index into it.
 * `blob_buf_len` must be ≥ sum of all blob_len; if too small, returns
 * `VEIL_ERR_INVALID_ARG` and the cached fetch list is kept (caller
 * can re-call with a larger buffer without re-fetching).
 *
 * On success returns the count of descriptors written and clears the
 * cache.
 *
 * # Safety
 * All output pointers must be writable for at least the documented
 * extents. After this call, the descriptor `blob` pointers are valid
 * only as long as `blob_buf` is alive and unmodified.
 */

int veil_mailbox_fetch_into(VeilHandle *handle,
                            VeilMailboxBlob *descriptors_out,
                            uint32_t max_descriptors,
                            uint8_t *blob_buf,
                            size_t blob_buf_len,
                            char **err_out)
;

/**
 * Acknowledge end-to-end receipt of a mailbox blob. Daemon deletes
 * the blob and frees its quota slice. Idempotent.
 *
 * Returns 1 if the blob was removed, 0 if no-op (already acked /
 * not present / wrong cookie), or negative on transport error.
 *
 * # Safety
 * `handle` must be a live `VeilHandle*`; `receiver_id` (32 B)
 * `content_id` (32 B), `auth_cookie` (16 B) must point to readable
 * storage of at least the documented length.
 */

int veil_mailbox_ack(VeilHandle *handle,
                     const uint8_t *receiver_id,
                     const uint8_t *content_id,
                     const uint8_t *auth_cookie,
                     char **err_out)
;

/**
 * Normalize a candidate nickname. On VEIL_OK, `*out_buf`/`*out_len` hold the
 * normalized ASCII bytes (free with `veil_free_buf`); returns
 * VEIL_ERR_INVALID_ARG if the name cannot be normalized (bad charset/length).
 */

int veil_nickname_normalize(const uint8_t *name,
                            size_t name_len,
                            uint8_t **out_buf,
                            size_t *out_len,
                            char **err_out)
;

/**
 * The cumulative PoW weight a name of this length must carry (the anti-squat
 * floor) — the host mines until it reaches this. 0 on a bad name.
 */
 uint64_t veil_nickname_length_floor(const uint8_t *name, size_t name_len) ;

/**
 * Mine PoW seeds for `name` under `owner_node_id`, continuing from
 * `prior_seeds` (a concatenation of 32-byte seeds; may be NULL/0), until the
 * cumulative weight reaches `target_weight` or `max_hashes` is spent. The
 * call is bounded by `max_hashes` — the host loops (fresh call = fresh random
 * salt) and cancels by simply not calling again, threading the returned seed
 * set back in as `prior_seeds`.
 *
 * On VEIL_OK, `*out_buf`/`*out_len` hold a serialized outcome (free with
 * `veil_free_buf`): `hit_target:u8 | weight:u64 LE | hashes:u64 LE |
 * seed_count:u32 LE | seeds (count*32)`.
 */

int veil_nickname_mine(const uint8_t *name,
                       size_t name_len,
                       const uint8_t *owner_node_id,
                       const uint8_t *prior_seeds,
                       size_t prior_seeds_len,
                       uint64_t target_weight,
                       uint64_t max_hashes,
                       uint8_t **out_buf,
                       size_t *out_len,
                       char **err_out)
;

/**
 * Verify a serialized nickname record (from `NicknameRecord::to_bytes`).
 * Returns VEIL_OK if valid; VEIL_ERR with a reason in `err_out` otherwise.
 */
 int veil_nickname_verify(const uint8_t *record, size_t record_len, char **err_out) ;

/**
 * Open a short-lived sovereign signer from a recovery phrase.
 *
 * The writable phrase buffer is wiped on every path. Only an opaque handle,
 * the public key, and its node id cross back to the caller; the decoded master
 * seed and derived signing seed remain in native memory and zeroize on drop.
 * Call [`veil_sovereign_signer_close`] immediately after the membership-signing
 * burst.
 */

int veil_sovereign_signer_open_from_phrase_zeroize(uint8_t *phrase,
                                                   size_t phrase_len,
                                                   VeilSovereignSigner **out_signer,
                                                   uint8_t *out_node_id,
                                                   size_t out_node_id_cap,
                                                   uint8_t *out_public_key,
                                                   size_t out_public_key_cap,
                                                   char **err_out)
;

/**
 * Sign one message during an open sovereign burst. The output is a raw
 * 64-byte Ed25519 signature.
 */

int veil_sovereign_signer_sign(VeilSovereignSigner *signer,
                               const uint8_t *message,
                               size_t message_len,
                               uint8_t *out_signature,
                               size_t out_signature_cap,
                               char **err_out)
;

/**
 * Create a portable Ed25519+Falcon512 sovereign bundle encrypted with the
 * recovery phrase. The mutable phrase is wiped on every path. The returned
 * ciphertext buffer is freed with [`veil_free_buf`].
 */

int veil_sovereign_bundle_create_hybrid512_zeroize(uint8_t *phrase,
                                                   size_t phrase_len,
                                                   uint8_t **out_bundle,
                                                   size_t *out_bundle_len,
                                                   char **err_out)
;

/**
 * Re-wrap an existing XVSB or XVRC credential into a fresh XVRC recovery
 * certificate while preserving the exact full public key and derived node id.
 * Current-secret and new-code buffers are wiped on every path; only encrypted
 * certificate bytes return.
 */

int veil_sovereign_recovery_certificate_export_zeroize(const uint8_t *bundle,
                                                       size_t bundle_len,
                                                       uint8_t *phrase,
                                                       size_t phrase_len,
                                                       uint8_t *recovery_code,
                                                       size_t recovery_code_len,
                                                       uint8_t **out_certificate,
                                                       size_t *out_certificate_len,
                                                       char **err_out)
;

/**
 * Export with explicit protection: 1 random code (legacy), 2 password,
 * 3 file-only bearer certificate (requires explicit confirmation token).
 */

int veil_sovereign_recovery_certificate_export_protected_zeroize(const uint8_t *bundle,
                                                                 size_t bundle_len,
                                                                 uint8_t *phrase,
                                                                 size_t phrase_len,
                                                                 uint8_t *recovery_code,
                                                                 size_t recovery_code_len,
                                                                 uint8_t protection,
                                                                 uint8_t **out_certificate,
                                                                 size_t *out_certificate_len,
                                                                 char **err_out)
;

/**
 * Open an XVRC with its independent recovery code as a short-lived hybrid
 * signer. The code is wiped before return and plaintext material stays native.
 */

int veil_sovereign_signer_open_recovery_certificate_zeroize(const uint8_t *certificate,
                                                            size_t certificate_len,
                                                            uint8_t *recovery_code,
                                                            size_t recovery_code_len,
                                                            VeilSovereignSigner **out_signer,
                                                            uint8_t *out_algorithm,
                                                            uint8_t *out_node_id,
                                                            size_t out_node_id_cap,
                                                            uint8_t *out_public_key,
                                                            size_t out_public_key_cap,
                                                            size_t *out_public_key_len,
                                                            char **err_out)
;

/**
 * Decrypt a local sovereign bundle and open a short-lived variable-algorithm
 * signer. Neither phrase nor plaintext key material crosses back to the host.
 */

int veil_sovereign_signer_open_bundle_zeroize(const uint8_t *bundle,
                                              size_t bundle_len,
                                              uint8_t *phrase,
                                              size_t phrase_len,
                                              VeilSovereignSigner **out_signer,
                                              uint8_t *out_algorithm,
                                              uint8_t *out_node_id,
                                              size_t out_node_id_cap,
                                              uint8_t *out_public_key,
                                              size_t out_public_key_cap,
                                              size_t *out_public_key_len,
                                              char **err_out)
;

/**
 * Variable-length sovereign signature API. `out_signature_len` receives the
 * exact number of bytes written (64 for Ed25519, ~700-830 for hybrid-512).
 */

int veil_sovereign_signer_sign_into(VeilSovereignSigner *signer,
                                    const uint8_t *message,
                                    size_t message_len,
                                    uint8_t *out_signature,
                                    size_t out_signature_cap,
                                    size_t *out_signature_len,
                                    char **err_out)
;

/**
 * Verify an algorithm-tagged sovereign signature and bind the supplied node
 * id to the full public key. Invalid signatures return VEIL_OK + false.
 */

int veil_sovereign_verify(uint8_t algorithm,
                          const uint8_t *node_id,
                          const uint8_t *public_key,
                          size_t public_key_len,
                          const uint8_t *message,
                          size_t message_len,
                          const uint8_t *signature,
                          size_t signature_len,
                          bool *out_valid,
                          char **err_out)
;

/**
 * Close a sovereign signing burst. Double-close and stale handles are safe
 * no-ops; the generational table prevents ABA reuse.
 */
 void veil_sovereign_signer_close(VeilSovereignSigner *signer) ;

/**
 * Source-side: generate a pair-invite URI + initialize ceremony.
 * On success, `*out_uri` receives a malloc'd NUL-terminated UTF-8
 * string — caller frees with [`veil_free_string`].  `password` is the
 * master_sk decryption passphrase as `(ptr, len)` UTF-8; pass a NULL pointer
 * (length ignored) for a standalone identity with no encrypted master.
 */

int veil_pair_source_create_invite(VeilHandle *handle,
                                   const uint8_t *password,
                                   uintptr_t password_len,
                                   uint8_t *out_status,
                                   char **out_uri,
                                   char **err_out)
;

/**
 * Source-side: process Hello bytes from Target.  Returns Cert bytes
 * (via caller buffer) + 6-digit OOB code.  `out_cert_buf` must be
 * writable for ≥ `out_cert_buf_cap` bytes (recommend
 * `VEIL_MAX_PAIR_CEREMONY_BYTES` = 64 KiB so a fixed-size buffer
 * always fits the Cert).  `out_oob_6` MUST point to a 6-byte buffer.
 */

int veil_pair_source_handle_hello(VeilHandle *handle,
                                  const uint8_t *hello_bytes,
                                  size_t hello_len,
                                  uint8_t *out_status,
                                  uint8_t *out_oob_6,
                                  uint8_t *out_cert_buf,
                                  size_t out_cert_buf_cap,
                                  size_t *out_cert_len,
                                  char **err_out)
;

/**
 * Source-side: process Confirm bytes — finalizes the ceremony.
 *
 * Phase 6.49 exemplar: uses [`guard::ffi_prelude`] + [`null_check!`]
 * for the boundary checks so that the consistent error messages
 * land on every FFI fn after incremental migration.
 */

int veil_pair_source_handle_confirm(VeilHandle *handle,
                                    const uint8_t *confirm_bytes,
                                    size_t confirm_len,
                                    uint8_t *out_status,
                                    char **err_out)
;

/**
 * Target-side: consume scanned URI, build Hello bytes.
 */

int veil_pair_target_consume_uri(VeilHandle *handle,
                                 const uint8_t *uri,
                                 uintptr_t uri_len,
                                 uint8_t *out_status,
                                 uint8_t *out_hello_buf,
                                 size_t out_hello_buf_cap,
                                 size_t *out_hello_len,
                                 char **err_out)
;

/**
 * Target-side: process Cert bytes, return OOB code.
 *
 * Phase 6.49 exemplar (second after `veil_pair_source_handle_confirm`).
 */

int veil_pair_target_handle_cert(VeilHandle *handle,
                                 const uint8_t *cert_bytes,
                                 size_t cert_len,
                                 uint8_t *out_status,
                                 uint8_t *out_oob_6,
                                 char **err_out)
;

/**
 * Target-side: emit Confirm bytes based on user's OOB-compare
 * decision.  `confirmed = 1` triggers identity persistence.
 */

int veil_pair_target_build_confirm(VeilHandle *handle,
                                   uint8_t confirmed,
                                   uint8_t *out_status,
                                   uint8_t *out_confirm_buf,
                                   size_t out_confirm_buf_cap,
                                   size_t *out_confirm_len,
                                   char **err_out)
;

/**
 * Revalidate a host's previously authenticated device/identity binding against
 * retained verified authorization. This is not proof of an anonymous caller.
 * Unknown, expired, revoked or not-yet-durable delegation returns false.
 *
 * # Safety
 * The two ids must each be readable for 32 bytes. `out_allowed` and `err_out`
 * must be writable; `handle` must identify a live client connection.
 */

int veil_peer_device_proof_allowed(VeilHandle *handle,
                                   const uint8_t *peer_id,
                                   const uint8_t *device_id,
                                   uint8_t *out_allowed,
                                   char **err_out)
;

/**
 * Acknowledge exactly the exported revision after durable encrypted storage.
 * Documents learned since that export remain unusable until their own commit.
 *
 * # Safety
 * `handle` must be live and `err_out` must be writable.
 */
 int veil_peer_authorization_ack(VeilHandle *handle, uint64_t revision, char **err_out) ;

/**
 * Current process-local peer authorization revision. Cache reads do not move
 * it; accepted document changes and initial host restore do.
 *
 * # Safety
 * `handle` must be live; `out_revision` and `err_out` must be writable.
 */
 int veil_peer_authorization_version(VeilHandle *handle, uint64_t *out_revision, char **err_out) ;

/**
 * Snapshot all retained peer floors and their exact revision under one lock.
 * A snapshot consumes no dirty state. The host advances its saved revision
 * only after its encrypted publication is durable. JSON v1 contains `entries`
 * of `{peer: lowercase node-id hex, document: base64 signed document}`.
 *
 * # Safety
 * `handle` must be live. `out_length`, `out_revision` and `err_out` writable.
 * `out_buf` must be writable for `capacity` bytes; NULL is allowed at capacity
 * zero for a size query. Insufficient capacity writes no payload bytes.
 */

int veil_peer_authorization_export(VeilHandle *handle,
                                   uint8_t *out_buf,
                                   size_t capacity,
                                   size_t *out_length,
                                   uint64_t *out_revision,
                                   char **err_out)
;

/**
 * Restore the host's durable negative evidence once, before binding the app's
 * endpoints or sending application traffic. Signed historical documents are
 * rechecked; they never grant current delegation rights. Transient native-boot
 * observations are replayed against this durable baseline. Clears warm sender
 * key caches so pre-restore authorization cannot survive restoration.
 *
 * # Safety
 * `handle` must be live; `bytes` readable for `length`; `err_out` writable.
 */

int veil_peer_authorization_restore(VeilHandle *handle,
                                    const uint8_t *bytes,
                                    size_t length,
                                    char **err_out)
;

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * How many ratchet operations this node has committed since it started.
 *
 * Monotonic, never reset, and moved only by work that actually completed — a
 * forged frame that failed its tag moves nothing. A host that samples this
 * can tell "no conversation changed" from "one changed and I read it twice",
 * which a dirty list alone cannot say.
 *
 * # Safety
 *
 * `handle` must be a live handle. `out_version` MUST be writable.
 */
 int veil_ratchet_state_version(VeilHandle *handle, uint64_t *out_version, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Name up to `out_buf_cap / VEIL_RATCHET_KEY_LEN` conversations waiting to be
 * persisted, WITHOUT clearing anything.
 *
 * `*out_written` receives how many keys were written — a COUNT OF KEYS, not a
 * byte length. `*out_remaining` receives how many are still waiting beyond
 * them, so a host with a small buffer loops until it reads zero.
 * `*out_generation` receives the store's version at the moment of the read,
 * and is what the host hands to [`veil_ratchet_ack_dirty`].
 *
 * The host's contract is peek, persist, THEN acknowledge, and it must persist
 * before it treats the send or receive that produced the change as complete.
 * Reading the list is deliberately not what discharges the obligation: between
 * here and a durable write there is an export, a worker hop and a commit, and
 * a failure at any of them would otherwise lose the only notice these
 * conversations get until they change again.
 *
 * # Safety
 *
 * `handle` must be live. `out_buf` MUST be writable for `out_buf_cap` bytes.
 * `out_written`, `out_remaining` and `out_generation` MUST be writable.
 */

int veil_ratchet_peek_dirty(VeilHandle *handle,
                            uint8_t *out_buf,
                            size_t out_buf_cap,
                            size_t *out_written,
                            size_t *out_remaining,
                            uint64_t *out_generation,
                            char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Clear the marks of `key_count` conversations whose state is now durable.
 *
 * `generation` is the value [`veil_ratchet_peek_dirty`] reported for the read
 * these keys came from. A conversation that has changed since was re-marked at
 * a later generation and KEEPS its mark: the bytes the host just wrote do not
 * contain that change, and clearing it would discard the only notice it gets.
 * `*out_cleared` receives how many marks were actually cleared, which is how a
 * host sees that a conversation moved under it.
 *
 * Acknowledging a conversation nobody marked is not an error.
 *
 * Returns [`VEIL_ERR_INVALID_ARG`] when `key_count` exceeds
 * [`VEIL_RATCHET_MAX_ACK_KEYS`], in which case nothing was read or cleared.
 *
 * # Safety
 *
 * `handle` must be live. `keys` MUST point to
 * `key_count * VEIL_RATCHET_KEY_LEN` readable bytes. `out_cleared` MUST be
 * writable.
 */

int veil_ratchet_ack_dirty(VeilHandle *handle,
                           const uint8_t *keys,
                           size_t key_count,
                           uint64_t generation,
                           size_t *out_cleared,
                           char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * List the conversations this node holds, for a full save at shutdown.
 *
 * `*out_total` receives the TOTAL number held, which may exceed what fit in
 * `out_buf`; nothing is consumed, so a host may call this as often as it
 * likes.
 *
 * # Safety
 *
 * `handle` must be live. `out_buf` MUST be writable for `out_buf_cap` bytes.
 * `out_total` MUST be writable.
 */

int veil_ratchet_list(VeilHandle *handle,
                      uint8_t *out_buf,
                      size_t out_buf_cap,
                      size_t *out_total,
                      char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * One page of the conversations this node holds, in key order, resuming
 * strictly after `after_key_64`.
 *
 * Pass `NULL` for `after_key_64` to start the walk, then pass the LAST key of
 * the page just returned to continue it. A page shorter than
 * `out_buf_cap / VEIL_RATCHET_KEY_LEN` is the end; a page of zero keys is the
 * end with nothing in it. `*out_written` receives the count of keys written.
 *
 * This is what [`veil_ratchet_list`] cannot do. That call writes as many keys
 * as fit and reports the total, so a host whose buffer is smaller than the
 * store can never reach the tail — it can only allocate for the whole set and
 * try again. Here the cost of a page is the page: the walk seeks in
 * logarithmic time and holds the store's lock for the length of the page
 * rather than the length of the store, so a full save streams instead of
 * stopping every other send and receive while it copies.
 *
 * The cursor is a key rather than an offset because the store moves between
 * pages — a conversation opens, another is evicted by the quota — and an
 * offset would then skip or repeat whatever crossed it. Resuming at a key is
 * well-defined whether or not that key is still held.
 *
 * # Safety
 *
 * `handle` must be live. `after_key_64`, when not NULL, MUST point to exactly
 * [`VEIL_RATCHET_KEY_LEN`] readable bytes. `out_buf` MUST be writable for
 * `out_buf_cap` bytes. `out_written` MUST be writable.
 */

int veil_ratchet_list_page(VeilHandle *handle,
                           const uint8_t *after_key_64,
                           uint8_t *out_buf,
                           size_t out_buf_cap,
                           size_t *out_written,
                           char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Drop every unproven conversation that has gone unused for longer than the
 * ratchet's time-to-live, and mark each so the host deletes its stored blob.
 * `*out_dropped` receives how many went.
 *
 * For a host to call on a timer, or when it comes back to the foreground.
 * Without it the sweep only runs when the store is full, so a device that has
 * been flooded once keeps carrying the wreckage until something else needs
 * the room.
 *
 * "Unproven" means a conversation this device has never sent a message on:
 * somebody opened it, and nothing has confirmed they are who they named. Only
 * those are aged out. A conversation that has carried traffic is never
 * dropped by time, at any age — the peer's copy of it cannot be restarted by
 * anything on the wire, so aging one out would wedge both ends for good. The
 * host decides those with [`veil_ratchet_forget`].
 *
 * The clock is this device's own, read here. There is no parameter for it,
 * because there must be no way for a value that came off the network to
 * decide which conversations are old enough to disappear.
 *
 * # Safety
 *
 * `handle` must be live. `out_dropped` MUST be writable.
 */
 int veil_ratchet_expire(VeilHandle *handle, size_t *out_dropped, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Export one conversation's whole state.
 *
 * EVERY BYTE IS KEY MATERIAL. The host must store it encrypted and must not
 * log, copy to temporary files, or transmit it. In this project that store is
 * the hidden volume.
 *
 * Returns [`VEIL_ERR_RATCHET_NO_CONVERSATION`] when the key names nothing
 * held, and [`VEIL_ERR_RATCHET_BUFFER_TOO_SMALL`] when the buffer cannot take
 * the state — in which case `*out_len` receives the length required and
 * nothing was written or consumed.
 *
 * # Safety
 *
 * `handle` must be live. `key_64` MUST point to exactly
 * [`VEIL_RATCHET_KEY_LEN`] readable bytes. `out_buf` MUST be writable for
 * `out_buf_cap` bytes. `out_len` MUST be writable.
 */

int veil_ratchet_export(VeilHandle *handle,
                        const uint8_t *key_64,
                        uint8_t *out_buf,
                        size_t out_buf_cap,
                        size_t *out_len,
                        char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Where a conversation's sending chain stands: the chain it is on, and the
 * index the next sealed message will carry.
 *
 * A host records this durably BEFORE it publishes a ciphertext, so that a
 * state write which never lands cannot let a restart re-derive a key this
 * session already spent on the wire (report12 X-H5). It is 36 bytes against
 * the state's kilobytes, which is what makes it affordable on the send path —
 * and a host reserving a small run of indices at a time pays it once per run
 * rather than once per message.
 *
 * Returns [`VEIL_ERR_RATCHET_NO_CONVERSATION`] when the key names nothing
 * held, or names a conversation with no sending chain yet — there is then no
 * position to reserve, and nothing has been published either.
 *
 * # Safety
 *
 * `handle` must be live. `key_64` MUST point to exactly
 * [`VEIL_RATCHET_KEY_LEN`] readable bytes. `out_chain_32` MUST be writable
 * for 32 bytes. `out_next` MUST be writable.
 */

int veil_ratchet_send_position(VeilHandle *handle,
                               const uint8_t *key_64,
                               uint8_t *out_chain_32,
                               uint32_t *out_next,
                               char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Read all retained sending positions under one store lock. Each output
 * record is 32 public chain bytes followed by a big-endian u32 next index.
 * `out_count` reports a record count, including on buffer-too-small; no
 * record is written on error. An absent conversation returns zero records.
 *
 * # Safety
 * `handle` must be live; `key_64` points to 64 readable bytes. `out_buf`
 * points to `out_buf_cap` writable bytes; `out_count` is writable.
 */

int veil_ratchet_send_positions(VeilHandle *handle,
                                const uint8_t *key_64,
                                uint8_t *out_buf,
                                size_t out_buf_cap,
                                size_t *out_count,
                                char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Read public sending positions in an exact exported conversation blob.
 * Never imports it or changes live state. The record layout and sizing
 * contract match `veil_ratchet_send_positions`. Malformed blobs are refused.
 * Hosts use this on DURABLE bytes before retiring old chain reservations.
 *
 * # Safety
 * `blob` points to `blob_len` readable bytes. `out_buf` points to
 * `out_buf_cap` writable bytes; `out_count` is writable.
 */

int veil_ratchet_stored_send_positions(const uint8_t *blob,
                                       size_t blob_len,
                                       uint8_t *out_buf,
                                       size_t out_buf_cap,
                                       size_t *out_count,
                                       char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Step a conversation's sending chain past every index that might already
 * have been spent, and report how many keys were burned.
 *
 * The recovery half of [`veil_ratchet_send_position`]: on start, a state
 * restored from before an unwritten send is fast-forwarded to the last
 * position the host recorded. Keys burned this way were never emitted, so the
 * peer sees a gap its skipped-key window absorbs.
 *
 * A position naming a chain this conversation is no longer on, or an index it
 * has already passed, burns nothing and is not an error — keys from a chain
 * we no longer hold cannot collide with keys from the one we do.
 *
 * Returns [`VEIL_ERR_RATCHET_NO_CONVERSATION`] when the key names nothing
 * held, and [`VEIL_ERR_INVALID_ARG`] when the position asks for a jump past
 * what a host reserving indices could legitimately have got ahead — a
 * corrupted or hostile mark. Nothing is burned in either case.
 *
 * # Safety
 *
 * `handle` must be live. `key_64` MUST point to exactly
 * [`VEIL_RATCHET_KEY_LEN`] readable bytes. `chain_32` MUST point to 32
 * readable bytes. `out_burned` MUST be writable.
 */

int veil_ratchet_skip_send_to(VeilHandle *handle,
                              const uint8_t *key_64,
                              const uint8_t *chain_32,
                              uint32_t next,
                              uint32_t *out_burned,
                              char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Restore one conversation from bytes [`veil_ratchet_export`] produced.
 *
 * Called for every stored conversation at startup, BEFORE traffic flows: a
 * frame that arrives for a conversation not yet restored cannot be opened,
 * and — unlike a lost network packet — the sender has already advanced its
 * chain, so nothing will re-send it in a form this node can read.
 *
 * Replaces whatever is held under that key. Rejects a blob it does not fully
 * understand rather than salvaging part of one: a partially-understood
 * session is a session with the wrong keys.
 *
 * # Safety
 *
 * `handle` must be live. `key_64` MUST point to exactly
 * [`VEIL_RATCHET_KEY_LEN`] readable bytes. `blob` MUST point to `blob_len`
 * readable bytes.
 */

int veil_ratchet_import(VeilHandle *handle,
                        const uint8_t *key_64,
                        const uint8_t *blob,
                        size_t blob_len,
                        char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Drop one conversation.
 *
 * Irreversible: nothing public can rebuild the chain, so every message the
 * peer has already sealed to it is unreadable from here on. For when the host
 * deletes a chat or removes a device — not for eviction, which would cost
 * every message that peer sends afterwards.
 *
 * Returns [`VEIL_ERR_RATCHET_NO_CONVERSATION`] if nothing was held.
 *
 * # Safety
 *
 * `handle` must be live. `key_64` MUST point to exactly
 * [`VEIL_RATCHET_KEY_LEN`] readable bytes.
 */
 int veil_ratchet_forget(VeilHandle *handle, const uint8_t *key_64, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Begin a journaled publication attachment. Must precede application sends.
 * Memory-only stores remain unchanged until this API is explicitly called.
 *
 * # Safety
 * `handle` is live; `out_epoch` is writable. Standard error-pointer contract.
 */
 int veil_ratchet_host_begin(VeilHandle *handle, uint64_t *out_epoch, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Read this attachment's bounded reservation demand without changing keys.
 *
 * # Safety
 * `handle` is live; `out_state` is writable. Standard error-pointer contract.
 */
 int veil_ratchet_host_state(VeilHandle *handle, uint64_t epoch, int *out_state, char **err_out) ;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Install public chain/index floors only AFTER the host committed them.
 * Records are 32 chain bytes followed by a big-endian u32 exclusive end.
 * An absent/retired chain cannot acquire authority from another chain's mark.
 *
 * # Safety
 * `handle` is live; `key_64` names 64 readable bytes; `marks` names
 * `count * 36` readable bytes (may be null only for count zero). Error contract
 * matches the other ratchet entry points. Count is bounded before any read.
 */

int veil_ratchet_host_allow(VeilHandle *handle,
                            uint64_t epoch,
                            const uint8_t *key_64,
                            const uint8_t *marks,
                            size_t count,
                            char **err_out)
;
#endif

#if defined(VEIL_FFI_NODE_EMBEDDED)
/**
 * Close only this attachment. Blocked requests fail closed, never downgrade.
 * Closing a superseded epoch is an idempotent no-op for the current owner.
 *
 * # Safety
 * `handle` is live. Standard error-pointer contract.
 */
 int veil_ratchet_host_end(VeilHandle *handle, uint64_t epoch, char **err_out) ;
#endif

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* VEIL_FFI_H */
