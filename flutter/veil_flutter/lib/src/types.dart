import 'dart:typed_data';

import 'bindings.dart' as ffi;

/// Mobile background tier — mirrors `veil_proto::MobileBackgroundMode`.
enum MobileBackgroundMode {
  foreground(ffi.veilBgForeground),
  active(ffi.veilBgActive),
  lowPower(ffi.veilBgLowPower);

  const MobileBackgroundMode(this.wireByte);
  final int wireByte;
}

/// Local network attachment kind — mirrors `veil_proto::NetworkKind`.
enum NetworkKind {
  offline(ffi.veilNetOffline),
  wifi(ffi.veilNetWifi),
  cellular(ffi.veilNetCellular),
  ethernet(ffi.veilNetEthernet),
  unknown(ffi.veilNetUnknown);

  const NetworkKind(this.wireByte);
  final int wireByte;
}

/// Session state of a peer — mirrors `VEIL_PEER_STATE_*` wire bytes.
enum VeilPeerState {
  connecting(ffi.veilPeerStateConnecting),
  active(ffi.veilPeerStateActive),
  closed(ffi.veilPeerStateClosed),
  unknown(ffi.veilPeerStateUnknown);

  const VeilPeerState(this.wireByte);
  final int wireByte;

  static VeilPeerState fromWire(int b) {
    for (final s in values) {
      if (s.wireByte == b) return s;
    }
    return VeilPeerState.unknown;
  }
}

/// Direction a peer session was established — mirrors `VEIL_PEER_DIR_*`.
enum VeilPeerDirection {
  inbound(ffi.veilPeerDirInbound),
  outbound(ffi.veilPeerDirOutbound),
  unknown(-1);

  const VeilPeerDirection(this.wireByte);
  final int wireByte;

  static VeilPeerDirection fromWire(int b) {
    for (final d in values) {
      if (d.wireByte == b) return d;
    }
    return VeilPeerDirection.unknown;
  }
}

/// One peer session as reported by `veil_peers_list`. A point-in-time snapshot:
/// no timestamp at the FFI boundary — callers that want "last seen" must stamp
/// it on observation. [nodeId] is 32 bytes; [transport] is the dial URI.
class VeilPeer {
  const VeilPeer({
    required this.nodeId,
    required this.state,
    required this.direction,
    required this.transport,
    this.caps,
  });

  final Uint8List nodeId;
  final VeilPeerState state;
  final VeilPeerDirection direction;
  final String transport;

  /// The capability flags the peer advertised in its handshake, or null when
  /// the daemon does not know them.
  final int? caps;

  /// Whether the peer opted in to relaying anonymity circuits — the ones that
  /// can host a rendezvous, and so a mailbox publisher. Null when unknown,
  /// which is not the same as false: keep a peer whose flags are unknown.
  bool? get anonymityRelay {
    final c = caps;
    return c == null ? null : c & ffi.veilPeerCapAnonymityRelay != 0;
  }
}

/// Push event kind — mirrors `veil_proto::event_kind`.
///
/// Forward-compat: a daemon emitting a kind we don't recognise yields
/// [VeilEventKind.unknown] and the raw byte is preserved on
/// [VeilEvent.rawKind] for forensic display.
enum VeilEventKind {
  sessionsChanged(ffi.veilEventSessionsChanged),
  mobileTierChanged(ffi.veilEventMobileTierChanged),
  identityRotated(ffi.veilEventIdentityRotated),
  /// Mailbox fetch (drain) completed.  Carries a 4-byte BE blob-count.
  /// Background-handler consumers (iOS BGProcessingTask, Android
  /// background workers) subscribe to this so they can `setTaskCompleted`
  /// precisely when the daemon is done draining rather than padding to
  /// a hardcoded timeout.  See [VeilEvent.drainedCount] helper.
  mailboxDrained(ffi.veilEventMailboxDrained),

  /// Asynchronous send refusal. A two-byte payload is the IPC error code;
  /// other payload layouts must not be interpreted as a code.
  sendFailed(4),

  /// A mailbox relay signalled over our live session that it just stored a
  /// deposit for us (in-network wake — no third-party push). Empty payload;
  /// the client should drain its mailbox promptly. Best-effort hint: a missed
  /// wake only delays the next scheduled drain.
  mailboxWake(ffi.veilEventMailboxWake),

  /// Empty local-IPC wake hint for the host's durable authorization checkpoint.
  /// Matches veil_proto::event_kind::PEER_AUTHORIZATION_CHANGED. This extends
  /// the opaque event payload protocol, not the C function ABI.
  peerAuthorizationChanged(6),

  /// Empty local-IPC hint that an active session gained a TX registration.
  sessionAdmitted(7),
  eventsLagged(8),

  /// Identifier-free local diagnostics after a key-related send refusal.
  keyLookupFailure(12),
  keyDiagnosticDetail(13),
  sdkReceiveStatus(14),
  ipcDeliveryStatus(15),
  deliveryDiagnostic(17),
  ratchetDiagnostic(18),
  unknown(-1);

  const VeilEventKind(this.wireByte);
  final int wireByte;

  static VeilEventKind fromWire(int b) {
    for (final k in values) {
      if (k.wireByte == b) return k;
    }
    return VeilEventKind.unknown;
  }
}

/// One push event delivered by the daemon.  [payload] layout depends on
/// [kind] — see `veil_proto::event_kind` module docs:
///   - [VeilEventKind.sessionsChanged] → `[u16 BE active_session_count]`
///   - [VeilEventKind.mobileTierChanged] → `[u8 tier]`
///   - [VeilEventKind.identityRotated] → `[u8; 32] new_node_id`
class VeilEvent {
  const VeilEvent({required this.kind, required this.rawKind, required this.payload});

  final VeilEventKind kind;

  /// Raw kind byte from the wire — useful when [kind] is
  /// [VeilEventKind.unknown] so the consumer can still log/forward.
  final int rawKind;

  final Uint8List payload;

  /// Convenience: decode `SESSIONS_CHANGED` payload as a `u16 BE`
  /// session count.  Returns `null` if [kind] is not
  /// [VeilEventKind.sessionsChanged] or the payload is malformed.
  int? get sessionCount {
    if (kind != VeilEventKind.sessionsChanged || payload.length < 2) {
      return null;
    }
    return (payload[0] << 8) | payload[1];
  }

  /// Error from an uncorrelated IPC send refusal. Older event layouts can
  /// contain a content identifier instead, so only the exact code-only
  /// layout is decoded here.
  int? get sendFailureCode {
    if (kind != VeilEventKind.sendFailed || payload.length != 2) return null;
    return (payload[0] << 8) | payload[1];
  }

  /// The reason for a key-related refusal and optional cumulative resolver
  /// counters. These are not a per-message delivery receipt.
  ({int reason, List<int>? counters})? get keyLookupFailure {
    if (kind != VeilEventKind.keyLookupFailure || payload.length != 27) {
      return null;
    }
    final reason = payload[1];
    final present = payload[2];
    if (payload[0] != 1 || reason < 1 || reason > 4 || present > 1) {
      return null;
    }
    final data = ByteData.sublistView(payload);
    final counts = List<int>.generate(6, (i) => data.getUint32(3 + 4 * i));
    if (present == 0 && counts.any((n) => n != 0)) return null;
    return (reason: reason, counters: present == 1 ? counts : null);
  }

  /// Bounded local stage observations. No identity, address or key bytes.
  ({int stage, int kind, List<int> values})? get keyDiagnosticDetail {
    if (kind != VeilEventKind.keyDiagnosticDetail ||
        payload.length != 31 ||
        payload[0] != 1) return null;
    final stage = payload[1];
    final type = payload[2];
    final data = ByteData.sublistView(payload);
    final values = List<int>.generate(7, (i) => data.getUint32(3 + 4 * i));
    bool zeroFrom(int i) => values.skip(i).every((v) => v == 0);
    final valid = switch (type) {
      1 => stage >= 1 &&
          stage <= 3 &&
          values[1] <= values[0] &&
          values[2] + values[3] + values[4] + values[5] == values[1] &&
          values[6] <= values[2],
      2 => stage >= 1 &&
          stage <= 3 &&
          values[1] <= values[0] &&
          values[2] <= values[1] &&
          zeroFrom(3),
      3 => stage == 1 && values[0] <= 1 && values[1] <= 1 && zeroFrom(2),
      4 => stage == 4 &&
          values[1] <= 7 &&
          values[2] <= 1 &&
          values[3] <= values[2] &&
          zeroFrom(4),
      5 => stage == 3 && values[0] >= 1 && values[0] <= 6 && zeroFrom(1),
      _ => false,
    };
    return valid ? (stage: stage, kind: type, values: values) : null;
  }

  /// Cumulative local SDK queue outcomes and terminal connection reason.
  /// No identities or payload data; not a remote delivery receipt.
  ({int endReason, List<int> counters})? get sdkReceiveStatus {
    if (kind != VeilEventKind.sdkReceiveStatus ||
        payload.length != 26 ||
        payload[0] != 1 ||
        payload[1] > 8) return null;
    final data = ByteData.sublistView(payload);
    final counters = List<int>.generate(6, (i) => data.getUint32(2 + 4 * i));
    // All counters saturate independently at u32::MAX.
    final total = counters.skip(1).fold<int>(0, (a, b) => a + b);
    if (counters[0] != (total > 0xffffffff ? 0xffffffff : total)) return null;
    return (endReason: payload[1], counters: counters);
  }

  /// Daemon-side local queue refusal totals; no message identifiers.
  List<int>? get ipcDeliveryStatus {
    if (kind != VeilEventKind.ipcDeliveryStatus ||
        payload.length != 17 || payload[0] != 1) return null;
    final bytes = ByteData.sublistView(payload);
    return List<int>.generate(4, (i) => bytes.getUint32(1 + 4 * i));
  }

  /// Node-wide aggregate routing/terminal delivery stages. No identifiers.
  List<int>? get deliveryDiagnostic {
    if (kind != VeilEventKind.deliveryDiagnostic ||
        payload.length != 81 || payload[0] != 1) return null;
    final bytes = ByteData.sublistView(payload);
    return List<int>.generate(20, (i) => bytes.getUint32(1 + 4 * i));
  }

  /// Fixed aggregate open and signed recovery feedback counters.
  List<int>? get ratchetDiagnostic {
    if (kind != VeilEventKind.ratchetDiagnostic ||
        payload.length != 97 || payload[0] != 1) {
      return null;
    }
    final bytes = ByteData.sublistView(payload);
    return List<int>.generate(24, (i) => bytes.getUint32(1 + 4 * i));
  }

  /// Convenience: decode `MOBILE_TIER_CHANGED` payload as a tier byte.
  /// Returns `null` if mismatched.
  MobileBackgroundMode? get tierAfterChange {
    if (kind != VeilEventKind.mobileTierChanged || payload.isEmpty) {
      return null;
    }
    final byte = payload[0];
    for (final m in MobileBackgroundMode.values) {
      if (m.wireByte == byte) return m;
    }
    return null;
  }

  /// Convenience: decode `MAILBOX_DRAINED` payload as a `u32 BE` blob
  /// count (number of blobs delivered by the just-completed mailbox
  /// fetch).  Returns `null` if [kind] is not
  /// [VeilEventKind.mailboxDrained] or the payload is malformed.
  ///
  /// Background-handlers typically await this event with a timeout (e.g.,
  /// iOS BGProcessingTask's ~30 s budget): event arrives → call
  /// `setTaskCompleted(success: true)`; budget expires → fall back.
  int? get drainedCount {
    if (kind != VeilEventKind.mailboxDrained || payload.length < 4) {
      return null;
    }
    return (payload[0] << 24)
        | (payload[1] << 16)
        | (payload[2] << 8)
        | payload[3];
  }

  @override
  String toString() => 'VeilEvent(kind=$kind, rawKind=$rawKind, payloadLen=${payload.length})';
}

/// Status return from a mailbox PUT operation.  Mirrors
/// `veil_proto::MailboxPutStatus` on the wire (bytes 0..8).
///
/// Values ≥ [stored] represent a structured outcome from the daemon;
/// negative codes (transport / argument errors) are surfaced through
/// [VeilException].
enum MailboxPutStatus {
  /// Blob accepted and stored.  [MailboxPutResult.evicted] may indicate
  /// older blobs the relay dropped to fit.
  stored(ffi.veilMailboxPutStored),

  /// Same `(receiver_id, content_id)` is already present — no-op,
  /// caller can treat as success.
  duplicate(ffi.veilMailboxPutDuplicate),

  /// Receiver's per-receiver byte quota would be exceeded.
  quotaPerReceiver(ffi.veilMailboxPutQuotaPerReceiver),

  /// Relay's global byte quota is full.
  quotaGlobal(ffi.veilMailboxPutQuotaGlobal),

  /// Per-source rate limit triggered.
  rateLimited(ffi.veilMailboxPutRateLimited),

  /// Targeted node is not configured as a mailbox relay.
  notRelay(ffi.veilMailboxPutNotRelay),

  /// Relay requires capability tokens but this PUT had none.  Caller
  /// should re-fetch the receiver's RendezvousAd, extract the
  /// per-replica `capability_token`, and retry with it.
  capabilityRequired(ffi.veilMailboxPutCapabilityRequired),

  /// Supplied capability token decoded but failed verification
  /// (expired, wrong receiver, bad signature, or wrong relay binding
  /// for the targeted replica).
  capabilityInvalid(ffi.veilMailboxPutCapabilityInvalid),

  /// Per-sender byte cap exceeded on the relay (`sender_id` writes
  /// more than its share).
  quotaPerSender(ffi.veilMailboxPutQuotaPerSender),

  /// Forward-compat: daemon returned a status byte we don't recognise.
  unknown(-1);

  const MailboxPutStatus(this.wireByte);
  final int wireByte;

  /// Map a wire byte from the FFI surface back to an enum value.
  /// Unrecognised bytes yield [MailboxPutStatus.unknown] — the consumer
  /// can still inspect the raw byte through whatever logged it.
  static MailboxPutStatus fromWire(int b) {
    for (final s in values) {
      if (s.wireByte == b) return s;
    }
    return MailboxPutStatus.unknown;
  }
}

/// Result of a mailbox PUT operation.
class MailboxPutResult {
  const MailboxPutResult({required this.status, required this.evicted});

  /// Structured daemon outcome.
  final MailboxPutStatus status;

  /// On [MailboxPutStatus.stored], count of older blobs the relay had
  /// to evict to fit this one.  Zero on other statuses.
  final int evicted;

  @override
  String toString() => 'MailboxPutResult(status=$status, evicted=$evicted)';
}

/// One blob fetched from the daemon's local mailbox.
class MailboxBlob {
  const MailboxBlob({
    required this.senderId,
    required this.contentId,
    required this.depositedAt,
    required this.data,
  });

  /// 32-byte BLAKE3 of the depositing node's signing pubkey.
  final Uint8List senderId;

  /// 32-byte content identifier (typically BLAKE3 of the blob body).
  final Uint8List contentId;

  /// Unix-seconds timestamp the relay stamped at deposit time.
  final int depositedAt;

  /// Encrypted application payload — the receiver decrypts using its
  /// own keys (veil-mailbox does NOT decrypt at the relay layer).
  final Uint8List data;
}

/// One rendezvous replica advertised for a receiver (push wake-HMAC
/// end-to-end).  Returned by [VeilMailbox.lookupRendezvousReplicas];
/// senders use it to deposit a blob via [VeilMailbox.put] together
/// with the matching [pushEnvelope] / [capabilityToken] /
/// [wakeHmacEnvelope] so the relay can fire an authenticated wake-push.
class RendezvousReplica {
  const RendezvousReplica({
    required this.relayNodeId,
    required this.validUntilUnix,
    required this.pushEnvelope,
    required this.capabilityToken,
    required this.wakeHmacEnvelope,
    this.rendezvousKemAlgo = 0,
    this.rendezvousKemPk = const [],
  });

  /// 32-byte node_id of the relay hosting this replica.
  final Uint8List relayNodeId;

  /// Unix-seconds expiry — the replica entry is stale past this point
  /// and senders should re-look-up rather than deposit against it.
  final int validUntilUnix;

  /// Sealed FCM/APNs push envelope (opaque to the sender); pass through
  /// to [VeilMailbox.put]'s `pushEnvelope`.  Empty when the receiver
  /// published no push envelope for this replica.
  final Uint8List pushEnvelope;

  /// Receiver-signed capability token for this replica; pass through to
  /// [VeilMailbox.put]'s `capabilityToken`.  Empty when the replica's
  /// relay does not require capability tokens.
  final Uint8List capabilityToken;

  /// Sealed wake-HMAC envelope (opaque to the sender); pass through to
  /// [VeilMailbox.put]'s `wakeHmacEnvelope`.  Empty when the receiver
  /// published no wake-HMAC envelope for this replica.
  final Uint8List wakeHmacEnvelope;

  /// KEM algorithm tag for [rendezvousKemPk] (`0` = X25519).
  final int rendezvousKemAlgo;

  /// The relay's KEM public key from the resolved v5 RendezvousAd or a
  /// newer verified directory record for that relay. The sender passes it
  /// as `targetX25519Pk` to
  /// [VeilClient.sendAnonymousDirect] to anonymously deposit a mailbox PUT at
  /// this relay's `(relayNodeId, MAILBOX_APP_ID, PUT_ENDPOINT)`. Empty for
  /// pre-v5 ads / no advertised key (fall back to the live rendezvous path).
  final List<int> rendezvousKemPk;

  @override
  String toString() =>
      'RendezvousReplica(relayNodeId=<${relayNodeId.length}B>, '
      'validUntilUnix=$validUntilUnix, pushLen=${pushEnvelope.length}, '
      'capLen=${capabilityToken.length}, wakeLen=${wakeHmacEnvelope.length}, '
      'kemAlgo=$rendezvousKemAlgo, kemPkLen=${rendezvousKemPk.length})';
}

/// Result wire byte from a bootstrap-invite consume (Epic 489.7).
/// Mirrors `veil_proto::JoinBootstrapStatus`.
enum JoinBootstrapStatus {
  /// Invite accepted, peer is now registered for outbound dial.
  ok(ffi.veilJoinOk),

  /// URI failed plain / encrypted / signed decoding.  Could be typo
  /// or wrong invite-protocol version (e.g. ancient invite from a
  /// pre-v3 daemon).
  invalidUri(ffi.veilJoinInvalidUri),

  /// Invite is encrypted but caller passed no passphrase.  UI should
  /// prompt and retry with the user-supplied secret.
  passwordRequired(ffi.veilJoinPasswordRequired),

  /// Caller supplied a passphrase that failed Argon2id verify.  UI
  /// should re-prompt — wrong passphrases are indistinguishable from
  /// "expired key", so guidance should suggest checking case / spaces.
  passwordWrong(ffi.veilJoinPasswordWrong),

  /// Invite was signed but the signature didn't verify against the
  /// `expectedIssuerPk` (or the invite was tampered).  Refusal-to-pair
  /// — do NOT prompt the user to "try again" with the same URI.
  signatureInvalid(ffi.veilJoinSignatureInvalid),

  /// Daemon-side I/O or RPC failure — typically transient.  UI can
  /// suggest "check connection and retry".
  internalError(ffi.veilJoinInternalError),

  /// Peer was already registered before this call (idempotent re-pair).
  /// Treat as success in most UIs — the `node_id` field is still
  /// populated correctly.
  alreadyRegistered(ffi.veilJoinAlreadyRegistered),

  /// Forward-compat: daemon returned a status byte we don't recognise.
  unknown(-1);

  const JoinBootstrapStatus(this.wireByte);
  final int wireByte;

  static JoinBootstrapStatus fromWire(int b) {
    for (final s in values) {
      if (s.wireByte == b) return s;
    }
    return JoinBootstrapStatus.unknown;
  }
}

/// Structured outcome of one explicit call-path hole-punch attempt
/// ([VeilClient.attemptP2PHolePunch], real-P2P epic Stage B).  Mirrors
/// `veil_proto::hole_punch_status`; every value names the exact stage
/// that ended the attempt so the transport badge and logs can show the
/// real reason instead of a generic failure.
enum VeilHolePunchStatus {
  /// A live direct session to the peer exists (it already did —
  /// idempotent success — or the punched QUIC session just registered).
  /// `peerPnetStatus().admitted` flips the standard way.
  connected(ffi.veilHolePunchConnected),

  /// NAT traversal disabled or no usable UDP reflector endpoint known.
  noReflector(ffi.veilHolePunchNoReflector),

  /// Candidate/token exchange through the Veil coordinator did not
  /// complete inside the budget.
  signalingTimeout(ffi.veilHolePunchSignalingTimeout),

  /// No usable local UDP mapping, or the peer offered no public
  /// server-reflexive candidate.
  mappingUnusable(ffi.veilHolePunchMappingUnusable),

  /// Simultaneous punch packets never converged before the deadline.
  punchTimeout(ffi.veilHolePunchPunchTimeout),

  /// Punch converged but same-socket QUIC promotion or the session
  /// handshake on the punched connection failed.
  quicFailed(ffi.veilHolePunchQuicFailed),

  /// Refused: the daemon runs under an anonymity posture (onion-service
  /// boot) — a punch would disclose its real external address.
  refusedAnonymous(ffi.veilHolePunchRefusedAnonymous),

  /// The node_id is not a registered peer of the daemon — exchange
  /// endpoints (bootstrap join) before attempting a punch.
  unknownPeer(ffi.veilHolePunchUnknownPeer),

  /// The daemon has no hole-punch driver wired (older/partial build).
  unsupported(ffi.veilHolePunchUnsupported),

  /// The daemon could not read its own config to answer the request.
  configUnavailable(ffi.veilHolePunchConfigUnavailable),

  /// Forward-compat: daemon returned a status byte we don't recognise.
  unknown(-1);

  const VeilHolePunchStatus(this.wireByte);
  final int wireByte;

  static VeilHolePunchStatus fromWire(int b) {
    for (final s in values) {
      if (s.wireByte == b) return s;
    }
    return VeilHolePunchStatus.unknown;
  }
}

/// Status return from [VeilClient.createBootstrapInvite] (Epic
/// 489.7 generator side).  Mirrors `veil_proto::create_invite_status`.
enum CreateBootstrapInviteStatus {
  /// Invite assembled and encoded.  [CreateBootstrapInviteResult.uri] is
  /// populated.
  ok(ffi.veilCreateInviteOk),

  /// Daemon's config has no `[identity]` or no `[[listen]]` entry.
  /// Detail names which.  Surface as a setup-required nudge in the
  /// UI ("run identity create first").
  notConfigured(ffi.veilCreateInviteNotConfigured),

  /// Caller-supplied password failed validation (empty / oversized).
  /// UI should re-prompt with a strength hint.
  badPassword(ffi.veilCreateInviteBadPassword),

  /// Daemon-internal failure (encode error, hybrid identity on encrypted
  /// path, …).  Surface as a transient retry suggestion.
  internalError(ffi.veilCreateInviteInternalError),

  /// Forward-compat: daemon returned a status byte we don't recognise.
  unknown(-1);

  const CreateBootstrapInviteStatus(this.wireByte);
  final int wireByte;

  static CreateBootstrapInviteStatus fromWire(int b) {
    for (final s in values) {
      if (s.wireByte == b) return s;
    }
    return CreateBootstrapInviteStatus.unknown;
  }
}

/// Outcome of [VeilClient.createBootstrapInvite].
class CreateBootstrapInviteResult {
  const CreateBootstrapInviteResult({
    required this.status,
    required this.uri,
    this.detail,
  });

  /// Structured daemon outcome.
  final CreateBootstrapInviteStatus status;

  /// Encoded invite URI on success (empty on any non-OK status).
  final String uri;

  /// Human-readable detail (best-effort UTF-8); typically empty on
  /// success, populated with daemon's diagnostic text on errors.
  final String? detail;

  @override
  String toString() => 'CreateBootstrapInviteResult(status=$status, '
      'uriLen=${uri.length}, detail=${detail ?? "<none>"})';
}

/// Status return from Source-side multi-device pairing ops
/// (Epic 489.8).  Mirrors `veil_proto::pair_source_status`.
enum PairSourceStatus {
  /// Operation succeeded.
  ok(ffi.veilPairSourceOk),

  /// Daemon has no sovereign identity OR caller did not supply
  /// a master_password to decrypt `master.enc`.  Detail names which.
  notConfigured(ffi.veilPairSourceNotConfigured),

  /// A Source ceremony is already in progress; cancel it OR wait for
  /// timeout before issuing a new `createInvite`.
  alreadyInProgress(ffi.veilPairSourceAlreadyInProgress),

  /// Daemon-internal failure (encode error, master.enc decrypt fail,
  /// I/O error on persist, …).
  internalError(ffi.veilPairSourceInternalError),

  /// Ceremony state mismatch — e.g. `handleHello` without prior
  /// `createInvite`, or `handleConfirm` without prior `handleHello`.
  wrongState(ffi.veilPairSourceWrongState),

  /// `handleHello`: Target's Hello payload failed MAC / pair_secret
  /// correlation (most common cause: stale QR scan).
  badHello(ffi.veilPairSourceBadHello),

  /// `handleConfirm`: Target reported user aborted (codes didn't
  /// match).  Caller MUST drop the in-progress IdentityKey.
  userAborted(ffi.veilPairSourceUserAborted),

  /// `handleConfirm`: Confirm proof failed verification.
  badConfirm(ffi.veilPairSourceBadConfirm),

  /// Forward-compat: daemon returned a status byte we don't recognise.
  unknown(-1);

  const PairSourceStatus(this.wireByte);
  final int wireByte;

  static PairSourceStatus fromWire(int b) {
    for (final s in values) {
      if (s.wireByte == b) return s;
    }
    return PairSourceStatus.unknown;
  }
}

/// Status return from Target-side ops (Epic 489.8).  Mirrors
/// `veil_proto::pair_target_status`.
enum PairTargetStatus {
  ok(ffi.veilPairTargetOk),
  badUri(ffi.veilPairTargetBadUri),
  expired(ffi.veilPairTargetExpired),
  alreadyInProgress(ffi.veilPairTargetAlreadyInProgress),
  badCert(ffi.veilPairTargetBadCert),
  wrongState(ffi.veilPairTargetWrongState),
  internalError(ffi.veilPairTargetInternalError),
  unknown(-1);

  const PairTargetStatus(this.wireByte);
  final int wireByte;

  static PairTargetStatus fromWire(int b) {
    for (final s in values) {
      if (s.wireByte == b) return s;
    }
    return PairTargetStatus.unknown;
  }
}

/// Result of [VeilClient.pairSourceCreateInvite].
class PairCreateInviteResult {
  const PairCreateInviteResult({
    required this.status,
    required this.uri,
    this.detail,
  });
  final PairSourceStatus status;

  /// Pairing URI to QR-encode + show to target user.  Empty on error.
  final String uri;

  /// Daemon-side advisory message (e.g. "ttl expired", "master.enc
  /// not found").
  final String? detail;
}

/// Result for `handleHello` / `handleCert` ops — carries OOB code +
/// optional response bytes (Source.handleHello returns Cert;
/// Target.handleCert returns no response bytes — only OOB).
class PairOobResult {
  const PairOobResult({
    required this.statusByte,
    required this.oobCode,
    required this.responseBytes,
    this.detail,
  });

  /// Raw wire byte — caller decodes to `PairSourceStatus` (for source
  /// ops) or `PairTargetStatus` (for target ops).
  final int statusByte;

  /// 6-character ASCII OOB code (empty string on error).  User
  /// visually compares against the peer's screen.
  final String oobCode;

  /// Source.handleHello → Cert bytes; Target.handleCert → empty.
  final Uint8List responseBytes;

  final String? detail;
}

/// Status-only reply (Source.handleConfirm).
class PairStatusResult {
  const PairStatusResult({
    required this.status,
    this.detail,
  });
  final PairSourceStatus status;
  final String? detail;
}

/// Result carrying status + opaque bytes (Target.consumeUri →
/// Hello; Target.buildConfirm → Confirm).
class PairFrameResult {
  const PairFrameResult({
    required this.status,
    required this.bytes,
    this.detail,
  });
  final PairTargetStatus status;
  final Uint8List bytes;
  final String? detail;
}

/// Outcome of [VeilClient.joinBootstrapUri].
class JoinBootstrapResult {
  const JoinBootstrapResult({
    required this.status,
    required this.peerNodeId,
    this.detail,
  });

  /// Structured daemon outcome.
  final JoinBootstrapStatus status;

  /// 32-byte BLAKE3 hash of the new peer's signing pubkey.  Zero-filled
  /// when [status] is a terminal failure (invalidUri / signatureInvalid /
  /// internalError) — daemon couldn't extract a node_id from a
  /// failed-decode invite.
  final Uint8List peerNodeId;

  /// Free-form daemon-side message — typically empty on success, fills
  /// with decode-error details on failure (e.g. "version 1 invite, daemon
  /// supports v3+").
  final String? detail;

  @override
  String toString() =>
      'JoinBootstrapResult(status=$status, peerNodeId=<${peerNodeId.length}B>, '
      'detail=${detail ?? "<none>"})';
}

/// How much this device actually KNOWS about a delivery's [IncomingMessage
/// .srcNodeId], as opposed to what the frame merely claimed.
///
/// Mirrors veil's `SenderProvenance`: the node decides this where the claim
/// turns into an identity (audit X/V-01) and carries it to the app as the
/// trailing byte of `AppDeliverPayload` and as the `provenance` argument of the
/// recv callback. Before it existed, every delivery path put the same untyped
/// 32 bytes in front of the app, so a contact's message and a stranger's frame
/// that merely NAMED that contact were indistinguishable — and there is no peer
/// allow-list, so any node on the network could send the latter.
///
/// The levels are a hierarchy of evidence, not of importance. Only [claimed]
/// means "nothing at all stands behind this name".
enum SenderProvenance {
  /// Nothing corroborates the claim. NEVER a basis for an authorization
  /// decision — and not a synonym for "hostile": this is the normal, correct
  /// level for the anonymous meta-E2E path and for anything relayed. ML-KEM
  /// seals to a PUBLISHED key, so it buys confidentiality and never origin;
  /// anyone can name anyone. An anonymous message from a stranger is a
  /// supported thing. A stranger wearing a contact's name is not.
  claimed(ffi.veilProvenanceClaimed),

  /// The message never left this device; `srcNodeId` is our own node id.
  localIpc(ffi.veilProvenanceLocalIpc),

  /// `srcNodeId` is the authenticated session peer that handed us the frame —
  /// the sender speaking for itself, not a name carried through it.
  sessionPeer(ffi.veilProvenanceSessionPeer),

  /// `srcNodeId` is proven by a signature over this very message, checked
  /// against the sender's identity document.
  signed(ffi.veilProvenanceSigned);

  const SenderProvenance(this.wireByte);

  /// The byte veil puts on the wire / passes across the FFI boundary.
  final int wireByte;

  /// Parse veil's wire byte. Anything unrecognised reads as [claimed] — the
  /// fail-closed direction, and the only safe one: a reader that does not
  /// understand some future level must treat the identity as unverified, never
  /// as proven. There is deliberately no `unknown` value; "I could not read
  /// the evidence" and "there was no evidence" must lead to the same decision.
  static SenderProvenance fromWire(int byte) => switch (byte) {
        ffi.veilProvenanceLocalIpc => localIpc,
        ffi.veilProvenanceSessionPeer => sessionPeer,
        ffi.veilProvenanceSigned => signed,
        _ => claimed,
      };

  /// Whether something the sender could not choose backs the name up, so a
  /// decision may rest on it. False for [claimed] alone.
  bool get isAuthenticated => this != SenderProvenance.claimed;
}

/// Inbound datagram delivered to a bound [AppHandle].
class IncomingMessage {
  const IncomingMessage({
    required this.srcNodeId,
    required this.srcAppId,
    required this.data,
    this.replyId = 0,
    this.provenance = SenderProvenance.claimed,
    this.srcDevice,
  });

  /// 32-byte BLAKE3 hash of the originating node's signing pubkey.
  ///
  /// A NAME, not yet an identity — read [provenance] before treating it as
  /// one.
  final Uint8List srcNodeId;

  /// What this device knows about [srcNodeId] (audit X/V-01). Defaults to
  /// [SenderProvenance.claimed] on purpose: a construction site that says
  /// nothing has, by definition, verified nothing, and the default must be the
  /// one that cannot be mistaken for proof.
  final SenderProvenance provenance;

  /// 32-byte deterministic identifier of the originating endpoint.
  final Uint8List srcAppId;

  /// Application payload bytes.
  final Uint8List data;

  /// Opaque reply handle: non-zero when this message arrived over the
  /// authenticated anonymous transport WITH a one-time reply block attached.
  /// The daemon can route a reply back over the original sender's rendezvous
  /// path with no public ad on either side. `0` means "not repliable" (a plain
  /// send, or an authenticated send without a reply block). Single-use and
  /// TTL-bounded daemon-side.
  final int replyId;

  /// The DEVICE this came from, when the node proved one (a direct session
  /// proves its peer device). [srcNodeId] names an identity — a family of
  /// devices; this names which member to ANSWER, so an acknowledgement reaches
  /// the device waiting for it. For replies only, never for authorization.
  /// Null when the path could not say.
  final Uint8List? srcDevice;
}

/// Exception raised from the high-level Dart API on FFI failures.
class VeilException implements Exception {
  VeilException(this.message, {this.code = ffi.veilErr});
  final String message;
  final int code;
  bool get isClosed => code == ffi.veilErrClosed;

  @override
  String toString() => 'VeilException(code=$code): $message';
}

/// Outcome of [VeilPush.verifyWakePayload] (Epic 489.10 slice 4.3.3).
///
/// Distinct values for each failure mode so receivers can surface
/// each differently — operators care about clock-skew rate as a
/// separate metric from active forging attempts.
///
/// Receiver's `handleWakeup` flow:
///   * [valid] — proceed to drain mailbox + foreground promotion.
///   * [tamperedOrForged] / [expired] / [malformedLength] — silent
///     no-op (defeats presence oracle); optionally log metric.
///   * [unknown] — forward-compat fallback for future verdict values.
enum WakePayloadVerdict {
  valid(ffi.veilWakeVerdictValid),
  tamperedOrForged(ffi.veilWakeVerdictTampered),
  expired(ffi.veilWakeVerdictExpired),
  malformedLength(ffi.veilWakeVerdictMalformed),
  /// Forward-compat: FFI returned a verdict byte the Dart binding
  /// does not recognise.  Should be treated as a silent failure
  /// (do not drain).
  unknown(-1);

  const WakePayloadVerdict(this.wireByte);
  final int wireByte;

  static WakePayloadVerdict fromWire(int b) {
    for (final v in values) {
      if (v.wireByte == b) return v;
    }
    return WakePayloadVerdict.unknown;
  }
}
