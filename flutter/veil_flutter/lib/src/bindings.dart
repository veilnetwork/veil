// Raw FFI bindings to veilclient-ffi (C ABI, hand-written).
//
// Mirrors `crates/veilclient-ffi/src/lib.rs` — keep in lockstep when the
// C surface evolves.  Higher-level Dart wrappers in `client.dart` build on
// these typedefs and avoid surfacing raw `Pointer<…>` types to consumers.
//
// The SIGNATURES below are still hand-written and still have to be kept in
// lockstep by hand — but the library refuses to load at all unless its ABI
// contract hash matches what these bindings were generated against, so a
// signature that has drifted fails at load rather than at the first call
// (see `native.dart`).  The VALUES below are no longer hand-written: every
// numeric constant comes from `abi_contract.dart`, which is generated from
// the same header, because a restated number drifts silently — this file
// carried a payload ceiling 256 bytes above the native one for exactly that
// reason (report7 V-07).

import 'dart:ffi';

import 'package:ffi/ffi.dart' show Utf8, Utf8Pointer;

import 'abi_contract.dart' as abi;
import 'native.dart';

// ── Status codes ─────────────────────────────────────────────────────────────

const int veilOk = abi.veilOk;
const int veilErr = abi.veilErr;
const int veilErrInvalidArg = abi.veilErrInvalidArg;
const int veilErrClosed = abi.veilErrClosed;
const int veilErrReentrant = abi.veilErrReentrant;

/// Per-call payload cap shared by datagram + stream write/read primitives.
/// `VEIL_MAX_DATA_LEN` — note this is 16 MiB MINUS 256 bytes of IPC framing
/// headroom, not a round 16 MiB.  Hand-written as the round number here, it
/// accepted 256 bytes that a dozen Rust checks then rejected.
const int veilMaxDataLen = abi.veilMaxDataLen;

// ── Mailbox ceilings ────────────────────────────────────────────────────────

/// Total payload bytes one mailbox fetch batch can return — the size of the
/// `blob_buf` [veilMailboxFetchInto] needs.  The daemon cuts a batch here, so
/// a buffer of exactly this size is correct for every backlog; sizing it from
/// anything else is a guess, and the guess used to be short (report7 V-01).
const int veilMailboxMaxFetchBytes = abi.veilMailboxMaxFetchBytes;

/// Records one mailbox fetch batch can return — the descriptor-slot count.
const int veilMailboxMaxFetchCount = abi.veilMailboxMaxFetchCount;

/// Largest blob the relay accepts in a single PUT.  NOT [veilMaxDataLen],
/// which is sixteen times larger and bounds a different surface.
const int veilMailboxMaxBlobBytes = abi.veilMailboxMaxBlobBytes;

// ── Network kind enum (veil_proto::NetworkKind wire bytes) ────────────────

const int veilNetOffline = abi.veilNetOffline;
const int veilNetWifi = abi.veilNetWifi;
const int veilNetCellular = abi.veilNetCellular;
const int veilNetEthernet = abi.veilNetEthernet;
const int veilNetUnknown = abi.veilNetUnknown;

// ── Mobile background tier (MobileBackgroundMode wire bytes) ─────────────────

const int veilBgForeground = abi.veilBgForeground;
const int veilBgActive = abi.veilBgActive;
const int veilBgLowPower = abi.veilBgLowpower;

// ── Push-event kind constants (mirror veil_proto::event_kind) ─────────────

const int veilEventSessionsChanged = abi.veilEventSessionsChanged;
const int veilEventMobileTierChanged = abi.veilEventMobileTierChanged;
const int veilEventIdentityRotated = abi.veilEventIdentityRotated;
const int veilEventMailboxDrained = abi.veilEventMailboxDrained;
const int veilEventMailboxWake = abi.veilEventMailboxWake;

// ── Wake-HMAC constants + verdict codes (Epic 489.10 slice 4.3.3) ────────────

const int veilWakeVerdictValid = abi.veilWakeVerdictValid;
const int veilWakeVerdictTampered = abi.veilWakeVerdictTampered;
const int veilWakeVerdictExpired = abi.veilWakeVerdictExpired;
const int veilWakeVerdictMalformed = abi.veilWakeVerdictMalformed;
const int veilWakeHmacKeyLen = abi.veilWakeHmacKeyLen;
const int veilWakePayloadLen = abi.veilWakePayloadLen;

// ── Opaque pointer types ─────────────────────────────────────────────────────

final class VeilHandle extends Opaque {}

final class VeilApp extends Opaque {}

final class VeilStreamFfi extends Opaque {}

final class VeilSovereignSigner extends Opaque {}

// ── Callback typedefs ────────────────────────────────────────────────────────

// `provenance` (X/V-01) is what the node KNOWS about `srcNodeId`, as one of the
// veilProvenance* bytes below. It rides next to the 32 bytes it qualifies
// because it is a property OF them: without it a contact's message and a
// stranger's frame that merely NAMED that contact reach Dart identically.
typedef VeilRecvCbNative = Void Function(
  Pointer<Void> user,
  Pointer<Uint8> srcNodeId,
  Pointer<Uint8> srcAppId,
  Uint8 provenance,
  Uint64 replyId,
  Pointer<Uint8> data,
  IntPtr len,
);
typedef VeilRecvCb = void Function(
  Pointer<Void> user,
  Pointer<Uint8> srcNodeId,
  Pointer<Uint8> srcAppId,
  int provenance,
  int replyId,
  Pointer<Uint8> data,
  int len,
);

// v2 adds `srcDevice`: the DEVICE the node proved the datagram came from
// (NULL when it could not say), so an answer can go to the member of the
// sender's family that is waiting for it. The buffer is
// `[srcNodeId(32) | srcAppId(32) | srcDevice(32) | data]`, freed as
// `96 + len` — not v1's `64 + len`.
typedef VeilRecvCbV2Native = Void Function(
  Pointer<Void> user,
  Pointer<Uint8> srcNodeId,
  Pointer<Uint8> srcAppId,
  Pointer<Uint8> srcDevice,
  Uint8 provenance,
  Uint64 replyId,
  Pointer<Uint8> data,
  IntPtr len,
);

// ── Sender provenance wire bytes (X/V-01) ───────────────────────────────────
// Mirror of veil's `SenderProvenance` discriminants and of the
// `VEIL_PROVENANCE_*` constants in veil_ffi.h. `SenderProvenance.fromWire`
// (types.dart) is the only thing that should read these directly; anything
// unrecognised must fail closed to [veilProvenanceClaimed].
const int veilProvenanceClaimed = abi.veilProvenanceClaimed;
const int veilProvenanceLocalIpc = abi.veilProvenanceLocalIpc;
const int veilProvenanceSessionPeer = abi.veilProvenanceSessionPeer;
const int veilProvenanceSigned = abi.veilProvenanceSigned;

typedef VeilEventCbNative = Void Function(
  Pointer<Void> user,
  Uint8 kind,
  Pointer<Uint8> payload,
  IntPtr payloadLen,
);
typedef VeilEventCb = void Function(
  Pointer<Void> user,
  int kind,
  Pointer<Uint8> payload,
  int payloadLen,
);

// Per-peer iteration callback for `veil_peers_list`. Invoked synchronously,
// once per peer, for the duration of the call only — copy out anything kept.
// node_id is 32 bytes; state/direction are wire bytes (VEIL_PEER_STATE_* /
// VEIL_PEER_DIR_*); transport is a UTF-8 URI (NOT NUL-terminated; use len);
// caps is the handshake capability bitset (VEIL_PEER_CAP_*) or -1 if unknown.
typedef VeilPeerCbNative = Void Function(
  Pointer<Void> user,
  Pointer<Uint8> nodeId,
  Uint8 state,
  Uint8 direction,
  Pointer<Uint8> transport,
  IntPtr transportLen,
  Int32 caps,
);
typedef VeilPeerCb = void Function(
  Pointer<Void> user,
  Pointer<Uint8> nodeId,
  int state,
  int direction,
  Pointer<Uint8> transport,
  int transportLen,
  int caps,
);

// Wire-byte session-state values for VeilPeerCb.state (mirrors veil_ffi.h).
const int veilPeerStateConnecting = abi.veilPeerStateConnecting;
const int veilPeerStateActive = abi.veilPeerStateActive;
const int veilPeerStateClosed = abi.veilPeerStateClosed;
const int veilPeerStateUnknown = abi.veilPeerStateUnknown;

// Wire-byte direction values for VeilPeerCb.direction.
const int veilPeerDirInbound = abi.veilPeerDirInbound;
const int veilPeerDirOutbound = abi.veilPeerDirOutbound;

// Capability bit for VeilPeerCb.caps.
const int veilPeerCapAnonymityRelay = abi.veilPeerCapAnonymityRelay;

// ── C-function lookups ───────────────────────────────────────────────────────

final void Function(Pointer<Utf8>) veilFreeString = nativeLib
    .lookup<NativeFunction<Void Function(Pointer<Utf8>)>>('veil_free_string')
    .asFunction();

// Explicit-length text ABI: native takes (ptr, len); the Dart wrapper keeps a
// `Pointer<Utf8>` arg (from `toNativeUtf8()`) and forwards its byte pointer +
// `.length` so call sites are unchanged. (Utf8 `.length` is strlen — excludes
// the NUL — which is exactly the content byte count the native side reads.)
final Pointer<VeilHandle> Function(Pointer<Uint8>, int, Pointer<Pointer<Utf8>>)
    _connectNative = nativeLib
        .lookup<
            NativeFunction<
                Pointer<VeilHandle> Function(
                  Pointer<Uint8>,
                  IntPtr,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_connect')
        .asFunction();

Pointer<VeilHandle> veilConnect(
  Pointer<Utf8> socketPath,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _connectNative(socketPath.cast<Uint8>(), socketPath.length, errOut);

final void Function(Pointer<VeilHandle>) veilClose = nativeLib
    .lookup<NativeFunction<Void Function(Pointer<VeilHandle>)>>(
      'veil_close',
    )
    .asFunction();

final Pointer<VeilApp> Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  int,
  Pointer<Pointer<Utf8>>,
) _bindNative = nativeLib
    .lookup<
        NativeFunction<
            Pointer<VeilApp> Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Uint32,
              Pointer<Pointer<Utf8>>,
            )>>('veil_bind')
    .asFunction();

Pointer<VeilApp> veilBind(
  Pointer<VeilHandle> handle,
  Pointer<Utf8> namespace,
  Pointer<Utf8> name,
  int endpointId,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _bindNative(handle, namespace.cast<Uint8>(), namespace.length,
        name.cast<Uint8>(), name.length, endpointId, errOut);

final Pointer<VeilApp> Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  int,
  Pointer<Pointer<Utf8>>,
) _bindNamedNative = nativeLib
    .lookup<
        NativeFunction<
            Pointer<VeilApp> Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Uint32,
              Pointer<Pointer<Utf8>>,
            )>>('veil_bind_named')
    .asFunction();

Pointer<VeilApp> veilBindNamed(
  Pointer<VeilHandle> handle,
  Pointer<Utf8> namespace,
  Pointer<Utf8> name,
  int endpointId,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _bindNamedNative(handle, namespace.cast<Uint8>(), namespace.length,
        name.cast<Uint8>(), name.length, endpointId, errOut);

final Pointer<VeilApp> Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  int,
  Pointer<Pointer<Utf8>>,
) _bindDeviceScopedNative = nativeLib
    .lookup<
        NativeFunction<
            Pointer<VeilApp> Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Uint32,
              Pointer<Pointer<Utf8>>,
            )>>('veil_bind_device_scoped')
    .asFunction();

/// Bind a stable endpoint under this node's DEVICE id rather than the
/// sovereign identity it publishes. Its own symbol rather than a flag on
/// [veilBindNamed]: this ABI is positional.
Pointer<VeilApp> veilBindDeviceScoped(
  Pointer<VeilHandle> handle,
  Pointer<Utf8> namespace,
  Pointer<Utf8> name,
  int endpointId,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _bindDeviceScopedNative(handle, namespace.cast<Uint8>(), namespace.length,
        name.cast<Uint8>(), name.length, endpointId, errOut);

final int Function(Pointer<VeilApp>, Pointer<Uint8>) veilAppGetAppId = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
            )>>('veil_app_get_app_id')
    .asFunction();

final int Function(Pointer<VeilApp>) veilAppGetEndpointId = nativeLib
    .lookup<NativeFunction<Uint32 Function(Pointer<VeilApp>)>>(
      'veil_app_get_endpoint_id',
    )
    .asFunction();

final void Function(Pointer<VeilApp>) veilAppClose = nativeLib
    .lookup<NativeFunction<Void Function(Pointer<VeilApp>)>>(
      'veil_app_close',
    )
    .asFunction();

/// Send to the OTHER DEVICES of this identity.
///
/// Same shape as [veilSend]; the first id is OUR OWN identity address. Every
/// device of an identity answers to it, so a plain send addressed there is
/// short-circuited into a local delivery that never leaves the machine — right
/// when an app addresses itself, wrong for a device sync. This says which is
/// meant, and the node seals a copy per sibling with ours left out.
final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSendToMyDevices = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send_to_my_devices')
    .asFunction();

final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSend = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send')
    .asFunction();

typedef _ReliableSend = int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
);

_ReliableSend _lookupReliableSend(String symbol) => nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>(symbol)
    .asFunction();

final veilSendBoundedReliable =
    _lookupReliableSend('veil_send_bounded_reliable');

final veilSendRetryViaRelay = _lookupRetryViaRelay();

_ReliableSend? _lookupRetryViaRelay() {
  try {
    return _lookupReliableSend('veil_send_retry_via_relay');
  } on ArgumentError {
    return null;
  }
}

/// Process-local source lane; it is stripped at the daemon boundary.
final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  int,
  int,
  Pointer<Pointer<Utf8>>,
) veilSendOnLocalLane = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Uint8,
              Uint8,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send_on_local_lane')
    .asFunction();

final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSendRealtime = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send_realtime')
    .asFunction();

int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
)? _lookupVeilSendRelayRealtime() {
  try {
    return nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilApp>,
                  Pointer<Uint8>,
                  Pointer<Uint8>,
                  Uint32,
                  Pointer<Uint8>,
                  IntPtr,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_send_relay_realtime')
        .asFunction();
  } on ArgumentError {
    return null;
  }
}

/// Optional for compatibility with mobile packages carrying an older native
/// veilclient ABI. Callers retain the ordinary durable fallback when absent.
final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
)? veilSendRelayRealtime = _lookupVeilSendRelayRealtime();

/// Optional explicit local growth hold; current health and event time differ.
final int Function(Pointer<VeilApp>, int, int, Pointer<Pointer<Utf8>>)?
    veilAppHoldLocalSourceGrowth = _lookupLocalSourceGrowthHold();

int Function(Pointer<VeilApp>, int, int, Pointer<Pointer<Utf8>>)?
    _lookupLocalSourceGrowthHold() {
  try {
    return nativeLib
        .lookup<
                NativeFunction<
                    Int32 Function(Pointer<VeilApp>, Uint64, Uint64,
                        Pointer<Pointer<Utf8>>)>>(
            'veil_app_hold_local_source_growth')
        .asFunction();
  } on ArgumentError {
    return null;
  }
}

/// Local source admission observations; never transmitted to remote peers.
final int Function(Pointer<VeilApp>, int, int, Pointer<Pointer<Utf8>>)?
    veilAppReportLocalSourcePressure = _lookupLocalSourcePressure();

final int Function(Pointer<VeilApp>, int, Pointer<Pointer<Utf8>>)?
    veilAppReportLocalSourceRecoveryProbe = _lookupLocalSourceRecoveryProbe();

int Function(Pointer<VeilApp>, int, Pointer<Pointer<Utf8>>)?
    _lookupLocalSourceRecoveryProbe() {
  try {
    return nativeLib
        .lookup<
                NativeFunction<
                    Int32 Function(
                        Pointer<VeilApp>, Uint64, Pointer<Pointer<Utf8>>)>>(
            'veil_app_report_local_source_recovery_probe')
        .asFunction();
  } on ArgumentError {
    return null;
  }
}

int Function(Pointer<VeilApp>, int, int, Pointer<Pointer<Utf8>>)?
    _lookupLocalSourcePressure() {
  try {
    return nativeLib
        .lookup<
                NativeFunction<
                    Int32 Function(Pointer<VeilApp>, Uint8, Uint64,
                        Pointer<Pointer<Utf8>>)>>(
            'veil_app_report_local_source_pressure')
        .asFunction();
  } on ArgumentError {
    return null;
  }
}

final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSendAnonymousAuthenticated = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send_anonymous_authenticated')
    .asFunction();

final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSendAnonymousAuthenticatedWithReply = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send_anonymous_authenticated_with_reply')
    .asFunction();

/// Like [veilSendAnonymousAuthenticatedWithReply], but with an explicit relay
/// KEM key (`dstX25519Pk`, 32 bytes) so the daemon routes straight to the relay
/// with NO rendezvous-ad self-resolve. The KEM-key-given mailbox FETCH.
final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>, // dstNodeId
  Pointer<Uint8>, // dstX25519Pk
  Pointer<Uint8>, // dstAppId
  int, // dstEndpointId
  int, // replyEndpointId
  Pointer<Uint8>, // data
  int, // len
  Pointer<Pointer<Utf8>>, // errOut
) veilSendAnonymousAuthenticatedDirectWithReply = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send_anonymous_authenticated_direct_with_reply')
    .asFunction();

final int Function(
  Pointer<VeilApp>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSendReply = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Uint64,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send_reply')
    .asFunction();

final int Function(
  Pointer<VeilApp>,
  Pointer<NativeFunction<VeilRecvCbNative>>,
  Pointer<Void>,
  Pointer<Pointer<Utf8>>,
) veilAppSetRecvHandler = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<NativeFunction<VeilRecvCbNative>>,
              Pointer<Void>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_app_set_recv_handler')
    .asFunction();

final int Function(
  Pointer<VeilApp>,
  Pointer<NativeFunction<VeilRecvCbV2Native>>,
  Pointer<Void>,
  Pointer<Pointer<Utf8>>,
) veilAppSetRecvHandlerV2 = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<NativeFunction<VeilRecvCbV2Native>>,
              Pointer<Void>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_app_set_recv_handler_v2')
    .asFunction();

final int Function(
  Pointer<VeilApp>,
  Pointer<NativeFunction<VeilRecvCbV2Native>>,
  Pointer<Void>,
  Pointer<Pointer<Utf8>>,
) veilAppSetRecvHandlerV3 = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<NativeFunction<VeilRecvCbV2Native>>,
              Pointer<Void>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_app_set_recv_handler_v3')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<NativeFunction<VeilEventCbNative>>,
  Pointer<Void>,
  Pointer<Pointer<Utf8>>,
) veilSetEventHandler = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<NativeFunction<VeilEventCbNative>>,
              Pointer<Void>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_set_event_handler')
    .asFunction();

final int Function(Pointer<VeilHandle>, Pointer<Uint8>, Pointer<Pointer<Utf8>>)
    veilGetNodeId = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilHandle>,
                  Pointer<Uint8>,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_get_node_id')
        .asFunction();

/// Bind a stable capability-scoped endpoint (app id excludes node identity).
final Pointer<VeilApp> Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  int,
  Pointer<Pointer<Utf8>>,
) veilBindCapability = nativeLib
    .lookup<
        NativeFunction<
            Pointer<VeilApp> Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Size,
              Pointer<Uint8>,
              Size,
              Uint32,
              Pointer<Pointer<Utf8>>,
            )>>('veil_bind_capability')
    .asFunction();

/// Snapshot the daemon's peer sessions. Calls [cb] once per peer (bounded at
/// 256 entries server-side). Returns [veilOk] or a negative error code.
final int Function(Pointer<VeilHandle>,
        Pointer<NativeFunction<VeilPeerCbNative>>, Pointer<Void>, Pointer<Pointer<Utf8>>)
    veilPeersList = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilHandle>,
                  Pointer<NativeFunction<VeilPeerCbNative>>,
                  Pointer<Void>,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_peers_list')
        .asFunction();

/// Daemon is not relay-capable — `veil_get_relay_x25519_pubkey` returns this
/// (mirrors `VEIL_RELAY_X25519_UNAVAILABLE` in veilclient-ffi).
const int veilRelayX25519Unavailable = abi.veilRelayX25519Unavailable;

/// Read the daemon's relay-side X25519 public key (32 bytes) into the
/// out-buffer. Returns `veilOk` when populated, or
/// `veilRelayX25519Unavailable` when the daemon is not relay-capable.
final int Function(Pointer<VeilHandle>, Pointer<Uint8>, Pointer<Pointer<Utf8>>)
    veilGetRelayX25519Pubkey = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilHandle>,
                  Pointer<Uint8>,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_get_relay_x25519_pubkey')
        .asFunction();

/// Resolve ANOTHER node's relay X25519 public key by node_id over the DHT
/// (node_id in, 32-byte key out). Returns `veilOk` when populated, or
/// `veilRelayX25519Unavailable` when unresolved.
final int Function(Pointer<VeilHandle>,
        Pointer<Uint8>, Pointer<Uint8>, Pointer<Pointer<Utf8>>)
    veilLookupRelayX25519 = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilHandle>,
                  Pointer<Uint8>,
                  Pointer<Uint8>,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_lookup_relay_x25519')
        .asFunction();

/// [veilLookupRelayX25519], plus the moment that key stops being the relay's
/// (`out_valid_until_unix`, 0 = the daemon did not say).
///
/// The stamp is what lets the ad built from this key be clipped to it: an ad
/// may run for thirty days while the key behind it does not, so a key resolved
/// shortly before an expiry or a revocation was advertised for the month
/// afterwards (report17 V17-M1).
final int Function(Pointer<VeilHandle>, Pointer<Uint8>, Pointer<Uint8>,
        Pointer<Uint64>, Pointer<Pointer<Utf8>>)
    veilLookupRelayX25519WithExpiry = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilHandle>,
                  Pointer<Uint8>,
                  Pointer<Uint8>,
                  Pointer<Uint64>,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_lookup_relay_x25519_with_expiry')
        .asFunction();

final int Function(Pointer<VeilHandle>, int, Pointer<Pointer<Utf8>>)
    veilRegisterOnionService = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilHandle>,
                  Uint32,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_register_onion_service')
        .asFunction();

/// Register a blinded onion service under a caller-owned random Ed25519 seed.
/// The native function ZEROIZES the writable 32-byte seed buffer and writes the
/// corresponding public service identity to the 32-byte out buffer.
final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  Pointer<Pointer<Utf8>>,
) veilRegisterEphemeralOnionServiceZeroize = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_register_ephemeral_onion_service_zeroize')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  int,
  int,
  Pointer<Uint8>,
  Pointer<Pointer<Utf8>>,
) veilRegisterEphemeralOnionServiceZeroizeV2 = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Uint32,
              Uint8,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_register_ephemeral_onion_service_zeroize_v2')
    .asFunction();

/// Idempotently stop maintaining one ephemeral onion service by its public key.
final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  Pointer<Pointer<Utf8>>,
) veilWithdrawEphemeralOnionService = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_withdraw_ephemeral_onion_service')
    .asFunction();

/// Register a plain rendezvous-publisher entry advertising the relay KEM key
/// (mailbox-by-discovery). Args: handle, rendezvous_node_id(32B), auth_cookie
/// (16B), validity_window_secs(u64), relay_kem_algo(u8), relay_kem_pk(ptr),
/// kem_len, err_out. Returns `veilOk` once the daemon records the entry.
final int Function(Pointer<VeilHandle>, Pointer<Uint8>, Pointer<Uint8>, int,
        int, Pointer<Uint8>, int, Pointer<Pointer<Utf8>>)
    veilRegisterRendezvousPublisher = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilHandle>,
                  Pointer<Uint8>,
                  Pointer<Uint8>,
                  Uint64,
                  Uint8,
                  Pointer<Uint8>,
                  IntPtr,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_register_rendezvous_publisher')
        .asFunction();

/// [veilRegisterRendezvousPublisher], plus the relay key's expiry
/// (`relay_kem_valid_until_unix`, 0 = not known). The daemon clips the
/// published ad's validity to it (report17 V17-M1).
final int Function(Pointer<VeilHandle>, Pointer<Uint8>, Pointer<Uint8>, int,
        int, Pointer<Uint8>, int, int, Pointer<Pointer<Utf8>>)
    veilRegisterRendezvousPublisherWithExpiry = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilHandle>,
                  Pointer<Uint8>,
                  Pointer<Uint8>,
                  Uint64,
                  Uint8,
                  Pointer<Uint8>,
                  IntPtr,
                  Uint64,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_register_rendezvous_publisher_with_expiry')
        .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSendToOnionService = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send_to_onion_service')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSendToOnionServiceAnonymous = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send_to_onion_service_anonymous')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSendAnonymousDirect = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_send_anonymous_direct')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSetBackgroundMode = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Int32,
              Pointer<Pointer<Utf8>>,
            )>>('veil_set_background_mode')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  int,
  int,
  Pointer<Pointer<Utf8>>,
) veilNotifyNetworkChanged = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Int32,
              Uint16,
              Pointer<Pointer<Utf8>>,
            )>>('veil_notify_network_changed')
    .asFunction();

// ── Identity restore (Epic 489.8) ──────────────────────────────────────────

// Explicit-length text ABI: native takes (ptr, len). The Dart wrappers keep
// `Pointer<Utf8>` args (from `toNativeUtf8()`) and forward each buffer's byte
// pointer + `.length`. The non-zeroize `veil_validate_bip39_phrase` /
// `veil_restore_identity_from_phrase` were removed — these zeroize variants
// (caller-writable buffer wiped in place before return, success and error
// paths both) are the only entry points.
// Fresh 24-word master phrase (onboarding). Out-string is malloc'd by the
// native side — copy immediately, then scrub + free with [veilFreeString].
final int Function(Pointer<Pointer<Utf8>>, Pointer<Pointer<Utf8>>)
    veilGenerateMasterPhrase = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<Pointer<Utf8>>,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_generate_master_phrase')
        .asFunction();

final int Function(Pointer<Uint8>, int, Pointer<Pointer<Utf8>>)
    _validateBip39PhraseZeroizeNative = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<Uint8>,
                  IntPtr,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_validate_bip39_phrase_zeroize')
        .asFunction();

int veilValidateBip39PhraseZeroize(
  Pointer<Utf8> phrase,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _validateBip39PhraseZeroizeNative(
        phrase.cast<Uint8>(), phrase.length, errOut);

final int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) _restoreIdentityFromPhraseZeroizeNative = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_restore_identity_from_phrase_zeroize')
    .asFunction();

int veilRestoreIdentityFromPhraseZeroize(
  Pointer<Utf8> phrase,
  Pointer<Utf8> veilDir,
  Pointer<Utf8> instanceLabel,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _restoreIdentityFromPhraseZeroizeNative(
        phrase.cast<Uint8>(),
        phrase.length,
        veilDir.cast<Uint8>(),
        veilDir.length,
        instanceLabel.cast<Uint8>(),
        instanceLabel.length,
        errOut);

/// `_zeroize_with_password` variant — same contract as
/// [veilRestoreIdentityFromPhraseZeroize] plus an optional
/// passphrase that, if non-NULL, makes the daemon write a
/// passphrase-encrypted `master.enc` backup alongside the identity
/// document.  Both phrase AND password buffers are zeroed in place
/// before return (Argon2id 64 MiB defaults — production tier). Pass
/// `nullptr` for `password` to skip the encrypted backup.
final int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) _restoreIdentityFromPhraseZeroizeWithPasswordNative = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_restore_identity_from_phrase_zeroize_with_password')
    .asFunction();

int veilRestoreIdentityFromPhraseZeroizeWithPassword(
  Pointer<Utf8> phrase,
  Pointer<Utf8> veilDir,
  Pointer<Utf8> instanceLabel,
  Pointer<Utf8> password, // nullable
  Pointer<Pointer<Utf8>> errOut,
) =>
    _restoreIdentityFromPhraseZeroizeWithPasswordNative(
        phrase.cast<Uint8>(),
        phrase.length,
        veilDir.cast<Uint8>(),
        veilDir.length,
        instanceLabel.cast<Uint8>(),
        instanceLabel.length,
        password == nullptr ? nullptr : password.cast<Uint8>(),
        password == nullptr ? 0 : password.length,
        errOut);

// ── Short-lived sovereign signer ───────────────────────────────────────────

final int Function(
  Pointer<Uint8>,
  int,
  Pointer<Pointer<VeilSovereignSigner>>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) _sovereignSignerOpenFromPhraseZeroizeNative = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<VeilSovereignSigner>>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_sovereign_signer_open_from_phrase_zeroize')
    .asFunction();

int veilSovereignSignerOpenFromPhraseZeroize(
  Pointer<Utf8> phrase,
  Pointer<Pointer<VeilSovereignSigner>> outSigner,
  Pointer<Uint8> outNodeId,
  Pointer<Uint8> outPublicKey,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _sovereignSignerOpenFromPhraseZeroizeNative(
      phrase.cast<Uint8>(),
      phrase.length,
      outSigner,
      outNodeId,
      32,
      outPublicKey,
      32,
      errOut,
    );

final int Function(
  Pointer<VeilSovereignSigner>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilSovereignSignerSign = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilSovereignSigner>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_sovereign_signer_sign')
    .asFunction();

final Pointer<NativeFunction<Void Function(Pointer<Void>)>>
    veilSovereignSignerClosePointer =
    nativeLib.lookup<NativeFunction<Void Function(Pointer<Void>)>>(
  'veil_sovereign_signer_close',
);

final void Function(Pointer<Void>) veilSovereignSignerClose =
    veilSovereignSignerClosePointer.asFunction();

final int Function(
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<IntPtr>,
  Pointer<Pointer<Utf8>>,
) veilSovereignBundleCreateHybrid512Zeroize = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_sovereign_bundle_create_hybrid512_zeroize')
    .asFunction();

final int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<IntPtr>,
  Pointer<Pointer<Utf8>>,
) veilSovereignRecoveryCertificateExportZeroize = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_sovereign_recovery_certificate_export_zeroize')
    .asFunction();

final int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<IntPtr>,
  Pointer<Pointer<Utf8>>,
) veilSovereignRecoveryCertificateExportProtectedZeroize = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Uint8,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_sovereign_recovery_certificate_export_protected_zeroize')
    .asFunction();

final int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<VeilSovereignSigner>>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<IntPtr>,
  Pointer<Pointer<Utf8>>,
) veilSovereignSignerOpenBundleZeroize = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<VeilSovereignSigner>>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_sovereign_signer_open_bundle_zeroize')
    .asFunction();

final int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<VeilSovereignSigner>>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<IntPtr>,
  Pointer<Pointer<Utf8>>,
) veilSovereignSignerOpenRecoveryCertificateZeroize = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<VeilSovereignSigner>>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_sovereign_signer_open_recovery_certificate_zeroize')
    .asFunction();

final int Function(
  Pointer<VeilSovereignSigner>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<IntPtr>,
  Pointer<Pointer<Utf8>>,
) veilSovereignSignerSignInto = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilSovereignSigner>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_sovereign_signer_sign_into')
    .asFunction();

final int Function(
  int,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Bool>,
  Pointer<Pointer<Utf8>>,
) veilSovereignVerify = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Uint8,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Bool>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_sovereign_verify')
    .asFunction();

// ── Native SHA-256 (content-manifest hashing) ───────────────────────────────

final int Function(
  Pointer<Uint8>, // data
  int, // len
  Pointer<Uint8>, // out32
) veilSha256Raw = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
            )>>('veil_sha256')
    .asFunction();

// ── Push-envelope sealing (Epic 489.10) ─────────────────────────────────────

/// Per-envelope wire overhead (eph_pk + nonce + tag).  Mirrors
/// `VEIL_PUSH_ENVELOPE_OVERHEAD` in `crates/veilclient-ffi`.
const int veilPushEnvelopeOverhead = abi.veilPushEnvelopeOverhead;

/// Hard cap on inner token length.
const int veilMaxPushTokenLen = abi.veilMaxPushTokenLen;

/// Hard cap on sealed envelope length.
const int veilMaxPushEnvelopeLen = abi.veilMaxPushEnvelopeLen;

/// Push-envelope status codes (veilclient-ffi VEIL_PUSH_*).
const int veilPushOk = abi.veilPushOk;
const int veilPushNoRendezvous = abi.veilPushNoRendezvous;
const int veilPushTooLarge = abi.veilPushTooLarge;

final int Function(
  Pointer<Uint8>, // token
  int, // token_len
  Pointer<Uint8>, // relay_pk_32
  Pointer<Uint8>, // out_buf
  int, // out_buf_cap
  Pointer<IntPtr>, // out_len
  Pointer<Pointer<Utf8>>,
) veilSealPushEnvelope = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_seal_push_envelope')
    .asFunction();

// ── Wake-HMAC FFI (Epic 489.10 slice 4.3.3) ──────────────────────────────────

final int Function(
  Pointer<Uint8>, // out_key_32
  Pointer<Pointer<Utf8>>,
) veilGenerateWakeHmacKey = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_generate_wake_hmac_key')
    .asFunction();

final int Function(
  Pointer<Uint8>, // key_32
  Pointer<Uint8>, // payload
  int, // payload_len
  Pointer<Uint8>, // receiver_id_32
  int, // now_secs
  Pointer<Int32>, // out_verdict
  Pointer<Pointer<Utf8>>,
) veilVerifyWakeHmac = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Uint64,
              Pointer<Int32>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_verify_wake_hmac')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // rendezvous_node_id (32 B)
  Pointer<Uint8>, // auth_cookie (16 B)
  Pointer<Uint8>, // envelope (nullable)
  int, // envelope_len
  Pointer<Pointer<Utf8>>,
) veilSetPushEnvelope = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_set_push_envelope')
    .asFunction();

/// Wake-HMAC envelope cap (Epic 489.10 slice 4.3.4) — mirrors
/// `veil_proto::MAX_WAKE_HMAC_ENVELOPE_BYTES`.
const int veilMaxWakeHmacEnvelopeLen = 128;

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // rendezvous_node_id (32 B)
  Pointer<Uint8>, // auth_cookie (16 B)
  Pointer<Uint8>, // envelope (nullable)
  int, // envelope_len
  Pointer<Pointer<Utf8>>,
) veilSetWakeHmacEnvelope = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_set_wake_hmac_envelope')
    .asFunction();

// ── Pairing / bootstrap-invite consume (Epic 489.7) ─────────────────────────

// JoinBootstrap status wire bytes (veil_proto::JoinBootstrapStatus).
const int veilJoinOk = abi.veilJoinOk;
const int veilJoinInvalidUri = abi.veilJoinInvalidUri;
const int veilJoinPasswordRequired = abi.veilJoinPasswordRequired;
const int veilJoinPasswordWrong = abi.veilJoinPasswordWrong;
const int veilJoinSignatureInvalid = abi.veilJoinSignatureInvalid;
const int veilJoinInternalError = abi.veilJoinInternalError;
const int veilJoinAlreadyRegistered = abi.veilJoinAlreadyRegistered;

// CreateBootstrapInvite status wire bytes
// (veil_proto::create_invite_status, mirrors veilclient-ffi's
// VEIL_CREATE_INVITE_*).
const int veilCreateInviteOk = abi.veilCreateInviteOk;
const int veilCreateInviteNotConfigured = abi.veilCreateInviteNotConfigured;
const int veilCreateInviteBadPassword = abi.veilCreateInviteBadPassword;
const int veilCreateInviteInternalError = abi.veilCreateInviteInternalError;

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // password ptr (nullable)
  int, // password_len
  Pointer<Uint8>, // out_status
  Pointer<
      Pointer<
          Utf8>>, // out_uri (malloc'd UTF-8 — caller frees with veil_free_string)
  Pointer<Pointer<Utf8>>, // err_out
) _createBootstrapInviteNative = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_create_bootstrap_invite')
    .asFunction();

int veilCreateBootstrapInvite(
  Pointer<VeilHandle> handle,
  Pointer<Utf8> password, // nullable
  Pointer<Uint8> outStatus,
  Pointer<Pointer<Utf8>> outUri,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _createBootstrapInviteNative(
        handle,
        password == nullptr ? nullptr : password.cast<Uint8>(),
        password == nullptr ? 0 : password.length,
        outStatus,
        outUri,
        errOut);

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // uri
  int, // uri_len
  Pointer<Uint8>, // password (nullable)
  int, // password_len
  Pointer<Uint8>, // expected_issuer_pk (nullable)
  int, // expected_issuer_pk_len
  Pointer<Uint8>, // out_node_id_32
  Pointer<Uint8>, // out_status
  Pointer<Pointer<Utf8>>,
) _joinBootstrapUriNative = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_join_bootstrap_uri')
    .asFunction();

int veilJoinBootstrapUri(
  Pointer<VeilHandle> handle,
  Pointer<Utf8> uri,
  Pointer<Utf8> password, // nullable
  Pointer<Utf8> expectedIssuerPk, // nullable
  Pointer<Uint8> outNodeId32,
  Pointer<Uint8> outStatus,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _joinBootstrapUriNative(
        handle,
        uri.cast<Uint8>(),
        uri.length,
        password == nullptr ? nullptr : password.cast<Uint8>(),
        password == nullptr ? 0 : password.length,
        expectedIssuerPk == nullptr ? nullptr : expectedIssuerPk.cast<Uint8>(),
        expectedIssuerPk == nullptr ? 0 : expectedIssuerPk.length,
        outNodeId32,
        outStatus,
        errOut);

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // peer_node_id_32
  Pointer<Uint8>, // out_admitted
  Pointer<Uint8>, // out_has_cert
  Pointer<Pointer<Utf8>>,
) veilPeerPnetStatus = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_peer_pnet_status')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Pointer<Utf8>>, // out_uris (newline-joined; free via veilFreeString)
  Pointer<Pointer<Utf8>>,
) veilListenTransports = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Pointer<Utf8>>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_listen_transports')
    .asFunction();

// Explicit hole-punch outcome wire bytes (veil_proto::hole_punch_status,
// mirrors veilclient-ffi's VEIL_HOLE_PUNCH_*).
const int veilHolePunchConnected = abi.veilHolePunchConnected;
const int veilHolePunchNoReflector = abi.veilHolePunchNoReflector;
const int veilHolePunchSignalingTimeout = abi.veilHolePunchSignalingTimeout;
const int veilHolePunchMappingUnusable = abi.veilHolePunchMappingUnusable;
const int veilHolePunchPunchTimeout = abi.veilHolePunchPunchTimeout;
const int veilHolePunchQuicFailed = abi.veilHolePunchQuicFailed;
const int veilHolePunchRefusedAnonymous = abi.veilHolePunchRefusedAnonymous;
const int veilHolePunchUnknownPeer = abi.veilHolePunchUnknownPeer;
const int veilHolePunchUnsupported = abi.veilHolePunchUnsupported;
const int veilHolePunchConfigUnavailable = abi.veilHolePunchConfigUnavailable;

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // peer_node_id_32
  Pointer<Uint8>, // out_status (veilHolePunch*)
  Pointer<Pointer<Utf8>>,
) veilAttemptP2PHolePunch = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_attempt_p2p_hole_punch')
    .asFunction();

// ── Mailbox (Epic 489.3) ────────────────────────────────────────────────────

// MailboxPutStatus wire bytes (veil_proto::MailboxPutStatus).
const int veilMailboxPutStored = abi.veilMailboxPutStored;
const int veilMailboxPutDuplicate = abi.veilMailboxPutDuplicate;
const int veilMailboxPutQuotaPerReceiver = abi.veilMailboxPutQuotaPerReceiver;
const int veilMailboxPutQuotaGlobal = abi.veilMailboxPutQuotaGlobal;
const int veilMailboxPutRateLimited = abi.veilMailboxPutRateLimited;
const int veilMailboxPutNotRelay = abi.veilMailboxPutNotRelay;
const int veilMailboxPutCapabilityRequired =
    abi.veilMailboxPutCapabilityRequired;
const int veilMailboxPutCapabilityInvalid = abi.veilMailboxPutCapabilityInvalid;
const int veilMailboxPutQuotaPerSender = abi.veilMailboxPutQuotaPerSender;

/// Mirror of C `VeilMailboxBlob` (repr(C)).  Mirrors
/// `crates/veilclient-ffi/src/lib.rs::VeilMailboxBlob`.
///
/// Layout (88 B on 64-bit ABIs):
///   * [0..32]   sender_id: [u8; 32]
///   * [32..64]  content_id: [u8; 32]
///   * [64..72]  deposited_at: u64
///   * [72..80]  blob: *const u8 (pointer into caller-provided buffer)
///   * [80..84]  blob_len: u32
///   * [84..88]  _reserved: u32
final class VeilMailboxBlobStruct extends Struct {
  @Array(32)
  external Array<Uint8> senderId;
  @Array(32)
  external Array<Uint8> contentId;
  @Uint64()
  external int depositedAt;
  external Pointer<Uint8> blob;
  @Uint32()
  external int blobLen;
  @Uint32()
  external int reserved;
}

/// Relay media drain snapshot. Mirrors `VeilMediaChannelStats` in
/// veilclient-ffi; all values are cumulative/maxima except queue depth.
final class VeilMediaChannelStatsStruct extends Struct {
  @Uint64()
  external int videoFramesEnqueued;
  @Uint64()
  external int videoFramesStarted;
  @Uint64()
  external int videoQueueDepth;
  @Uint64()
  external int videoQueueMaxDepth;
  @Uint64()
  external int videoQueueAgeMaxMs;
  @Uint64()
  external int videoQueueHolds75ms;
  @Uint64()
  external int senderLockMaxMs;
  @Uint64()
  external int senderLockHolds16ms;
  @Uint64()
  external int videoFrameIpcMaxMs;
  @Uint64()
  external int videoFrameIpcHolds33ms;
  @Uint64()
  external int ipcCellMaxMs;
  @Uint64()
  external int ipcCellHolds16ms;
  @Uint64()
  external int ipcSendFailures;
}

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // receiver_id (32 B)
  Pointer<Uint8>, // content_id (32 B)
  Pointer<Uint8>, // sender_id (32 B)
  Pointer<Uint8>, // blob
  int, // blob_len
  Pointer<Uint8>, // push_envelope (nullable)
  int, // push_envelope_len
  Pointer<Uint32>, // out_evicted
  Pointer<Pointer<Utf8>>,
) veilMailboxPut = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint32>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_mailbox_put')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>, // capability_token
  int, // capability_token_len
  Pointer<Uint32>,
  Pointer<Pointer<Utf8>>,
) veilMailboxPutWithCapability = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint32>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_mailbox_put_with_capability')
    .asFunction();

// PUT variant carrying a sealed wake-HMAC envelope alongside the push
// envelope + capability token (push wake-HMAC end-to-end).  The relay
// stamps the wake_hmac_envelope into the wake-push it fires to the
// receiver so the device can authenticate the wake before doing any
// observable work.  Same status/`out_evicted`/err contract as the other
// PUT variants; returns ≥0 status byte or <0 VEIL_ERR.
final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // receiver_id (32 B)
  Pointer<Uint8>, // content_id (32 B)
  Pointer<Uint8>, // sender_id (32 B)
  Pointer<Uint8>, // blob
  int, // blob_len
  Pointer<Uint8>, // push_envelope (nullable)
  int, // push_envelope_len
  Pointer<Uint8>, // capability_token (nullable)
  int, // capability_token_len
  Pointer<Uint8>, // wake_hmac_envelope (nullable)
  int, // wake_hmac_envelope_len
  Pointer<Uint32>, // out_evicted
  Pointer<Pointer<Utf8>>,
) veilMailboxPutWithWakeHmac = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint32>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_mailbox_put_with_wake_hmac')
    .asFunction();

// Look up the rendezvous replicas advertised for a receiver.  Daemon
// allocates `*out_buf` (length-prefixed; layout documented in
// `mailbox.dart::lookupRendezvousReplicas`) — caller MUST release it via
// [veilFreeReplicaBuf].  Returns 0 on OK; <0 VEIL_ERR otherwise.
final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // receiver_id (32 B)
  int, // max_replicas (u8; 0 = daemon default)
  Pointer<Pointer<Uint8>>, // out_buf (daemon-allocated; caller frees)
  Pointer<IntPtr>, // out_len
  Pointer<Pointer<Utf8>>,
) veilLookupRendezvousReplicas = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Uint8,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_lookup_rendezvous_replicas')
    .asFunction();

/// Release a replica buffer returned by [veilLookupRendezvousReplicas].
/// Both `ptr` AND `len` are required (matches the C ABI — daemon needs the
/// length to reconstruct the boxed slice for deallocation).
final void Function(Pointer<Uint8>, int) veilFreeReplicaBuf = nativeLib
    .lookup<
        NativeFunction<
            Void Function(
              Pointer<Uint8>,
              IntPtr,
            )>>('veil_free_replica_buf')
    .asFunction();

/// Release a callback buffer handed to a recv-/event-handler callback
/// (cycle-7 H6). For recv, `ptr` is the `srcNodeId` base pointer and `len` is
/// `64 + dataLen` (layout `[nodeId(32) | appId(32) | data]`); for events, `ptr`
/// is the `payload` pointer and `len` is `payloadLen`. Must be called exactly
/// once per callback that received a non-null pointer, after copying the bytes.
final void Function(Pointer<Uint8>, int) veilFreeBuf = nativeLib
    .lookup<
        NativeFunction<
            Void Function(
              Pointer<Uint8>,
              IntPtr,
            )>>('veil_free_buf')
    .asFunction();

// Offline-mailbox seal: node signs an auth-deliver, DHT-resolves the recipient
// cert, fan-out-encrypts, and returns the blob via `*out_buf` (caller frees with
// [veilFreeBuf]). Returns 0 on OK; <0 VEIL_ERR otherwise.
final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // recipient (32 B)
  Pointer<Uint8>, // app_id (32 B)
  int, // endpoint_id (u32)
  Pointer<Uint8>, // data
  int, // data_len
  Pointer<Pointer<Uint8>>, // out_buf (node-allocated; caller frees)
  Pointer<IntPtr>, // out_len
  Pointer<Pointer<Utf8>>,
) veilMailboxSeal = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_mailbox_seal')
    .asFunction();

// Offline-mailbox open: node decrypts under our dk_seed, RECOVERS the sender
// from the blob's sidecar + verifies its auth-deliver, writing the verified
// sender (32 B) + app_id (32 B) + endpoint_id + the data buffer (via `*out_data`,
// caller frees with [veilFreeBuf]). Returns 0 on OK.
final int Function(
  Pointer<VeilHandle>,
  int, // our_cert_version (u64)
  Pointer<Uint8>, // blob
  int, // blob_len
  Pointer<Uint8>, // out_sender (32 B, caller-provided)
  Pointer<Uint8>, // out_app_id (32 B, caller-provided)
  Pointer<Uint32>, // out_endpoint_id
  Pointer<Pointer<Uint8>>, // out_data (node-allocated; caller frees)
  Pointer<IntPtr>, // out_data_len
  Pointer<Pointer<Utf8>>,
) veilMailboxOpen = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Uint64,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint32>,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_mailbox_open')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // receiver_id
  Pointer<Uint8>, // auth_cookie (16 B)
  Pointer<Uint32>, // out_count
  Pointer<Pointer<Utf8>>,
) veilMailboxFetchCount = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint32>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_mailbox_fetch_count')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<VeilMailboxBlobStruct>,
  int, // max_descriptors
  Pointer<Uint8>, // blob_buf
  int, // blob_buf_len
  Pointer<Pointer<Utf8>>,
) veilMailboxFetchInto = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<VeilMailboxBlobStruct>,
              Uint32,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_mailbox_fetch_into')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // receiver_id
  Pointer<Uint8>, // content_id
  Pointer<Uint8>, // auth_cookie
  Pointer<Pointer<Utf8>>,
) veilMailboxAck = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_mailbox_ack')
    .asFunction();

// ── Streams (Epic 489.3) ────────────────────────────────────────────────────

final Pointer<VeilStreamFfi> Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  int,
  Pointer<Pointer<Utf8>>,
) veilStreamOpen = nativeLib
    .lookup<
        NativeFunction<
            Pointer<VeilStreamFfi> Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Uint32,
              Pointer<Pointer<Utf8>>,
            )>>('veil_stream_open')
    .asFunction();

final int Function(
  Pointer<VeilStreamFfi>,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilStreamWrite = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilStreamFfi>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_stream_write')
    .asFunction();

// Optional for older stand fixtures / local bindings. The callback is
// synchronous on the FFI calling thread and never retained by native code.
typedef VeilStreamProgressNative = Void Function(IntPtr);

typedef _VeilStreamWriteProgress = int Function(
  Pointer<VeilStreamFfi>,
  Pointer<Uint8>,
  int,
  Pointer<NativeFunction<VeilStreamProgressNative>>,
  Pointer<Pointer<Utf8>>,
);

final veilStreamWriteProgress = _lookupStreamWriteProgress();

_VeilStreamWriteProgress? _lookupStreamWriteProgress() {
  try {
    return nativeLib.lookupFunction<
        Int32 Function(
          Pointer<VeilStreamFfi>,
          Pointer<Uint8>,
          IntPtr,
          Pointer<NativeFunction<VeilStreamProgressNative>>,
          Pointer<Pointer<Utf8>>,
        ),
        _VeilStreamWriteProgress>('veil_stream_write_progress');
  } on ArgumentError {
    return null;
  }
}

// stream_read returns ssize_t — signed pointer-sized integer.  Dart-side
// surface uses plain `int`; native returns IntPtr (matches ssize_t on
// 64-bit Windows + Linux + macOS / iOS).
final int Function(
  Pointer<VeilStreamFfi>,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilStreamRead = nativeLib
    .lookup<
        NativeFunction<
            IntPtr Function(
              Pointer<VeilStreamFfi>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_stream_read')
    .asFunction();

final void Function(Pointer<VeilStreamFfi>) veilStreamClose = nativeLib
    .lookup<NativeFunction<Void Function(Pointer<VeilStreamFfi>)>>(
      'veil_stream_close',
    )
    .asFunction();

// Block up to `timeout_ms` for a remote peer to open an inbound stream to a
// bound endpoint. Returns a stream handle + writes the initiator's node_id to
// `out_src_node_id` (32 B) and what the node knows about it to
// `out_provenance` (1 B, a veilProvenance* value). NULL on timeout (no err) so
// the caller polls; NULL with err on a fatal condition.
final Pointer<VeilStreamFfi> Function(
  Pointer<VeilApp>,
  int,
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Pointer<Utf8>>,
) veilStreamAccept = nativeLib
    .lookup<
        NativeFunction<
            Pointer<VeilStreamFfi> Function(
              Pointer<VeilApp>,
              Uint64,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_stream_accept')
    .asFunction();

// ── Anonymous reliable streams (onion-routed + congestion-controlled) ────────
// Same byte-stream surface as veil_stream_*, but the cells ride the anonymous
// rendezvous transport with the app-layer ARQ + congestion control of
// `veil-onion-stream` — the fix for the bulk-transfer throughput wall. Keyed off
// the client handle (a node-wide hub, lazily bound).
final class VeilAnonStreamFfi extends Opaque {}

// open(handle, dst_node32*, dst_app32*, err) -> stream* (NULL on err).
final Pointer<VeilAnonStreamFfi> Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Pointer<Utf8>>,
) veilAnonStreamOpen = nativeLib
    .lookup<
        NativeFunction<
            Pointer<VeilAnonStreamFfi> Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_anon_stream_open')
    .asFunction();

// warm_peer(handle, dst_node32*, err) -> 0 ok / -1 err. Fire-and-forget
// pre-warm of the outbound circuit pool toward a peer (background open).
final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  Pointer<Pointer<Utf8>>,
) veilAnonStreamWarmPeer = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_anon_stream_warm_peer')
    .asFunction();

// ── Media datagram channel (calls: lossy RTP/RTCP over the anon circuit) ─────
// Shares the anon-stream circuit pool but skips ARQ/pacing (drop-late, no
// retransmit). Per-packet flow is native↔native in production; these bindings
// drive control + a diagnostic recv counter for the Phase 2 two-node probe.
// See veil_media_abi.h.

// open_channel(handle, peer_node32*, tx_key32*, rx_key32*, err)
// -> chan id (u64; 0 on error). The directional call-media keys are REQUIRED:
// every cell on every transport is sealed with them and there is no unsealed
// mode, so a channel that cannot be keyed does not open.
final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Pointer<Utf8>>,
) veilMediaOpenChannel = nativeLib
    .lookup<
        NativeFunction<
            Uint64 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_media_open_channel')
    .asFunction();

// open_direct_channel(app, peer_node32*, peer_app32*, peer_endpoint,
// tx_key32*, rx_key32*, err) -> chan id (u64; 0 on error).
final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Pointer<Utf8>>,
) veilMediaOpenDirectChannel = nativeLib
    .lookup<
        NativeFunction<
            Uint64 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_media_open_direct_channel')
    .asFunction();

// open_relay_channel(app, peer_node32*, peer_app32*, peer_endpoint,
// tx_key32*, rx_key32*, err) -> chan id (u64; 0 on error). Uses Delivery relay
// routing, not onion.
final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Pointer<Utf8>>,
) veilMediaOpenRelayChannel = nativeLib
    .lookup<
        NativeFunction<
            Uint64 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_media_open_relay_channel')
    .asFunction();

final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  Pointer<Uint8>,
  bool,
  Pointer<Pointer<Utf8>>,
) veilMediaOpenRelayChannelWithPreparation = nativeLib
    .lookup<
        NativeFunction<
            Uint64 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Uint32,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Bool,
              Pointer<Pointer<Utf8>>,
            )>>('veil_media_open_relay_channel_with_preparation')
    .asFunction();

// A second local IPC sender with the same app identity. No role is sent to peers.
final int Function(int, Pointer<VeilApp>, Pointer<Pointer<Utf8>>)
    veilMediaChannelSetSecondarySender = nativeLib
        .lookup<
                NativeFunction<
                    Int32 Function(
                        Uint64, Pointer<VeilApp>, Pointer<Pointer<Utf8>>)>>(
            'veil_media_channel_set_secondary_sender')
        .asFunction();

final bool supportsMediaFeedbackSender =
    nativeLib.providesSymbol('veil_media_channel_set_feedback_sender');
final int Function(int, Pointer<VeilApp>, Pointer<Pointer<Utf8>>)
    veilMediaChannelSetFeedbackSender = nativeLib.lookupFunction<
        Int32 Function(Uint64, Pointer<VeilApp>, Pointer<Pointer<Utf8>>),
        int Function(int, Pointer<VeilApp>,
            Pointer<Pointer<Utf8>>)>('veil_media_channel_set_feedback_sender');

const int veilCallControlMaxBytes = abi.veilCallControlMaxBytes;

// Optional ephemeral call-state API. All three functions are required.
final bool supportsCallControl =
    nativeLib.providesSymbol('veil_media_channel_set_control_sender') &&
        nativeLib.providesSymbol('veil_media_send_call_control') &&
        nativeLib.providesSymbol('veil_media_poll_call_control');
final int Function(int, Pointer<VeilApp>, Pointer<Pointer<Utf8>>)
    veilMediaChannelSetControlSender = nativeLib.lookupFunction<
        Int32 Function(Uint64, Pointer<VeilApp>, Pointer<Pointer<Utf8>>),
        int Function(int, Pointer<VeilApp>,
            Pointer<Pointer<Utf8>>)>('veil_media_channel_set_control_sender');
final int Function(int, Pointer<Uint8>, int) veilMediaSendCallControl =
    nativeLib.lookupFunction<Int32 Function(Uint64, Pointer<Uint8>, Size),
        int Function(int, Pointer<Uint8>, int)>('veil_media_send_call_control');
final bool supportsCallControlOnRelayPrimary =
    nativeLib.providesSymbol('veil_media_send_call_control_on_relay_primary');
final int Function(int, Pointer<Uint8>, int)
    veilMediaSendCallControlOnRelayPrimary = nativeLib.lookupFunction<
        Int32 Function(Uint64, Pointer<Uint8>, Size),
        int Function(int, Pointer<Uint8>,
            int)>('veil_media_send_call_control_on_relay_primary');
final int Function(int, Pointer<Uint8>, int) veilMediaPollCallControl =
    nativeLib.lookupFunction<Int32 Function(Uint64, Pointer<Uint8>, Size),
        int Function(int, Pointer<Uint8>, int)>('veil_media_poll_call_control');

// Independent local screen writer; the app identity remains unchanged.
final int Function(int, Pointer<VeilApp>, Pointer<Pointer<Utf8>>)
    veilMediaChannelSetScreenSender = nativeLib
        .lookup<
                NativeFunction<
                    Int32 Function(
                        Uint64, Pointer<VeilApp>, Pointer<Pointer<Utf8>>)>>(
            'veil_media_channel_set_screen_sender')
        .asFunction();

final int Function(int, int) veilMediaChannelSetScreenSharing = nativeLib
    .lookup<NativeFunction<Int32 Function(Uint64, Int32)>>(
        'veil_media_channel_set_screen_sharing')
    .asFunction();

final class VeilMediaProbePathStruct extends Struct {
  external Pointer<VeilApp> app;
  @Array(32)
  external Array<Uint8> peerNodeId;
  @Array(32)
  external Array<Uint8> peerAppId;
  @Uint32()
  external int peerEndpointId;
}

final int Function(int, Pointer<VeilMediaProbePathStruct>,
        Pointer<VeilMediaProbePathStruct>) veilMediaChannelConfigurePathProbes =
    nativeLib.lookupFunction<
            Int32 Function(Uint64, Pointer<VeilMediaProbePathStruct>,
                Pointer<VeilMediaProbePathStruct>),
            int Function(int, Pointer<VeilMediaProbePathStruct>,
                Pointer<VeilMediaProbePathStruct>)>(
        'veil_media_channel_configure_path_probes');

final int Function(int, int) veilMediaChannelBeginPathProbe = nativeLib
    .lookupFunction<Int32 Function(Uint64, Uint32), int Function(int, int)>(
        'veil_media_channel_begin_path_probe');
final int Function(int) veilMediaChannelPollPathProbe =
    nativeLib.lookupFunction<Int32 Function(Uint64), int Function(int)>(
        'veil_media_channel_poll_path_probe');
final bool supportsRelayProbeObservation =
    nativeLib.providesSymbol('veil_media_channel_take_relay_probe_request');
final int Function(int) veilMediaChannelTakeRelayProbeRequest =
    nativeLib.lookupFunction<Int32 Function(Uint64), int Function(int)>(
        'veil_media_channel_take_relay_probe_request');

// start_direct_receiver(app, source_ns, ns_len, source_name, name_len, err)
// -> VEIL_OK or error. Inbound RTP stays native and never crosses Dart.
final int Function(
  Pointer<VeilApp>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilMediaStartDirectReceiver = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilApp>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_media_start_direct_receiver')
    .asFunction();

// send_datagram(chan, ptr, len) -> 0 queued / 1 dropped / -1 invalid.
final int Function(int, Pointer<Uint8>, int) veilMediaSendDatagram = nativeLib
    .lookup<NativeFunction<Int32 Function(Uint64, Pointer<Uint8>, IntPtr)>>(
        'veil_media_send_datagram')
    .asFunction();

// repair_channel(chan) -> 0 queued / 1 already pending / -1 invalid/direct.
final int Function(int) veilMediaRepairChannel = nativeLib
    .lookup<NativeFunction<Int32 Function(Uint64)>>('veil_media_repair_channel')
    .asFunction();

// debug_set_rt_trace(on) — toggle the embedded node's slow-inbound-dispatch
// trace (session.rt_trace.slow_dispatch node-log lines); debug-hook driven.
final void Function(int) veilDebugSetRtTrace = nativeLib
    .lookup<NativeFunction<Void Function(Int32)>>('veil_debug_set_rt_trace')
    .asFunction();

// media_channel_set_batching(chan, mode) -> 0 ok / -1 unknown/unsupported.
// Modes: 0 off, 1 legacy audio+video batch, 2 compact relay cells.
// A wire-format selector only: every mode seals identically.
final int Function(int, int) veilMediaChannelSetBatching = nativeLib
    .lookup<NativeFunction<Int32 Function(Uint64, Int32)>>(
        'veil_media_channel_set_batching')
    .asFunction();

// Optional endpoint-local source-framing snapshot (no network query).
Pointer<Utf8> Function(int, int)? _lookupMediaPacketCost() {
  try {
    return nativeLib.lookupFunction<Pointer<Utf8> Function(Uint64, IntPtr),
        Pointer<Utf8> Function(int, int)>('veil_media_channel_packet_cost');
  } on ArgumentError {
    return null;
  }
}

final veilMediaChannelPacketCost = _lookupMediaPacketCost();

Pointer<Utf8> Function(int, int, int)? _lookupMediaSourcePacketCost() {
  try {
    return nativeLib.lookupFunction<
        Pointer<Utf8> Function(Uint64, Uint8, IntPtr),
        Pointer<Utf8> Function(
            int, int, int)>('veil_media_channel_source_packet_cost');
  } on ArgumentError {
    return null;
  }
}

final veilMediaChannelSourcePacketCost = _lookupMediaSourcePacketCost();

// media_channel_get_stats(chan, out) -> 0 ok / -1 invalid. Direct/onion
// channels return a zeroed relay snapshot.
final int Function(int, Pointer<VeilMediaChannelStatsStruct>)
    veilMediaChannelGetStats = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(Uint64, Pointer<VeilMediaChannelStatsStruct>)>>(
          'veil_media_channel_get_stats',
        )
        .asFunction();

// dispatch_direct(peer_node32*, ptr, len) -> 0 delivered/accepted, -1 invalid.
final int Function(Pointer<Uint8>, Pointer<Uint8>, int)
    veilMediaDispatchDirectDatagram = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(Pointer<Uint8>, Pointer<Uint8>,
                    IntPtr)>>('veil_media_dispatch_direct_datagram')
        .asFunction();

// close_channel(chan).
final void Function(int) veilMediaCloseChannel = nativeLib
    .lookup<NativeFunction<Void Function(Uint64)>>('veil_media_close_channel')
    .asFunction();

// recv_count(peer_node32*) -> inbound datagram count from that peer.
final int Function(Pointer<Uint8>) veilMediaRecvCount = nativeLib
    .lookup<NativeFunction<Uint64 Function(Pointer<Uint8>)>>(
        'veil_media_recv_count')
    .asFunction();

// accept(handle, timeout_ms, out_src_node32*, out_src_app32*, err) -> stream*
// (NULL on timeout with no err, so the caller polls; NULL+err on fatal).
final Pointer<VeilAnonStreamFfi> Function(
  Pointer<VeilHandle>,
  int,
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Pointer<Utf8>>,
) veilAnonStreamAccept = nativeLib
    .lookup<
        NativeFunction<
            Pointer<VeilAnonStreamFfi> Function(
              Pointer<VeilHandle>,
              Uint64,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_anon_stream_accept')
    .asFunction();

// Readiness follows the remote handshake, not optimistic local writes.
final int Function(Pointer<VeilAnonStreamFfi>, Pointer<Pointer<Utf8>>)
    veilAnonStreamIsConnected = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilAnonStreamFfi>,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_anon_stream_is_connected')
        .asFunction();

// read -> ssize_t (IntPtr): n>0 bytes, 0 = clean EOF, <0 = reset (resume).
final int Function(
  Pointer<VeilAnonStreamFfi>,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilAnonStreamRead = nativeLib
    .lookup<
        NativeFunction<
            IntPtr Function(
              Pointer<VeilAnonStreamFfi>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_anon_stream_read')
    .asFunction();

final int Function(
  Pointer<VeilAnonStreamFfi>,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Utf8>>,
) veilAnonStreamWrite = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilAnonStreamFfi>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_anon_stream_write')
    .asFunction();

final int Function(Pointer<VeilAnonStreamFfi>, Pointer<Pointer<Utf8>>)
    veilAnonStreamFinish = nativeLib
        .lookup<
            NativeFunction<
                Int32 Function(
                  Pointer<VeilAnonStreamFfi>,
                  Pointer<Pointer<Utf8>>,
                )>>('veil_anon_stream_finish')
        .asFunction();

final void Function(Pointer<VeilAnonStreamFfi>) veilAnonStreamClose = nativeLib
    .lookup<NativeFunction<Void Function(Pointer<VeilAnonStreamFfi>)>>(
      'veil_anon_stream_close',
    )
    .asFunction();

final void Function(Pointer<VeilAnonStreamFfi>) veilAnonStreamAbort = nativeLib
    .lookup<NativeFunction<Void Function(Pointer<VeilAnonStreamFfi>)>>(
      'veil_anon_stream_abort',
    )
    .asFunction();

// ── Blob AEAD (XChaCha20-Poly1305) for the out-of-container file store ───────
// seal/unseal(key32, nonce24, input, len, *out_buf, *out_len, err) -> 0 OK / <0.
// Output buffer freed with [veilFreeBuf].
final int Function(
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<IntPtr>,
  Pointer<Pointer<Utf8>>,
) veilSeal = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_seal')
    .asFunction();

final int Function(
  Pointer<Uint8>,
  Pointer<Uint8>,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<IntPtr>,
  Pointer<Pointer<Utf8>>,
) veilUnseal = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_unseal')
    .asFunction();

// ── NativeFinalizer pointers ─────────────────────────────────────────────────
//
// NativeFinalizer attaches a C-callable cleanup function to a Dart object;
// the function fires once the Dart object becomes garbage-collected
// WITHOUT a prior explicit `close()` call.  Acts as a safety-net against
// forgotten-close leaks (every leaked handle keeps a tokio runtime + an
// Arc-counted bundle alive).
//
// NativeFinalizer wants a `Pointer<NativeFunction<Void Function(Pointer<Void>)>>`
// — a type-erased pointer-to-function-of-pointer.  The C functions
// `veil_close`, `veil_app_close`, `veil_stream_close` all match
// this calling convention (one opaque-pointer arg, void return) so we
// can look them up under the generic signature.  C-side double-free
// guards mean a concurrent explicit close + GC finalizer is safe.

final Pointer<NativeFunction<Void Function(Pointer<Void>)>>
    veilCloseFinalizerPtr = nativeLib
        .lookup<NativeFunction<Void Function(Pointer<Void>)>>('veil_close');

final Pointer<NativeFunction<Void Function(Pointer<Void>)>>
    veilAppCloseFinalizerPtr =
    nativeLib.lookup<NativeFunction<Void Function(Pointer<Void>)>>(
  'veil_app_close',
);

final Pointer<NativeFunction<Void Function(Pointer<Void>)>>
    veilStreamCloseFinalizerPtr =
    nativeLib.lookup<NativeFunction<Void Function(Pointer<Void>)>>(
  'veil_stream_close',
);

// ── Multi-device pairing (Epic 489.8) ───────────────────────────────────────

// Source-side status codes (mirror VEIL_PAIR_SOURCE_* in veilclient-ffi).
const int veilPairSourceOk = abi.veilPairSourceOk;
const int veilPairSourceNotConfigured = abi.veilPairSourceNotConfigured;
const int veilPairSourceAlreadyInProgress = abi.veilPairSourceAlreadyInProgress;
const int veilPairSourceInternalError = abi.veilPairSourceInternalError;
const int veilPairSourceWrongState = abi.veilPairSourceWrongState;
const int veilPairSourceBadHello = abi.veilPairSourceBadHello;
const int veilPairSourceUserAborted = abi.veilPairSourceUserAborted;
const int veilPairSourceBadConfirm = abi.veilPairSourceBadConfirm;

// Target-side status codes (mirror VEIL_PAIR_TARGET_*).
const int veilPairTargetOk = abi.veilPairTargetOk;
const int veilPairTargetBadUri = abi.veilPairTargetBadUri;
const int veilPairTargetExpired = abi.veilPairTargetExpired;
const int veilPairTargetAlreadyInProgress = abi.veilPairTargetAlreadyInProgress;
const int veilPairTargetBadCert = abi.veilPairTargetBadCert;
const int veilPairTargetWrongState = abi.veilPairTargetWrongState;
const int veilPairTargetInternalError = abi.veilPairTargetInternalError;

/// Max ceremony frame size (64 KiB) — recommended caller buffer size
/// for Hello / Cert / Confirm byte transfers.
const int veilMaxPairCeremonyBytes = abi.veilMaxPairCeremonyBytes;

/// OOB code length (6 ASCII digits).
const int veilPairOobCodeLen = abi.veilPairOobCodeLen;

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // password ptr (nullable)
  int, // password_len
  Pointer<Uint8>, // out_status
  Pointer<Pointer<Utf8>>, // out_uri (malloc'd; caller frees)
  Pointer<Pointer<Utf8>>, // err_out
) _pairSourceCreateInviteNative = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_pair_source_create_invite')
    .asFunction();

int veilPairSourceCreateInvite(
  Pointer<VeilHandle> handle,
  Pointer<Utf8> password, // nullable
  Pointer<Uint8> outStatus,
  Pointer<Pointer<Utf8>> outUri,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _pairSourceCreateInviteNative(
        handle,
        password == nullptr ? nullptr : password.cast<Uint8>(),
        password == nullptr ? 0 : password.length,
        outStatus,
        outUri,
        errOut);

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // hello_bytes
  int, // hello_len
  Pointer<Uint8>, // out_status
  Pointer<Uint8>, // out_oob_6
  Pointer<Uint8>, // out_cert_buf
  int, // out_cert_buf_cap
  Pointer<IntPtr>, // out_cert_len
  Pointer<Pointer<Utf8>>, // err_out
) veilPairSourceHandleHello = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_pair_source_handle_hello')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // confirm_bytes
  int, // confirm_len
  Pointer<Uint8>, // out_status
  Pointer<Pointer<Utf8>>, // err_out
) veilPairSourceHandleConfirm = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_pair_source_handle_confirm')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // uri
  int, // uri_len
  Pointer<Uint8>, // out_status
  Pointer<Uint8>, // out_hello_buf
  int, // out_hello_buf_cap
  Pointer<IntPtr>, // out_hello_len
  Pointer<Pointer<Utf8>>, // err_out
) _pairTargetConsumeUriNative = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_pair_target_consume_uri')
    .asFunction();

int veilPairTargetConsumeUri(
  Pointer<VeilHandle> handle,
  Pointer<Utf8> uri,
  Pointer<Uint8> outStatus,
  Pointer<Uint8> outHelloBuf,
  int outHelloBufCap,
  Pointer<IntPtr> outHelloLen,
  Pointer<Pointer<Utf8>> errOut,
) =>
    _pairTargetConsumeUriNative(handle, uri.cast<Uint8>(), uri.length,
        outStatus, outHelloBuf, outHelloBufCap, outHelloLen, errOut);

final int Function(
  Pointer<VeilHandle>,
  Pointer<Uint8>, // cert_bytes
  int, // cert_len
  Pointer<Uint8>, // out_status
  Pointer<Uint8>, // out_oob_6
  Pointer<Pointer<Utf8>>, // err_out
) veilPairTargetHandleCert = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_pair_target_handle_cert')
    .asFunction();

final int Function(
  Pointer<VeilHandle>,
  int, // confirmed (0 or 1)
  Pointer<Uint8>, // out_status
  Pointer<Uint8>, // out_confirm_buf
  int, // out_confirm_buf_cap
  Pointer<IntPtr>, // out_confirm_len
  Pointer<Pointer<Utf8>>, // err_out
) veilPairTargetBuildConfirm = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<VeilHandle>,
              Uint8,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_pair_target_build_confirm')
    .asFunction();

// ── Nicknames (human-readable names over veil) ───────────────────────────────
//
// Pure helpers (normalize / floor / mine / verify) are network-free; claim +
// resolve talk to the in-process embedded node (node-embedded builds only).
// Mining is chunked: each `veilNicknameMine` call is bounded by `maxHashes`;
// the caller loops off the UI isolate, threading the returned seed set back
// in as `priorSeeds`, and cancels by simply not calling again.

/// `veil_nickname_resolve` verdict: the name has no valid owner (available).
const int veilNicknameFree = abi.veilNicknameFree;

// Normalize a candidate nickname. Writes normalized ASCII bytes to *out_buf
// (free with [veilFreeBuf]). VEIL_OK, or VEIL_ERR_INVALID_ARG on a bad name.
final int Function(
  Pointer<Uint8>, // name (UTF-8)
  int, // name_len
  Pointer<Pointer<Uint8>>, // out_buf
  Pointer<IntPtr>, // out_len
  Pointer<Pointer<Utf8>>, // err_out
) veilNicknameNormalize = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_nickname_normalize')
    .asFunction();

// The cumulative PoW weight floor for a name of this length (0 on bad name).
final int Function(
  Pointer<Uint8>, // name (UTF-8)
  int, // name_len
) veilNicknameLengthFloor = nativeLib
    .lookup<
        NativeFunction<
            Uint64 Function(
              Pointer<Uint8>,
              IntPtr,
            )>>('veil_nickname_length_floor')
    .asFunction();

// Mine PoW seeds (one bounded chunk). On VEIL_OK, *out_buf holds a serialized
// outcome (free with [veilFreeBuf]):
//   hit_target:u8 | weight:u64 LE | hashes:u64 LE | seed_count:u32 LE | seeds.
final int Function(
  Pointer<Uint8>, // name (UTF-8)
  int, // name_len
  Pointer<Uint8>, // owner_node_id (32 B)
  Pointer<Uint8>, // prior_seeds (count*32 B, may be nullptr)
  int, // prior_seeds_len
  int, // target_weight (u64)
  int, // max_hashes (u64)
  Pointer<Pointer<Uint8>>, // out_buf
  Pointer<IntPtr>, // out_len
  Pointer<Pointer<Utf8>>, // err_out
) veilNicknameMine = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Uint64,
              Uint64,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_nickname_mine')
    .asFunction();

// Verify a serialized NicknameRecord (owner binding + sig + PoW + floor).
final int Function(
  Pointer<Uint8>, // record bytes
  int, // record_len
  Pointer<Pointer<Utf8>>, // err_out
) veilNicknameVerify = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_nickname_verify')
    .asFunction();

// The node id a nickname must be mined and claimed under: the IDENTITY's, not
// this device's. The PoW is bound to the owner id, so mining under the wrong
// one proves nothing for the record that gets published.
final int Function(
  Pointer<Uint8>, // node_node_id (32 B, this node's own id)
  Pointer<Uint8>, // out_owner_node_id (32 B)
  Pointer<Pointer<Utf8>>, // err_out
) veilNicknameOwnerNodeId = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_nickname_owner_node_id')
    .asFunction();

// Sign an already-mined seed set with the IDENTITY's master key and publish to
// the DHT. On VEIL_OK writes the published record's cumulative weight to
// *out_weight. `signer` is an open sovereign signer holding that master key —
// the name belongs to the identity, not to a device, so a device subkey never
// signs one. nullptr is for an identity whose master IS this node's own key.
// Errors carry the node-side reason (under-floor / taken-with-weight-W /
// signer closed or from another identity / no master on this device / no
// embedded node) in *err_out.
final int Function(
  Pointer<Uint8>, // owner_node_id (32 B)
  Pointer<Uint8>, // name (UTF-8)
  int, // name_len
  Pointer<Uint8>, // seeds (count*32 B, may be nullptr)
  int, // seeds_len
  int, // timeout_ms (u64; 0 = default)
  Pointer<VeilSovereignSigner>, // signer (may be nullptr)
  Pointer<Uint64>, // out_weight
  Pointer<Pointer<Utf8>>, // err_out
) veilNicknameClaim = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Uint8>,
              IntPtr,
              Uint64,
              Pointer<VeilSovereignSigner>,
              Pointer<Uint64>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_nickname_claim')
    .asFunction();

// Resolve the current owner of a nickname via the embedded node running as
// self_node_id. VEIL_OK = owner found (out_owner/out_weight/out_issued_at
// filled); [veilNicknameFree] = name is available; negative = error.
final int Function(
  Pointer<Uint8>, // self_node_id (32 B)
  Pointer<Uint8>, // name (UTF-8)
  int, // name_len
  int, // timeout_ms (u64; 0 = default)
  Pointer<Uint8>, // out_owner (32 B, caller-provided)
  Pointer<Uint64>, // out_weight
  Pointer<Uint64>, // out_issued_at
  Pointer<Pointer<Utf8>>, // err_out
) veilNicknameResolve = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Uint64,
              Pointer<Uint8>,
              Pointer<Uint64>,
              Pointer<Uint64>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_nickname_resolve')
    .asFunction();

// Publish an already-signed public-Space discovery carrier through the
// in-process embedded node.
final int Function(
  Pointer<Uint8>, // self_node_id (32 B)
  Pointer<Uint8>, // XS record
  int, // record_len
  Pointer<Pointer<Utf8>>, // err_out
) veilSpaceDiscoveryPublish = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              IntPtr,
              Pointer<Pointer<Utf8>>,
            )>>('veil_space_discovery_publish')
    .asFunction();

// Resolve a bounded contested replica set. Output is count:u32 LE followed by
// record_len:u32 LE | record bytes; free with veilFreeBuf.
final int Function(
  Pointer<Uint8>, // self_node_id (32 B)
  int, // route_kind: 0 direct, 1 search-token hash
  Pointer<Uint8>, // route_body (32 B)
  int, // timeout_ms
  Pointer<Pointer<Uint8>>, // out_buf
  Pointer<IntPtr>, // out_len
  Pointer<Pointer<Utf8>>, // err_out
) veilSpaceDiscoveryResolve = nativeLib
    .lookup<
        NativeFunction<
            Int32 Function(
              Pointer<Uint8>,
              Uint8,
              Pointer<Uint8>,
              Uint64,
              Pointer<Pointer<Uint8>>,
              Pointer<IntPtr>,
              Pointer<Pointer<Utf8>>,
            )>>('veil_space_discovery_resolve')
    .asFunction();
