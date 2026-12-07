// High-level idiomatic Dart wrapper around the veilclient-ffi C API.
//
// Threading: every FFI call is synchronous from Dart's POV (the Rust
// runtime owns its own tokio worker pool, the FFI surface block_on's
// internally).  Most calls here are wrapped in `Future(() {...})`, which
// defers them onto the SAME (UI) isolate's event loop — it yields once but
// does NOT offload work to another thread (diff-audit H3 corrected the prior
// comment that wrongly claimed `Isolate.run`).  Genuinely blocking / CPU-heavy
// calls must use `Isolate.run` to avoid freezing the UI: `connect` (IPC
// APP_HELLO handshake), `joinBootstrapUri` (network join), and
// `restoreIdentity{,Encrypted}` (key derivation / Argon2id) now do, as does
// `VeilStream.read()` and `notifyNetworkChanged` (IPC dispatch barrier).
// The remaining `Future(() {...})` calls are quick IPC
// round-trips; drive any that prove heavy from a worker isolate too.
//
// Memory: every Pointer<Utf8> from C must be freed with veilFreeString
// after consumption.  Every malloc'd buffer we hand to FFI is freed in
// a try/finally.  Pointer<VeilHandle> + Pointer<VeilApp> are
// owned by Dart wrappers and freed on close().

import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'bindings.dart' as ffi;
import 'mailbox.dart';
import 'secure_wipe.dart';
import 'stream.dart';
import 'types.dart';

/// Endpoint-local source selection; never encoded as a relay traffic role.
enum MediaPacketSource {
  audio(0),
  video(2),
  screen(3);

  const MediaPacketSource(this.localLane);
  final int localLane;
}

String _readErrAndFree(Pointer<Pointer<Utf8>> errOut) {
  final errPtr = errOut.value;
  if (errPtr == nullptr) return '<no detail>';
  final msg = errPtr.toDartString();
  ffi.veilFreeString(errPtr);
  errOut.value = nullptr;
  return msg;
}

/// XChaCha20-Poly1305 seal (key 32 B, nonce 24 B; no associated data) — encrypts
/// [plaintext] for the out-of-container blob store. Returns ciphertext + 16-B
/// tag. Synchronous; chunk a large blob into segments and run on a worker
/// isolate for big inputs. Crypto runs in audited Rust (`veil_seal`).
Uint8List veilSealBytes(Uint8List key, Uint8List nonce, Uint8List plaintext) =>
    _aead(ffi.veilSeal, key, nonce, plaintext, 'seal');

/// Inverse of [veilSealBytes]; throws [VeilException] on a bad key/nonce/tag.
Uint8List veilUnsealBytes(
        Uint8List key, Uint8List nonce, Uint8List ciphertext) =>
    _aead(ffi.veilUnseal, key, nonce, ciphertext, 'unseal');

Uint8List _aead(
  int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
          Pointer<Pointer<Uint8>>, Pointer<IntPtr>, Pointer<Pointer<Utf8>>)
      fn,
  Uint8List key,
  Uint8List nonce,
  Uint8List input,
  String label,
) {
  if (key.length != 32) throw ArgumentError('key must be 32 bytes');
  if (nonce.length != 24) throw ArgumentError('nonce must be 24 bytes');
  final keyP = calloc<Uint8>(32);
  final nonceP = calloc<Uint8>(24);
  final Pointer<Uint8> inP =
      input.isEmpty ? nullptr : calloc<Uint8>(input.length);
  final outBuf = calloc<Pointer<Uint8>>();
  final outLen = calloc<IntPtr>();
  final errOut = calloc<Pointer<Utf8>>();
  try {
    keyP.asTypedList(32).setAll(0, key);
    nonceP.asTypedList(24).setAll(0, nonce);
    if (input.isNotEmpty) inP.asTypedList(input.length).setAll(0, input);
    final rc = fn(keyP, nonceP, inP, input.length, outBuf, outLen, errOut);
    if (rc != 0) {
      throw VeilException('$label failed: ${_readErrAndFree(errOut)}');
    }
    final out = Uint8List.fromList(outBuf.value.asTypedList(outLen.value));
    ffi.veilFreeBuf(outBuf.value, outLen.value);
    return out;
  } finally {
    calloc.free(keyP);
    calloc.free(nonceP);
    if (input.isNotEmpty) calloc.free(inP);
    calloc.free(outBuf);
    calloc.free(outLen);
    calloc.free(errOut);
  }
}

// ── Off-isolate workers ──────────────────────────────────────────────
// TOP-LEVEL (never instance methods/closures) so an `Isolate.run(() =>
// _xWorker(handleAddr, ...))` computation captures only sendable values and can
// be sent to the worker isolate. The veil connection handle is a process-global
// token (the generational handle table lives in native memory), so the worker
// re-derives the same connection from the raw int address.

void _notifyNetworkChangedWorker(int handleAddr, int kind, int mtuHint) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final rc = ffi.veilNotifyNetworkChanged(handle, kind, mtuHint, errOut);
    if (rc != ffi.veilOk) {
      throw VeilException(
        'notify_network_changed failed: ${_readErrAndFree(errOut)}',
        code: rc,
      );
    }
  } finally {
    calloc.free(errOut);
  }
}

/// Off-isolate body of [AppHandle.openStream] — veil_stream_open blocks the
/// thread until the stream FSM is set up, so it runs here. Returns the new
/// stream's raw pointer address (re-wrapped on the main isolate).
int _openStreamWorker(int appAddr, Uint8List dstNode, Uint8List dstApp,
    int endpoint, int window) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final dn = calloc<Uint8>(32)..asTypedList(32).setAll(0, dstNode);
  final da = calloc<Uint8>(32)..asTypedList(32).setAll(0, dstApp);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final ptr = ffi.veilStreamOpen(app, dn, da, endpoint, window, errOut);
    if (ptr == nullptr) {
      throw VeilException('stream open failed: ${_readErrAndFree(errOut)}');
    }
    return ptr.address;
  } finally {
    calloc.free(dn);
    calloc.free(da);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [AppHandle.acceptStream] — the blocking veil_stream_accept
/// runs here so an accept loop never freezes the UI. Returns null on timeout,
/// throws on a fatal error, or the accepted stream's raw pointer address + the
/// initiator node_id (re-wrapped on the main isolate via the global handle table).
({int streamAddr, Uint8List src, int provenance})? _acceptStreamWorker(
    int appAddr, int timeoutMs) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final outNode = calloc<Uint8>(32);
  // Pre-set to the fail-closed value: if the native call ever returned without
  // writing it, the caller must read "unverified", not whatever the allocator
  // left behind (X/V-01).
  final outProvenance = calloc<Uint8>(1)..value = ffi.veilProvenanceClaimed;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final ptr =
        ffi.veilStreamAccept(app, timeoutMs, outNode, outProvenance, errOut);
    if (ptr == nullptr) {
      if (errOut.value == nullptr) return null; // timeout
      final detail = _readErrAndFree(errOut);
      final closed = detail == 'inbound-stream channel closed' ||
          detail == 'inbound-stream receiver gone (app closed)';
      throw VeilException('stream accept failed: $detail',
          code: closed ? ffi.veilErrClosed : ffi.veilErr);
    }
    return (
      streamAddr: ptr.address,
      src: Uint8List.fromList(outNode.asTypedList(32)),
      provenance: outProvenance.value,
    );
  } finally {
    calloc.free(outNode);
    calloc.free(outProvenance);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [VeilClient.openAnonStream] — veil_anon_stream_open
/// blocks until the hub binds + the stream is set up. Returns the stream's raw
/// pointer address.
int _anonStreamOpenWorker(int handleAddr, Uint8List dstNode, Uint8List dstApp) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final dn = calloc<Uint8>(32)..asTypedList(32).setAll(0, dstNode);
  final da = calloc<Uint8>(32)..asTypedList(32).setAll(0, dstApp);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final ptr = ffi.veilAnonStreamOpen(handle, dn, da, errOut);
    if (ptr == nullptr) {
      throw VeilException(
          'anon stream open failed: ${_readErrAndFree(errOut)}');
    }
    return ptr.address;
  } finally {
    calloc.free(dn);
    calloc.free(da);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [VeilClient.warmAnonStreamPeer] — the native call is
/// fire-and-forget but the first invocation may lazily bind the stream hub,
/// so keep it off the UI isolate like the other anon-stream entry points.
void _anonStreamWarmPeerWorker(int handleAddr, Uint8List dstNode) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final dn = calloc<Uint8>(32)..asTypedList(32).setAll(0, dstNode);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final rc = ffi.veilAnonStreamWarmPeer(handle, dn, errOut);
    if (rc != 0) {
      throw VeilException(
          'anon stream warm failed: ${_readErrAndFree(errOut)}');
    }
  } finally {
    calloc.free(dn);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [VeilClient.openMediaChannel] — the first call may
/// lazily bind the stream hub, so keep it off the UI isolate. Returns the
/// opaque channel id (0 on error → thrown here).
int _mediaOpenChannelWorker(
    int handleAddr, Uint8List peerNode, Uint8List txKey, Uint8List rxKey) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final pn = calloc<Uint8>(32)..asTypedList(32).setAll(0, peerNode);
  final tx = calloc<Uint8>(32)..asTypedList(32).setAll(0, txKey);
  final rx = calloc<Uint8>(32)..asTypedList(32).setAll(0, rxKey);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final chan = ffi.veilMediaOpenChannel(handle, pn, tx, rx, errOut);
    if (chan == 0) {
      throw VeilException('media open failed: ${_readErrAndFree(errOut)}');
    }
    return chan;
  } finally {
    calloc.free(pn);
    zeroizeNative(tx, 32);
    zeroizeNative(rx, 32);
    calloc.free(tx);
    calloc.free(rx);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [AppHandle.openDirectMediaChannel]. The native media
/// channel keeps the app sender and pumps RTP/RTCP over direct app datagrams.
int _directMediaOpenChannelWorker(
    int appAddr,
    Uint8List peerNode,
    Uint8List peerApp,
    int peerEndpoint,
    Uint8List txKey,
    Uint8List rxKey,
    int secondaryAppAddr,
    int screenAppAddr) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final pn = calloc<Uint8>(32)..asTypedList(32).setAll(0, peerNode);
  final pa = calloc<Uint8>(32)..asTypedList(32).setAll(0, peerApp);
  final tx = calloc<Uint8>(32)..asTypedList(32).setAll(0, txKey);
  final rx = calloc<Uint8>(32)..asTypedList(32).setAll(0, rxKey);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final chan = ffi.veilMediaOpenDirectChannel(
        app, pn, pa, peerEndpoint, tx, rx, errOut);
    if (chan == 0) {
      throw VeilException(
          'direct media open failed: ${_readErrAndFree(errOut)}');
    }
    _setSecondaryMediaSender(chan, secondaryAppAddr, errOut);
    _setScreenMediaSender(chan, screenAppAddr, errOut);
    return chan;
  } finally {
    calloc.free(pn);
    calloc.free(pa);
    zeroizeNative(tx, 32);
    zeroizeNative(rx, 32);
    calloc.free(tx);
    calloc.free(rx);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [AppHandle.openRelayMediaChannel].
int _relayMediaOpenChannelWorker(
    int appAddr,
    Uint8List peerNode,
    Uint8List peerApp,
    int peerEndpoint,
    Uint8List txKey,
    Uint8List rxKey,
    int secondaryAppAddr,
    int screenAppAddr,
    bool primaryOnlyPreparation) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final pn = calloc<Uint8>(32)..asTypedList(32).setAll(0, peerNode);
  final pa = calloc<Uint8>(32)..asTypedList(32).setAll(0, peerApp);
  final tx = calloc<Uint8>(32)..asTypedList(32).setAll(0, txKey);
  final rx = calloc<Uint8>(32)..asTypedList(32).setAll(0, rxKey);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final chan = primaryOnlyPreparation
        ? ffi.veilMediaOpenRelayChannelWithPreparation(
            app, pn, pa, peerEndpoint, tx, rx, true, errOut)
        : ffi.veilMediaOpenRelayChannel(
            app, pn, pa, peerEndpoint, tx, rx, errOut);
    if (chan == 0) {
      throw VeilException(
          'relay media open failed: ${_readErrAndFree(errOut)}');
    }
    _setSecondaryMediaSender(chan, secondaryAppAddr, errOut);
    _setScreenMediaSender(chan, screenAppAddr, errOut);
    return chan;
  } finally {
    calloc.free(pn);
    calloc.free(pa);
    zeroizeNative(tx, 32);
    zeroizeNative(rx, 32);
    calloc.free(tx);
    calloc.free(rx);
    calloc.free(errOut);
  }
}

// Install before returning the channel to its producer. An invalid secondary
// binding must not leak either native pump created by the open operation.
void _setSecondaryMediaSender(
    int chan, int secondaryAppAddr, Pointer<Pointer<Utf8>> errOut) {
  if (secondaryAppAddr == 0) return;
  final rc = ffi.veilMediaChannelSetSecondarySender(
      chan, Pointer<ffi.VeilApp>.fromAddress(secondaryAppAddr), errOut);
  if (rc != 0) {
    ffi.veilMediaCloseChannel(chan);
    throw VeilException(
        'secondary media sender failed: ${_readErrAndFree(errOut)}',
        code: rc);
  }
}

// Install the screen writer before exposing the native channel to capture.
void _setScreenMediaSender(
    int chan, int screenAppAddr, Pointer<Pointer<Utf8>> errOut) {
  if (screenAppAddr == 0) return;
  final rc = ffi.veilMediaChannelSetScreenSender(
      chan, Pointer<ffi.VeilApp>.fromAddress(screenAppAddr), errOut);
  if (rc != 0) {
    ffi.veilMediaCloseChannel(chan);
    throw VeilException(
        'screen media sender failed: ${_readErrAndFree(errOut)}',
        code: rc);
  }
}

int _configureMediaProbesWorker(
    int channel,
    int directApp,
    int relayApp,
    Uint8List directPeer,
    Uint8List directPeerApp,
    Uint8List relayPeer,
    Uint8List relayPeerApp,
    int endpoint) {
  final direct = calloc<ffi.VeilMediaProbePathStruct>();
  final relay = calloc<ffi.VeilMediaProbePathStruct>();
  try {
    void fill(Pointer<ffi.VeilMediaProbePathStruct> path, int app,
        Uint8List node, Uint8List peerApp) {
      path.ref.app = Pointer<ffi.VeilApp>.fromAddress(app);
      for (var i = 0; i < 32; i++) {
        path.ref.peerNodeId[i] = node[i];
        path.ref.peerAppId[i] = peerApp[i];
      }
      path.ref.peerEndpointId = endpoint;
    }

    fill(direct, directApp, directPeer, directPeerApp);
    fill(relay, relayApp, relayPeer, relayPeerApp);
    return ffi.veilMediaChannelConfigurePathProbes(channel, direct, relay);
  } finally {
    calloc.free(direct);
    calloc.free(relay);
  }
}

/// Off-isolate body of [VeilClient.nodeId] — the native call performs an IPC
/// request via tokio block_on, so it must not run on Flutter's UI isolate.
Uint8List _nodeIdWorker(int handleAddr) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final out = calloc<Uint8>(32);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final rc = ffi.veilGetNodeId(handle, out, errOut);
    if (rc != ffi.veilOk) {
      throw VeilException('get_node_id failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
    return Uint8List.fromList(out.asTypedList(32));
  } finally {
    calloc.free(out);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [VeilClient.joinBootstrapUri]. The daemon may dial and
/// negotiate a transport before returning, so this is not a quick IPC query:
/// Android recorded an input-dispatch ANR with the UI thread blocked in
/// `veil_join_bootstrap_uri` when it ran through `Future(() {...})`.
({int status, Uint8List peerNodeId, String? detail}) _joinBootstrapUriWorker(
  int handleAddr,
  String uri,
  String? password,
  String? expectedIssuerPk,
) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final uriC = uri.toNativeUtf8();
  final pwC = password == null ? nullptr : password.toNativeUtf8();
  final pkC =
      expectedIssuerPk == null ? nullptr : expectedIssuerPk.toNativeUtf8();
  final outNodeId = calloc<Uint8>(32);
  final outStatus = calloc<Uint8>();
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final rc = ffi.veilJoinBootstrapUri(
      handle,
      uriC,
      pwC,
      pkC,
      outNodeId,
      outStatus,
      errOut,
    );
    if (rc != ffi.veilOk) {
      throw VeilException(
        'join_bootstrap_uri failed: ${_readErrAndFree(errOut)}',
        code: rc,
      );
    }
    // err_out on success-paths carries a detail string (decode error message
    // or similar) rather than a transport error.
    final errPtr = errOut.value;
    String? detail;
    if (errPtr != nullptr) {
      detail = errPtr.toDartString();
      ffi.veilFreeString(errPtr);
      errOut.value = nullptr;
    }
    return (
      status: outStatus.value,
      peerNodeId: Uint8List.fromList(outNodeId.asTypedList(32)),
      detail: detail,
    );
  } finally {
    calloc.free(uriC);
    if (pwC != nullptr) {
      zeroizeNative(pwC.cast<Uint8>(), pwC.length);
      calloc.free(pwC);
    }
    if (pkC != nullptr) calloc.free(pkC);
    calloc.free(outNodeId);
    calloc.free(outStatus);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [VeilClient.peerPnetStatus]. Bounded at 2 s natively,
/// but the shared client mutex can hold it for that whole window — keep it off
/// the UI thread.
({bool admitted, bool hasCert}) _peerPnetStatusWorker(
  int handleAddr,
  Uint8List peerNodeId,
) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final peerC = calloc<Uint8>(32);
  final outAdmitted = calloc<Uint8>();
  final outHasCert = calloc<Uint8>();
  final errOut = calloc<Pointer<Utf8>>();
  try {
    peerC.asTypedList(32).setAll(0, peerNodeId);
    final rc = ffi.veilPeerPnetStatus(
      handle,
      peerC,
      outAdmitted,
      outHasCert,
      errOut,
    );
    if (rc != ffi.veilOk) {
      throw VeilException(
        'peer_pnet_status failed: ${_readErrAndFree(errOut)}',
        code: rc,
      );
    }
    return (admitted: outAdmitted.value != 0, hasCert: outHasCert.value != 0);
  } finally {
    calloc.free(peerC);
    calloc.free(outAdmitted);
    calloc.free(outHasCert);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [VeilClient.attemptP2PHolePunch]. Bounded at 10 s
/// natively (5 s daemon budget + IPC slack) and holds the shared client
/// mutex the whole time — must stay off the UI thread.
int _attemptHolePunchWorker(int handleAddr, Uint8List peerNodeId) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final peerC = calloc<Uint8>(32);
  final outStatus = calloc<Uint8>();
  final errOut = calloc<Pointer<Utf8>>();
  try {
    peerC.asTypedList(32).setAll(0, peerNodeId);
    final rc = ffi.veilAttemptP2PHolePunch(handle, peerC, outStatus, errOut);
    if (rc != ffi.veilOk) {
      throw VeilException(
        'attempt_p2p_hole_punch failed: ${_readErrAndFree(errOut)}',
        code: rc,
      );
    }
    return outStatus.value;
  } finally {
    calloc.free(peerC);
    calloc.free(outStatus);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [VeilClient.listenTransports]. Bounded at 2 s natively,
/// but the shared client mutex can hold it for that whole window — keep it off
/// the UI thread.
List<String> _listenTransportsWorker(int handleAddr) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final outUris = calloc<Pointer<Utf8>>();
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final rc = ffi.veilListenTransports(handle, outUris, errOut);
    if (rc != ffi.veilOk) {
      throw VeilException(
        'listen_transports failed: ${_readErrAndFree(errOut)}',
        code: rc,
      );
    }
    final ptr = outUris.value;
    if (ptr == nullptr) return const [];
    final joined = ptr.toDartString();
    ffi.veilFreeString(ptr);
    return [
      for (final u in joined.split('\n'))
        if (u.isNotEmpty) u,
    ];
  } finally {
    calloc.free(outUris);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [VeilClient.acceptAnonStream]. Null on timeout; throws on
/// a fatal error; else the stream address + the initiator's node id + onion-
/// stream app id.
({int streamAddr, Uint8List src, Uint8List srcApp})? _anonStreamAcceptWorker(
    int handleAddr, int timeoutMs) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final outNode = calloc<Uint8>(32);
  final outApp = calloc<Uint8>(32);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final ptr =
        ffi.veilAnonStreamAccept(handle, timeoutMs, outNode, outApp, errOut);
    if (ptr == nullptr) {
      if (errOut.value == nullptr) return null; // timeout
      final detail = _readErrAndFree(errOut);
      final closed = detail == 'anon stream accept channel closed' ||
          detail == 'anon stream accept: connection closed';
      throw VeilException('anon stream accept failed: $detail',
          code: closed ? ffi.veilErrClosed : ffi.veilErr);
    }
    return (
      streamAddr: ptr.address,
      src: Uint8List.fromList(outNode.asTypedList(32)),
      srcApp: Uint8List.fromList(outApp.asTypedList(32)),
    );
  } finally {
    calloc.free(outNode);
    calloc.free(outApp);
    calloc.free(errOut);
  }
}

({Uint8List key, int validUntilUnix})? _lookupRelayX25519Worker(
    int handleAddr, Uint8List nodeId) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final node = calloc<Uint8>(32);
  final out = calloc<Uint8>(32);
  final until = calloc<Uint64>();
  final errOut = calloc<Pointer<Utf8>>();
  try {
    node.asTypedList(32).setAll(0, nodeId);
    // The stamped export. It answers the question the bare one could not: how
    // long this is the relay's key. Without it the ad built from the key runs
    // for its own thirty days regardless (report17 V17-M1).
    final rc =
        ffi.veilLookupRelayX25519WithExpiry(handle, node, out, until, errOut);
    if (rc == ffi.veilRelayX25519Unavailable) return null;
    if (rc != ffi.veilOk) {
      throw VeilException(
          'lookup_relay_x25519 failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
    return (
      key: Uint8List.fromList(out.asTypedList(32)),
      validUntilUnix: until.value,
    );
  } finally {
    calloc.free(node);
    calloc.free(out);
    calloc.free(until);
    calloc.free(errOut);
  }
}

List<VeilPeer> _peersWorker(int handleAddr) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final out = <VeilPeer>[];
  final errOut = calloc<Pointer<Utf8>>();
  // The callback is created INSIDE this worker isolate, so `isolateLocal` runs
  // it inline on this isolate for the duration of veil_peers_list — we
  // accumulate into `out` directly and return it (plain data, sendable back).
  final cb = NativeCallable<ffi.VeilPeerCbNative>.isolateLocal(
    (Pointer<Void> user, Pointer<Uint8> nodeId, int state, int direction,
        Pointer<Uint8> transport, int transportLen, int caps) {
      final id = Uint8List.fromList(nodeId.asTypedList(32));
      final uri = transportLen > 0
          ? utf8.decode(transport.asTypedList(transportLen),
              allowMalformed: true)
          : '';
      out.add(VeilPeer(
        nodeId: id,
        state: VeilPeerState.fromWire(state),
        direction: VeilPeerDirection.fromWire(direction),
        transport: uri,
        caps: caps < 0 ? null : caps,
      ));
    },
  );
  try {
    final rc = ffi.veilPeersList(handle, cb.nativeFunction, nullptr, errOut);
    if (rc != ffi.veilOk) {
      throw VeilException('peers_list failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
    return out;
  } finally {
    cb.close();
    calloc.free(errOut);
  }
}

void _registerRendezvousPublisherWorker(
  int handleAddr,
  Uint8List rendezvousNodeId,
  Uint8List authCookie,
  int validityWindowSecs,
  int relayKemAlgo,
  Uint8List kem,
  int relayKemValidUntilUnix,
) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final nodeId = calloc<Uint8>(32);
  final cookie = calloc<Uint8>(16);
  final kemPtr = kem.isNotEmpty ? calloc<Uint8>(kem.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    nodeId.asTypedList(32).setAll(0, rendezvousNodeId);
    cookie.asTypedList(16).setAll(0, authCookie);
    if (kem.isNotEmpty) kemPtr.asTypedList(kem.length).setAll(0, kem);
    final rc = ffi.veilRegisterRendezvousPublisherWithExpiry(
        handle,
        nodeId,
        cookie,
        validityWindowSecs,
        relayKemAlgo,
        kemPtr,
        kem.length,
        relayKemValidUntilUnix,
        errOut);
    if (rc != ffi.veilOk) {
      throw VeilException(
          'register_rendezvous_publisher failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
  } finally {
    calloc.free(nodeId);
    calloc.free(cookie);
    if (kemPtr != nullptr) calloc.free(kemPtr);
    calloc.free(errOut);
  }
}

Uint8List _registerEphemeralOnionServiceWorker(
  int handleAddr,
  Uint8List seed,
  int hopCount,
  int providerSlot,
) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final seedPtr = calloc<Uint8>(32)..asTypedList(32).setAll(0, seed);
  final publicKey = calloc<Uint8>(32);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final rc = ffi.veilRegisterEphemeralOnionServiceZeroizeV2(
      handle,
      seedPtr,
      hopCount,
      providerSlot,
      publicKey,
      errOut,
    );
    if (rc != ffi.veilOk) {
      throw VeilException(
        'register_ephemeral_onion_service failed: ${_readErrAndFree(errOut)}',
        code: rc,
      );
    }
    return Uint8List.fromList(publicKey.asTypedList(32));
  } finally {
    seed.fillRange(0, seed.length, 0);
    seedPtr.asTypedList(32).fillRange(0, 32, 0);
    calloc.free(seedPtr);
    calloc.free(publicKey);
    calloc.free(errOut);
  }
}

int _bindEndpointWorker(
  int handleAddr,
  String namespace,
  String name,
  int endpointId,
  bool named,
  bool deviceScoped,
) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final nsC = namespace.toNativeUtf8();
  final nameC = name.toNativeUtf8();
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final app = deviceScoped
        ? ffi.veilBindDeviceScoped(handle, nsC, nameC, endpointId, errOut)
        : named
            ? ffi.veilBindNamed(handle, nsC, nameC, endpointId, errOut)
            : ffi.veilBind(handle, nsC, nameC, endpointId, errOut);
    if (app == nullptr) {
      throw VeilException('bind failed: ${_readErrAndFree(errOut)}');
    }
    return app.address;
  } finally {
    calloc.free(nsC);
    calloc.free(nameC);
    calloc.free(errOut);
  }
}

int _bindCapabilityWorker(
  int handleAddr,
  Uint8List namespace,
  Uint8List name,
  int endpointId,
) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final nsPtr = calloc<Uint8>(namespace.length)
    ..asTypedList(namespace.length).setAll(0, namespace);
  final namePtr = calloc<Uint8>(name.length)
    ..asTypedList(name.length).setAll(0, name);
  final errOut = calloc<Pointer<Utf8>>();
  try {
    final app = ffi.veilBindCapability(
      handle,
      nsPtr,
      namespace.length,
      namePtr,
      name.length,
      endpointId,
      errOut,
    );
    if (app == nullptr) {
      throw VeilException(
        'bind capability failed: ${_readErrAndFree(errOut)}',
      );
    }
    return app.address;
  } finally {
    calloc.free(nsPtr);
    calloc.free(namePtr);
    calloc.free(errOut);
  }
}

// The four anonymous-send entrypoints below were originally wrapped in
// `Future(() {...})`, which only DEFERS the work to a later microtask on the
// SAME isolate — the synchronous, network-blocking FFI still ran on the UI
// isolate. On a busy/slow node (mobile, NAT'd relay churn) the send can block
// for seconds; on Android a >5s block on the main thread is a fatal ANR, which
// is exactly what crashed the phone (chronic ANRs parked in
// `veil_send_anonymous_*`). Mirroring peers()/seal()/lookup(), these now run on
// a worker isolate via `Isolate.run` so a blocking send can never freeze the UI
// (or ANR-kill the app). The send remains fire-and-forget from the caller's POV.

void _sendAnonymousDirectWorker(
  int handleAddr,
  Uint8List targetNodeId,
  Uint8List targetX25519Pk,
  Uint8List targetAppId,
  int targetEndpointId,
  Uint8List srcAppId,
  int hopCount,
  Uint8List data,
) {
  final handle = Pointer<ffi.VeilHandle>.fromAddress(handleAddr);
  final nodeId = calloc<Uint8>(32);
  final x25519 = calloc<Uint8>(32);
  final appId = calloc<Uint8>(32);
  final srcApp = calloc<Uint8>(32);
  final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    nodeId.asTypedList(32).setAll(0, targetNodeId);
    x25519.asTypedList(32).setAll(0, targetX25519Pk);
    appId.asTypedList(32).setAll(0, targetAppId);
    srcApp.asTypedList(32).setAll(0, srcAppId);
    if (data.isNotEmpty) {
      dataPtr.asTypedList(data.length).setAll(0, data);
    }
    final rc = ffi.veilSendAnonymousDirect(handle, nodeId, x25519, appId,
        targetEndpointId, srcApp, hopCount, dataPtr, data.length, errOut);
    if (rc != ffi.veilOk) {
      throw VeilException(
          'send_anonymous_direct failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
  } finally {
    calloc.free(nodeId);
    calloc.free(x25519);
    calloc.free(appId);
    calloc.free(srcApp);
    if (dataPtr != nullptr) calloc.free(dataPtr);
    calloc.free(errOut);
  }
}

void _sendAnonymousAuthenticatedWorker(int appAddr, Uint8List dstNodeId,
    Uint8List dstAppId, int dstEndpointId, Uint8List data) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final dstNode = calloc<Uint8>(32);
  final dstApp = calloc<Uint8>(32);
  final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    dstNode.asTypedList(32).setAll(0, dstNodeId);
    dstApp.asTypedList(32).setAll(0, dstAppId);
    if (data.isNotEmpty) {
      dataPtr.asTypedList(data.length).setAll(0, data);
    }
    final rc = ffi.veilSendAnonymousAuthenticated(
        app, dstNode, dstApp, dstEndpointId, dataPtr, data.length, errOut);
    if (rc != ffi.veilOk) {
      throw VeilException(
          'anonymous authenticated send failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
  } finally {
    calloc.free(dstNode);
    calloc.free(dstApp);
    if (dataPtr != nullptr) calloc.free(dataPtr);
    calloc.free(errOut);
  }
}

void _sendAnonymousAuthenticatedWithReplyWorker(
    int appAddr,
    Uint8List dstNodeId,
    Uint8List dstAppId,
    int dstEndpointId,
    int replyEndpointId,
    Uint8List data) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final dstNode = calloc<Uint8>(32);
  final dstApp = calloc<Uint8>(32);
  final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    dstNode.asTypedList(32).setAll(0, dstNodeId);
    dstApp.asTypedList(32).setAll(0, dstAppId);
    if (data.isNotEmpty) {
      dataPtr.asTypedList(data.length).setAll(0, data);
    }
    final rc = ffi.veilSendAnonymousAuthenticatedWithReply(app, dstNode, dstApp,
        dstEndpointId, replyEndpointId, dataPtr, data.length, errOut);
    if (rc != ffi.veilOk) {
      throw VeilException(
          'anonymous authenticated send failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
  } finally {
    calloc.free(dstNode);
    calloc.free(dstApp);
    if (dataPtr != nullptr) calloc.free(dataPtr);
    calloc.free(errOut);
  }
}

void _sendAnonymousAuthenticatedDirectWithReplyWorker(
    int appAddr,
    Uint8List dstNodeId,
    Uint8List dstX25519Pk,
    Uint8List dstAppId,
    int dstEndpointId,
    int replyEndpointId,
    Uint8List data) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final dstNode = calloc<Uint8>(32);
  final dstX25519 = calloc<Uint8>(32);
  final dstApp = calloc<Uint8>(32);
  final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    dstNode.asTypedList(32).setAll(0, dstNodeId);
    dstX25519.asTypedList(32).setAll(0, dstX25519Pk);
    dstApp.asTypedList(32).setAll(0, dstAppId);
    if (data.isNotEmpty) {
      dataPtr.asTypedList(data.length).setAll(0, data);
    }
    final rc = ffi.veilSendAnonymousAuthenticatedDirectWithReply(
        app,
        dstNode,
        dstX25519,
        dstApp,
        dstEndpointId,
        replyEndpointId,
        dataPtr,
        data.length,
        errOut);
    if (rc != ffi.veilOk) {
      throw VeilException(
          'anonymous authenticated direct send failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
  } finally {
    calloc.free(dstNode);
    calloc.free(dstX25519);
    calloc.free(dstApp);
    if (dataPtr != nullptr) calloc.free(dataPtr);
    calloc.free(errOut);
  }
}

void _sendReplyWorker(int appAddr, int replyId, Uint8List data) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    if (data.isNotEmpty) {
      dataPtr.asTypedList(data.length).setAll(0, data);
    }
    final rc = ffi.veilSendReply(app, replyId, dataPtr, data.length, errOut);
    if (rc != ffi.veilOk) {
      throw VeilException('reply send failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
  } finally {
    if (dataPtr != nullptr) calloc.free(dataPtr);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [AppHandle.send]. The native `veil_send` takes the app
/// sender lock and `block_on`s the daemon send path. That is usually quick, but
/// call signaling heartbeats exercise it during exactly the busy media periods
/// where a contended node can park the caller; keep it off Flutter's UI isolate.
/// Off-isolate body of [AppHandle.sendToMyDevices]. Identical to
/// [_sendWorker] but for the native entry point: the flag it sets is what
/// stops the node short-circuiting a self-addressed frame into a local
/// delivery that never leaves the machine.
void _sendToMyDevicesWorker(int appAddr, Uint8List myNodeId, Uint8List dstAppId,
    int dstEndpointId, Uint8List data) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final mine = calloc<Uint8>(32);
  final dstApp = calloc<Uint8>(32);
  final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    mine.asTypedList(32).setAll(0, myNodeId);
    dstApp.asTypedList(32).setAll(0, dstAppId);
    if (data.isNotEmpty) {
      dataPtr.asTypedList(data.length).setAll(0, data);
    }
    final rc = ffi.veilSendToMyDevices(
      app,
      mine,
      dstApp,
      dstEndpointId,
      dataPtr,
      data.length,
      errOut,
    );
    if (rc != ffi.veilOk) {
      throw VeilException('send failed: ${_readErrAndFree(errOut)}', code: rc);
    }
  } finally {
    calloc.free(mine);
    calloc.free(dstApp);
    if (dataPtr != nullptr) calloc.free(dataPtr);
    calloc.free(errOut);
  }
}

void _sendWorker(int appAddr, Uint8List dstNodeId, Uint8List dstAppId,
    int dstEndpointId, Uint8List data, bool boundedReliable, bool retryViaRelay) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final dstNode = calloc<Uint8>(32);
  final dstApp = calloc<Uint8>(32);
  final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    dstNode.asTypedList(32).setAll(0, dstNodeId);
    dstApp.asTypedList(32).setAll(0, dstAppId);
    if (data.isNotEmpty) {
      dataPtr.asTypedList(data.length).setAll(0, data);
    }
    final send = retryViaRelay
        ? ffi.veilSendRetryViaRelay ?? ffi.veilSend
        : boundedReliable
            ? ffi.veilSendBoundedReliable
            : ffi.veilSend;
    final rc = send(
      app,
      dstNode,
      dstApp,
      dstEndpointId,
      dataPtr,
      data.length,
      errOut,
    );
    if (rc != ffi.veilOk) {
      throw VeilException('send failed: ${_readErrAndFree(errOut)}', code: rc);
    }
  } finally {
    calloc.free(dstNode);
    calloc.free(dstApp);
    if (dataPtr != nullptr) calloc.free(dataPtr);
    calloc.free(errOut);
  }
}

void _sendOnLocalLaneWorker(
    int appAddr,
    Uint8List dstNodeId,
    Uint8List dstAppId,
    int dstEndpointId,
    Uint8List data,
    int localLane,
    bool anonymous) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final dstNode = calloc<Uint8>(32);
  final dstApp = calloc<Uint8>(32);
  final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    dstNode.asTypedList(32).setAll(0, dstNodeId);
    dstApp.asTypedList(32).setAll(0, dstAppId);
    if (data.isNotEmpty) dataPtr.asTypedList(data.length).setAll(0, data);
    final rc = ffi.veilSendOnLocalLane(app, dstNode, dstApp, dstEndpointId,
        dataPtr, data.length, localLane, anonymous ? 1 : 0, errOut);
    if (rc != ffi.veilOk) {
      throw VeilException('local-lane send failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
  } finally {
    calloc.free(dstNode);
    calloc.free(dstApp);
    if (dataPtr != nullptr) calloc.free(dataPtr);
    calloc.free(errOut);
  }
}

/// Off-isolate body of [AppHandle.sendRealtime]. This is the native
/// APP_RT_SEND path: it only uses an already-active direct peer session and
/// fails promptly when none exists, allowing the caller's durable fallback to
/// proceed without a DHT lookup.
void _sendRealtimeWorker(int appAddr, Uint8List dstNodeId, Uint8List dstAppId,
    int dstEndpointId, Uint8List data) {
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final dstNode = calloc<Uint8>(32);
  final dstApp = calloc<Uint8>(32);
  final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    dstNode.asTypedList(32).setAll(0, dstNodeId);
    dstApp.asTypedList(32).setAll(0, dstAppId);
    if (data.isNotEmpty) {
      dataPtr.asTypedList(data.length).setAll(0, data);
    }
    final rc = ffi.veilSendRealtime(
      app,
      dstNode,
      dstApp,
      dstEndpointId,
      dataPtr,
      data.length,
      errOut,
    );
    if (rc != ffi.veilOk) {
      throw VeilException(
        'realtime send failed: ${_readErrAndFree(errOut)}',
        code: rc,
      );
    }
  } finally {
    calloc.free(dstNode);
    calloc.free(dstApp);
    if (dataPtr != nullptr) calloc.free(dataPtr);
    calloc.free(errOut);
  }
}

bool _reportLocalSourcePressureWorker(
    int appAddr, bool pressured, int sampledAtMs, int? growthHoldStartedAtMs,
    bool recoveryProbe) {
  final report = ffi.veilAppReportLocalSourcePressure;
  if (report == null) return false;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    if (!pressured && recoveryProbe) {
      final probe = ffi.veilAppReportLocalSourceRecoveryProbe;
      if (probe == null) return false;
      final rc =
          probe(Pointer<ffi.VeilApp>.fromAddress(appAddr), sampledAtMs, errOut);
      if (rc < 0) {
        throw VeilException(
            'local source recovery probe failed: ${_readErrAndFree(errOut)}',
            code: rc);
      }
      return rc == ffi.veilOk;
    }
    final hold = ffi.veilAppHoldLocalSourceGrowth;
    if (!pressured && growthHoldStartedAtMs != null && hold != null) {
      final rc = hold(Pointer<ffi.VeilApp>.fromAddress(appAddr), sampledAtMs,
          growthHoldStartedAtMs, errOut);
      if (rc < 0) {
        throw VeilException(
            'local source growth hold failed: ${_readErrAndFree(errOut)}',
            code: rc);
      }
      if (rc == ffi.veilOk) return true;
      // Stale/expired reports never become fresh healthy permissions. Only an
      // explicitly unsupported daemon permits the compatibility fallback.
      if (rc != 1) return false;
      // Older daemons retain the existing healthy admission. Unknown would
      // expire the DATA lease; it is not a compatible growth-hold fallback.
    }
    final rc = report(Pointer<ffi.VeilApp>.fromAddress(appAddr),
        pressured ? 1 : 0, sampledAtMs, errOut);
    if (rc < 0) {
      throw VeilException(
          'local source feedback failed: ${_readErrAndFree(errOut)}',
          code: rc);
    }
    return rc == ffi.veilOk;
  } finally {
    calloc.free(errOut);
  }
}

/// Off-isolate relay-realtime path for latency-critical control when the
/// destination has no admitted direct session. Older native packages do not
/// expose the symbol; surface that as an ordinary failure so callers can keep
/// their contact/mailbox fallback.
void _sendRelayRealtimeWorker(int appAddr, Uint8List dstNodeId,
    Uint8List dstAppId, int dstEndpointId, Uint8List data) {
  final sendRelayRealtime = ffi.veilSendRelayRealtime;
  if (sendRelayRealtime == null) {
    throw UnsupportedError('native veilclient has no relay realtime ABI');
  }
  final app = Pointer<ffi.VeilApp>.fromAddress(appAddr);
  final dstNode = calloc<Uint8>(32);
  final dstApp = calloc<Uint8>(32);
  final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
  final errOut = calloc<Pointer<Utf8>>();
  try {
    dstNode.asTypedList(32).setAll(0, dstNodeId);
    dstApp.asTypedList(32).setAll(0, dstAppId);
    if (data.isNotEmpty) {
      dataPtr.asTypedList(data.length).setAll(0, data);
    }
    final rc = sendRelayRealtime(
      app,
      dstNode,
      dstApp,
      dstEndpointId,
      dataPtr,
      data.length,
      errOut,
    );
    if (rc != ffi.veilOk) {
      throw VeilException(
        'relay realtime send failed: ${_readErrAndFree(errOut)}',
        code: rc,
      );
    }
  } finally {
    calloc.free(dstNode);
    calloc.free(dstApp);
    if (dataPtr != nullptr) calloc.free(dataPtr);
    calloc.free(errOut);
  }
}

/// GC-time safety-net: if a Dart `VeilClient` becomes unreachable
/// without calling [VeilClient.close], the finalizer fires
/// `veil_close` to release the daemon-side handle.  Explicit close
/// detaches the finalizer first to avoid double-free (the C-side magic
/// guard would catch it anyway, but a clean detach is cheaper).
final _veilClientFinalizer = NativeFinalizer(
  ffi.veilCloseFinalizerPtr.cast<NativeFinalizerFunction>(),
);

/// Connected veil client.  Construct via [VeilClient.connect].
class VeilClient implements Finalizable {
  VeilClient._(this._handle, this.socketPath) {
    _veilClientFinalizer.attach(this, _handle.cast(), detach: this);
  }

  final Pointer<ffi.VeilHandle> _handle;

  /// Path used to open this connection (verbatim from [connect]).  Retained
  /// so background-handler helpers like [VeilPush.drainMailbox] can
  /// re-open a fresh client from a separate Dart isolate without
  /// requiring the consumer to thread the path through the app's own
  /// state.  Treated as an anchor (parent-dir ipc.port / ipc.token
  /// sidecars detected automatically), same as the `connect` arg.
  final String socketPath;

  bool _closed = false;
  bool _ipcEnded = false;

  StreamController<VeilEvent>? _eventController;
  NativeCallable<ffi.VeilEventCbNative>? _eventCallable;

  /// Lazy-constructed mailbox surface sharing this client's daemon
  /// connection.  Re-use the same instance across calls — Mailbox
  /// is stateless on the Dart side, the borrowed handle gives it
  /// access to the daemon.
  VeilMailbox? _mailbox;

  /// Connect to the veil daemon's IPC socket and perform the
  /// APP_HELLO handshake.  Throws [VeilException] on failure.
  ///
  /// `socketPath` is treated as an anchor — if its parent dir contains
  /// `ipc.port` + `ipc.token` sidecars, TCP-loopback with token auth is
  /// used; otherwise plain Unix socket.
  static Future<VeilClient> connect(String socketPath) async {
    // diff-audit H3 follow-up: the native connect performs a BLOCKING IPC
    // round-trip (APP_HELLO handshake via tokio `block_on`), so run it on a
    // worker isolate instead of `Future(() {...})` (which only defers onto the
    // SAME UI isolate and still freezes it for the handshake duration).
    //
    // SAFE across isolates: the tokio runtime + IPC connection live in
    // PROCESS-GLOBAL native memory keyed by a generational handle TABLE, so the
    // worker creates them and we carry back the opaque handle TOKEN as an int
    // address (sendable). The main isolate's later FFI calls resolve that token
    // against the same global table — no isolate-bound memory is shared, and
    // the worker isolate exiting does NOT drop the native runtime (it lives
    // until `veil_close`). `_eventController` / `_eventCallable` stay bound to
    // the main isolate, set up lazily by `events()` after connect returns.
    final handleAddr = await Isolate.run(() {
      final pathC = socketPath.toNativeUtf8();
      final errOut = calloc<Pointer<Utf8>>();
      try {
        final h = ffi.veilConnect(pathC, errOut);
        if (h == nullptr) {
          throw VeilException('connect failed: ${_readErrAndFree(errOut)}');
        }
        return h.address;
      } finally {
        calloc.free(pathC);
        calloc.free(errOut);
      }
    });
    return VeilClient._(
        Pointer<ffi.VeilHandle>.fromAddress(handleAddr), socketPath);
  }

  /// Mailbox surface — deposit blobs to offline recipients and fetch
  /// blobs deposited for this node (Epic 489.3).  Lazily constructed
  /// on first access; subsequent calls return the same instance.
  /// Throws [VeilException] if called after [close].
  VeilMailbox get mailbox {
    _ensureOpen();
    return _mailbox ??= VeilMailbox.forHandle(_handle);
  }

  /// Subscribe to push events from the daemon.  Replaces any previous
  /// subscription — single-subscriber semantics matches the FFI
  /// surface.  The returned stream is `broadcast` so multiple Dart
  /// listeners can fan out from the same FFI subscription.
  ///
  /// Closing the stream subscription does NOT close the FFI handler;
  /// call [close] to fully tear down.
  Stream<VeilEvent> events() {
    if (_eventController != null) {
      return _eventController!.stream;
    }
    _ensureOpen();
    final controller = StreamController<VeilEvent>.broadcast();
    final callable = NativeCallable<ffi.VeilEventCbNative>.listener(
      (Pointer<Void> _, int kind, Pointer<Uint8> payload, int len) {
        final bytes = len > 0
            ? Uint8List.fromList(payload.asTypedList(len))
            : Uint8List(0);
        // cycle-7 H6: the native payload buffer is now callee-owned — free it
        // immediately after copying. This callback runs on the isolate AFTER
        // the Rust frame returned (NativeCallable.listener defers), so reading
        // `payload` here was a use-after-free before the buffer became owned.
        if (len > 0) {
          ffi.veilFreeBuf(payload, len);
        }
        if (controller.isClosed) return;
        final event = VeilEvent(
          kind: VeilEventKind.fromWire(kind),
          rawKind: kind,
          payload: bytes,
        );
        controller.add(event);
        final status = event.sdkReceiveStatus;
        if (status != null && status.endReason != 0) {
          _ipcEnded = true;
          unawaited(controller.close());
        }
      },
    );
    final errOut = calloc<Pointer<Utf8>>();
    try {
      final rc = ffi.veilSetEventHandler(
        _handle,
        callable.nativeFunction,
        nullptr,
        errOut,
      );
      if (rc != ffi.veilOk) {
        callable.close();
        controller.close();
        throw VeilException(
            'set_event_handler failed: ${_readErrAndFree(errOut)}',
            code: rc);
      }
    } finally {
      calloc.free(errOut);
    }
    _eventController = controller;
    _eventCallable = callable;
    return controller.stream;
  }

  /// Read the daemon's `node_id` (32 bytes BLAKE3 of its signing pubkey).
  Future<Uint8List> nodeId() async {
    _ensureOpen();
    final handleAddr = _handle.address;
    return Isolate.run(() => _nodeIdWorker(handleAddr));
  }

  /// Open an ANONYMOUS reliable byte-stream to a peer (onion-routed +
  /// congestion-controlled — reaches NAT'd/anonymous peers the direct
  /// [AppHandle.openStream] can't). [dstAppId] is the peer's onion-stream
  /// endpoint app id (derived from the peer node + the "onion-stream" endpoint
  /// name, the same way the chat app id is derived). Blocks off the UI isolate.
  Future<VeilAnonStream> openAnonStream({
    required Uint8List dstNodeId,
    required Uint8List dstAppId,
  }) async {
    _ensureOpen();
    if (dstNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('dstNodeId and dstAppId must be 32 bytes');
    }
    final handleAddr = _handle.address;
    final addr = await Isolate.run(
        () => _anonStreamOpenWorker(handleAddr, dstNodeId, dstAppId));
    return VeilAnonStream.fromFfi(
        Pointer<ffi.VeilAnonStreamFfi>.fromAddress(addr));
  }

  /// Pre-warm the anonymous-stream outbound circuit pool toward a peer.
  /// Fire-and-forget on the native side (the pool opens in the background);
  /// call it when a transfer to [dstNodeId] is likely soon (pending offer /
  /// download resume) so the first stream attempt doesn't pay the cold-pool
  /// price. Idempotent and cheap when the pool is already warm.
  Future<void> warmAnonStreamPeer({required Uint8List dstNodeId}) async {
    _ensureOpen();
    if (dstNodeId.length != 32) {
      throw ArgumentError('dstNodeId must be 32 bytes');
    }
    final handleAddr = _handle.address;
    await Isolate.run(() => _anonStreamWarmPeerWorker(handleAddr, dstNodeId));
  }

  /// Open a lossy MEDIA datagram channel to [dstNodeId] (calls: RTP/RTCP). It
  /// reuses the anon-stream circuit pool and warms the circuit in the
  /// background. Returns an opaque channel id for [sendMediaDatagram] /
  /// [closeMediaChannel]. Bind may lazily create the hub, so run off the UI
  /// isolate like the anon-stream entry points.
  ///
  /// [txKey] / [rxKey] are the 32-byte directional call-media keys and are
  /// REQUIRED: every cell is sealed with them, on this and on every other
  /// transport, and there is no unsealed mode to fall back to. Derive them from
  /// E2E-authenticated call material; drop your Dart copies once this returns
  /// (the native buffers are wiped before free).
  Future<int> openMediaChannel({
    required Uint8List dstNodeId,
    required Uint8List txKey,
    required Uint8List rxKey,
  }) async {
    _ensureOpen();
    if (dstNodeId.length != 32) {
      throw ArgumentError('dstNodeId must be 32 bytes');
    }
    if (txKey.length != 32 || rxKey.length != 32) {
      throw ArgumentError('call-media keys must be 32 bytes');
    }
    final handleAddr = _handle.address;
    return Isolate.run(
        () => _mediaOpenChannelWorker(handleAddr, dstNodeId, txKey, rxKey));
  }

  /// Enqueue one media datagram on [chan]. NON-BLOCKING (returns immediately);
  /// no handle needed. Returns 0 queued / 1 dropped (queue full) / -1 invalid.
  /// The native side drops rather than blocks when the circuit can't keep up.
  int sendMediaDatagram(int chan, Uint8List payload) {
    _ensureOpen();
    if (payload.isEmpty) return -1;
    final buf = calloc<Uint8>(payload.length)
      ..asTypedList(payload.length).setAll(0, payload);
    try {
      return ffi.veilMediaSendDatagram(chan, buf, payload.length);
    } finally {
      calloc.free(buf);
    }
  }

  /// Ask an anonymous media channel to make-before-break refresh its outbound
  /// rendezvous/circuit pool. Returns 0 queued / 1 already pending / -1 when
  /// [chan] is invalid or direct-P2P.
  int repairMediaChannel(int chan) {
    _ensureOpen();
    return ffi.veilMediaRepairChannel(chan);
  }

  /// Close a media channel (stops the drain task + clears its recv callback).
  /// Idempotent.
  void closeMediaChannel(int chan) {
    ffi.veilMediaCloseChannel(chan);
  }

  /// Diagnostic: number of inbound media datagrams received from [peerNodeId]
  /// since process start (lets a host confirm receipt without a recv callback).
  int mediaRecvCount(Uint8List peerNodeId) {
    if (peerNodeId.length != 32) {
      throw ArgumentError('peerNodeId must be 32 bytes');
    }
    final pn = calloc<Uint8>(32)..asTypedList(32).setAll(0, peerNodeId);
    try {
      return ffi.veilMediaRecvCount(pn);
    } finally {
      calloc.free(pn);
    }
  }

  /// Deliver a direct media datagram received on a Dart-bound media app endpoint
  /// into the native media callback registry used by veil_media.
  int dispatchDirectMediaDatagram({
    required Uint8List srcNodeId,
    required Uint8List payload,
  }) {
    if (srcNodeId.length != 32) {
      throw ArgumentError('srcNodeId must be 32 bytes');
    }
    if (payload.isEmpty) return -1;
    final pn = calloc<Uint8>(32)..asTypedList(32).setAll(0, srcNodeId);
    final buf = calloc<Uint8>(payload.length)
      ..asTypedList(payload.length).setAll(0, payload);
    try {
      return ffi.veilMediaDispatchDirectDatagram(pn, buf, payload.length);
    } finally {
      calloc.free(pn);
      calloc.free(buf);
    }
  }

  /// Accept the next inbound anonymous stream, or null on [timeout] (a server
  /// loop polls). Returns the stream + the initiator's node id and onion-stream
  /// app id. Blocks off the UI isolate.
  Future<({VeilAnonStream stream, Uint8List srcNodeId, Uint8List srcAppId})?>
      acceptAnonStream({Duration timeout = const Duration(seconds: 2)}) async {
    _ensureOpen();
    final handleAddr = _handle.address;
    final r = await Isolate.run(
        () => _anonStreamAcceptWorker(handleAddr, timeout.inMilliseconds));
    if (r == null) return null;
    return (
      stream: VeilAnonStream.fromFfi(
          Pointer<ffi.VeilAnonStreamFfi>.fromAddress(r.streamAddr)),
      srcNodeId: r.src,
      srcAppId: r.srcApp,
    );
  }

  /// Read the daemon's relay-side X25519 public key (32 bytes) — the seal
  /// target a sender uses to anonymously deliver to this relay's app
  /// endpoints (e.g. depositing a mailbox PUT). Returns `null` when the
  /// daemon is not relay-capable (`anonymity.relay_capable` off).
  Future<Uint8List?> getRelayX25519Pubkey() async {
    _ensureOpen();
    return Future(() {
      final out = calloc<Uint8>(32);
      final errOut = calloc<Pointer<Utf8>>();
      try {
        final rc = ffi.veilGetRelayX25519Pubkey(_handle, out, errOut);
        if (rc == ffi.veilRelayX25519Unavailable) {
          return null;
        }
        if (rc != ffi.veilOk) {
          throw VeilException(
              'get_relay_x25519_pubkey failed: ${_readErrAndFree(errOut)}',
              code: rc);
        }
        return Uint8List.fromList(out.asTypedList(32));
      } finally {
        calloc.free(out);
        calloc.free(errOut);
      }
    });
  }

  /// Resolve ANOTHER node's relay X25519 KEM public key (32 bytes) by its
  /// [nodeId], over the DHT. Unlike [getRelayX25519Pubkey] (the LOCAL node's
  /// own key), the daemon fetches + verifies the target's signed relay-key
  /// record against its identity document. Returns `null` when unresolved (no
  /// record published / DHT miss / verification failed). Lets a receiver
  /// advertise an always-on third-party relay as its mailbox host knowing only
  /// that relay's node_id.
  ///
  /// Returns the key AND when it stops being that relay's, so the ad built
  /// from it can be clipped to that: an ad may be valid for thirty days while
  /// the key behind it is published under a delegation good for about a week
  /// (report17 V17-M1). `validUntilUnix == 0` means the daemon did not say.
  Future<({Uint8List key, int validUntilUnix})?> lookupRelayX25519(
      Uint8List nodeId) async {
    _ensureOpen();
    if (nodeId.length != 32) {
      throw ArgumentError('nodeId must be 32 bytes, got ${nodeId.length}');
    }
    // Blocking DHT FIND_VALUE (waits on a network timeout when the relay record
    // isn't resolvable) — run on a WORKER ISOLATE so it never congests/blocks the
    // calling isolate (which would stall the registration retries + the mailbox
    // drain, and freeze the UI). Delegates to a TOP-LEVEL worker so the sent
    // computation captures only sendable values (handle address int + the id) —
    // an inline closure over this instance method was captured as unsendable
    // ("object is unsendable - Class: VeilClient"). The handle is a process-global
    // token (see [connect]); the worker re-derives it from the raw address.
    final handleAddr = _handle.address;
    return Isolate.run(() => _lookupRelayX25519Worker(handleAddr, nodeId));
  }

  /// Snapshot the daemon's peer sessions: each [VeilPeer] carries node_id,
  /// session state, direction and transport URI. A point-in-time list (bounded
  /// at 256 entries server-side) with NO timestamps at the FFI boundary, so a
  /// caller that wants "last seen" must stamp it on observation. Returns an
  /// empty list when the daemon reports no sessions.
  Future<List<VeilPeer>> peers() async {
    _ensureOpen();
    // veil_peers_list is a BLOCKING FFI that takes the node's session-state
    // lock; while the node is busy (e.g. a NAT'd-mobile session-churn storm)
    // that lock is contended, so running it on the calling isolate froze the UI
    // whenever the peers screen polled it. Off-isolate via a TOP-LEVEL worker
    // (the handle address is sendable; the result is plain data) so a busy node
    // can never block the UI. Mirrors the mailbox seal/fetch workers.
    final handleAddr = _handle.address;
    return Isolate.run(() => _peersWorker(handleAddr));
  }

  /// Register this node as a LOCATION-anonymous (onion) service: the daemon
  /// builds an onion circuit to a rendezvous relay (which never learns this
  /// node's location) and publishes the ad so clients can reach it by identity.
  /// [hopCount] is clamped to ≥ 2 by the daemon. Throws on rejection (e.g. no
  /// relays available yet — retry after a back-off). Connection-level.
  Future<void> registerOnionService({int hopCount = 3}) async {
    _ensureOpen();
    return Future(() {
      final errOut = calloc<Pointer<Utf8>>();
      try {
        final rc = ffi.veilRegisterOnionService(_handle, hopCount, errOut);
        if (rc != ffi.veilOk) {
          throw VeilException(
              'register_onion_service failed: ${_readErrAndFree(errOut)}',
              code: rc);
        }
      } finally {
        calloc.free(errOut);
      }
    });
  }

  /// Register a location-anonymous service under a random per-capability
  /// Ed25519 [identitySeed], never this node's sovereign identity. The caller's
  /// writable 32-byte list is scrubbed before this method yields; native scrubs
  /// its FFI copy on every path and retains the seed only in zeroizing runtime
  /// memory for descriptor refresh. Returns the public `.onion`-like service
  /// identity suitable for a capability link.
  Future<Uint8List> registerEphemeralOnionService(
    Uint8List identitySeed, {
    int hopCount = 3,
    int providerSlot = 0,
  }) async {
    _ensureOpen();
    if (identitySeed.length != 32) {
      throw ArgumentError('identitySeed must be exactly 32 writable bytes');
    }
    if (providerSlot < 0 || providerSlot >= 8) {
      throw ArgumentError.value(
          providerSlot, 'providerSlot', 'must be in 0..8');
    }
    final seed = Uint8List.fromList(identitySeed);
    identitySeed.fillRange(0, identitySeed.length, 0);
    final handleAddr = _handle.address;
    try {
      return await Isolate.run(
        () => _registerEphemeralOnionServiceWorker(
          handleAddr,
          seed,
          hopCount,
          providerSlot,
        ),
      );
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  /// Stop refreshing one ephemeral service. Idempotent and deliberately does
  /// not reveal whether the public key was currently registered.
  Future<void> withdrawEphemeralOnionService(Uint8List identityVk) async {
    _ensureOpen();
    if (identityVk.length != 32) {
      throw ArgumentError('identityVk must be exactly 32 bytes');
    }
    return Future(() {
      final publicKey = calloc<Uint8>(32)
        ..asTypedList(32).setAll(0, identityVk);
      final errOut = calloc<Pointer<Utf8>>();
      try {
        final rc = ffi.veilWithdrawEphemeralOnionService(
          _handle,
          publicKey,
          errOut,
        );
        if (rc != ffi.veilOk) {
          throw VeilException(
            'withdraw_ephemeral_onion_service failed: '
            '${_readErrAndFree(errOut)}',
            code: rc,
          );
        }
      } finally {
        calloc.free(publicKey);
        calloc.free(errOut);
      }
    });
  }

  /// Register a PLAIN rendezvous-publisher entry (mailbox-by-discovery): the
  /// daemon's maintenance tick signs + publishes a v5 RendezvousAd under THIS
  /// node's real id at [rendezvousNodeId]'s rendezvous slot, advertising the
  /// relay's KEM key ([relayKemPk], `algo 0` = X25519 — e.g. a self-relay key
  /// from [getRelayX25519Pubkey]) so a sender resolving the ad via
  /// [VeilMailbox.lookupRendezvousReplicas] can anonymously deposit a mailbox
  /// PUT. Replaces any existing entry with the same ([rendezvousNodeId],
  /// [authCookie]). Pass an empty [relayKemPk] to advertise no key.
  ///
  /// [relayKemValidUntilUnix] is what [lookupRelayX25519] returned beside the
  /// key; the daemon clips the ad's own validity to it, so the ad stops
  /// advertising a key when that key stops being the relay's (report17
  /// V17-M1). `0` means "not known" and leaves the ad on its own window.
  Future<void> registerRendezvousPublisher({
    required Uint8List rendezvousNodeId,
    required Uint8List authCookie,
    required int validityWindowSecs,
    int relayKemAlgo = 0,
    Uint8List? relayKemPk,
    int relayKemValidUntilUnix = 0,
  }) async {
    _ensureOpen();
    if (rendezvousNodeId.length != 32 || authCookie.length != 16) {
      throw ArgumentError(
          'rendezvous_node_id must be 32 bytes and auth_cookie 16 bytes');
    }
    final kem = relayKemPk ?? Uint8List(0);
    // Blocking IPC round-trip (DHT publish) — off-isolate via a TOP-LEVEL worker
    // (sendable captures only) so the mailbox-registration path never blocks the
    // calling isolate or freezes the UI. See [_lookupRelayX25519Worker] note.
    final handleAddr = _handle.address;
    return Isolate.run(() => _registerRendezvousPublisherWorker(
          handleAddr,
          rendezvousNodeId,
          authCookie,
          validityWindowSecs,
          relayKemAlgo,
          kem,
          relayKemValidUntilUnix,
        ));
  }

  /// Send [data] to a LOCATION-anonymous (onion) service addressed by its
  /// Ed25519 IDENTITY key ([serviceIdentityVk], 32 bytes — a `.onion`-like
  /// handle), NOT its node_id. The daemon resolves the service's unlinkable
  /// per-period blinded descriptor, decrypts it (we know the identity), and
  /// routes over an onion circuit. [hopCount] is clamped to ≥ 2 by the daemon.
  /// Fire-and-forget (no end-to-end ack); throws on rejection (e.g. no
  /// resolvable descriptor — the service is offline or hasn't published).
  Future<void> sendToOnionService({
    required Uint8List serviceIdentityVk,
    required Uint8List targetAppId,
    required int targetEndpointId,
    required Uint8List data,
    int hopCount = 3,
  }) async {
    _ensureOpen();
    if (serviceIdentityVk.length != 32 || targetAppId.length != 32) {
      throw ArgumentError(
          'service_identity_vk and target_app_id must be 32 bytes');
    }
    return Future(() {
      final idVk = calloc<Uint8>(32);
      final appId = calloc<Uint8>(32);
      final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
      final errOut = calloc<Pointer<Utf8>>();
      try {
        idVk.asTypedList(32).setAll(0, serviceIdentityVk);
        appId.asTypedList(32).setAll(0, targetAppId);
        if (data.isNotEmpty) {
          dataPtr.asTypedList(data.length).setAll(0, data);
        }
        final rc = ffi.veilSendToOnionService(_handle, idVk, appId,
            targetEndpointId, hopCount, dataPtr, data.length, errOut);
        if (rc != ffi.veilOk) {
          throw VeilException(
              'send_to_onion_service failed: ${_readErrAndFree(errOut)}',
              code: rc);
        }
      } finally {
        calloc.free(idVk);
        calloc.free(appId);
        if (dataPtr != nullptr) calloc.free(dataPtr);
        calloc.free(errOut);
      }
    });
  }

  /// Like [sendToOnionService], but UNAUTHENTICATED: the service receives
  /// `src_node_id = [0;32]` and never learns who sent the message. Combined with
  /// the unlinkable descriptor, neither the relays, the rendezvous relay, nor the
  /// service learn the sender's location or identity — the fully-anonymous
  /// "anonymous user → anonymous service" path. [srcAppId] rides inside the
  /// sealed payload for the service's app-level routing only (no node identity).
  Future<void> sendToOnionServiceAnonymous({
    required Uint8List serviceIdentityVk,
    required Uint8List targetAppId,
    required int targetEndpointId,
    required Uint8List srcAppId,
    required Uint8List data,
    int hopCount = 3,
  }) async {
    _ensureOpen();
    if (serviceIdentityVk.length != 32 ||
        targetAppId.length != 32 ||
        srcAppId.length != 32) {
      throw ArgumentError(
          'service_identity_vk, target_app_id and src_app_id must be 32 bytes');
    }
    return Future(() {
      final idVk = calloc<Uint8>(32);
      final appId = calloc<Uint8>(32);
      final srcApp = calloc<Uint8>(32);
      final dataPtr = data.isNotEmpty ? calloc<Uint8>(data.length) : nullptr;
      final errOut = calloc<Pointer<Utf8>>();
      try {
        idVk.asTypedList(32).setAll(0, serviceIdentityVk);
        appId.asTypedList(32).setAll(0, targetAppId);
        srcApp.asTypedList(32).setAll(0, srcAppId);
        if (data.isNotEmpty) {
          dataPtr.asTypedList(data.length).setAll(0, data);
        }
        final rc = ffi.veilSendToOnionServiceAnonymous(_handle, idVk, appId,
            targetEndpointId, srcApp, hopCount, dataPtr, data.length, errOut);
        if (rc != ffi.veilOk) {
          throw VeilException(
              'send_to_onion_service_anonymous failed: ${_readErrAndFree(errOut)}',
              code: rc);
        }
      } finally {
        calloc.free(idVk);
        calloc.free(appId);
        calloc.free(srcApp);
        if (dataPtr != nullptr) calloc.free(dataPtr);
        calloc.free(errOut);
      }
    });
  }

  /// DIRECT (non-rendezvous) sender-anonymous send to a KNOWN peer addressed by
  /// its [targetNodeId] + [targetX25519Pk] (each 32 bytes). The source-routed
  /// onion hides our location from every relay; the receiver sees
  /// `src_node_id = [0;32]` and never learns who sent it. For reaching a peer
  /// whose transport node_id + anonymity x25519 you already know — NOT a
  /// location-anonymous service (use [sendToOnionService] for those).
  /// Fire-and-forget (no end-to-end ack).
  Future<void> sendAnonymousDirect({
    required Uint8List targetNodeId,
    required Uint8List targetX25519Pk,
    required Uint8List targetAppId,
    required int targetEndpointId,
    required Uint8List srcAppId,
    required Uint8List data,
    int hopCount = 3,
  }) async {
    _ensureOpen();
    if (targetNodeId.length != 32 ||
        targetX25519Pk.length != 32 ||
        targetAppId.length != 32 ||
        srcAppId.length != 32) {
      throw ArgumentError(
          'target_node_id, target_x25519_pk, target_app_id and src_app_id must be 32 bytes');
    }
    final handleAddr = _handle.address;
    return Isolate.run(() => _sendAnonymousDirectWorker(
          handleAddr,
          targetNodeId,
          targetX25519Pk,
          targetAppId,
          targetEndpointId,
          srcAppId,
          hopCount,
          data,
        ));
  }

  /// Consume a bootstrap-invite URI (Epic 489.7) — typically scanned
  /// from a QR code or pasted from a sharing channel.  The daemon
  /// decodes plain / encrypted / signed formats automatically and
  /// (on success) registers the encoded peer for outbound dial.
  ///
  /// [uri] is the full invite string (the bytes from the QR / paste).
  /// [password] — UTF-8 passphrase for encrypted invites.  Pass `null`
  /// for plain or signed invites; daemon will return
  /// [JoinBootstrapStatus.passwordRequired] if needed.
  /// [expectedIssuerPk] — base64-encoded issuer Ed25519 pubkey used to
  /// verify signed invites.  Required for `veil:signed-invite?…`
  /// URIs (else verify fails with [JoinBootstrapStatus.signatureInvalid]);
  /// ignored for plain/encrypted.
  ///
  /// Returns a [JoinBootstrapResult] describing the outcome.  Throws
  /// [VeilException] only on transport-level failures (IPC stall,
  /// daemon panic) — invalid URIs / wrong passwords are NOT exceptions,
  /// they surface as [JoinBootstrapStatus] codes the UI should branch on.
  Future<JoinBootstrapResult> joinBootstrapUri({
    required String uri,
    String? password,
    String? expectedIssuerPk,
  }) async {
    _ensureOpen();
    final handleAddr = _handle.address;
    final result = await Isolate.run(
      () => _joinBootstrapUriWorker(
        handleAddr,
        uri,
        password,
        expectedIssuerPk,
      ),
    );
    return JoinBootstrapResult(
      status: JoinBootstrapStatus.fromWire(result.status),
      peerNodeId: result.peerNodeId,
      detail: result.detail,
    );
  }

  /// Query the daemon's P-Net/session status for [peerNodeId] (32 bytes):
  /// `admitted` == true iff the node currently holds a live, handshaked
  /// direct session to that peer — the same authoritative gate the direct
  /// media-channel open enforces. Poll this after redeeming a direct-dial
  /// bootstrap URI to learn when the P2P session is actually up.
  ///
  /// The native call is bounded at 2 s but still blocks its thread on the
  /// shared client mutex, so it runs off-isolate like [joinBootstrapUri].
  Future<({bool admitted, bool hasCert})> peerPnetStatus(
    Uint8List peerNodeId,
  ) async {
    _ensureOpen();
    if (peerNodeId.length != 32) {
      throw ArgumentError.value(
          peerNodeId.length, 'peerNodeId', 'must be 32 bytes');
    }
    final handleAddr = _handle.address;
    final peerCopy = Uint8List.fromList(peerNodeId);
    return Isolate.run(() => _peerPnetStatusWorker(handleAddr, peerCopy));
  }

  /// Snapshot the daemon's current listener URIs (real-P2P epic, Stage B).
  /// After a server-reflexive NAT probe the daemon rewrites wildcard
  /// listener hosts (`0.0.0.0`) to the observed external IP, so this is how
  /// the app learns its own external `ip:port` candidates when minting
  /// direct-endpoint URIs. Empty list on daemons without the provider.
  ///
  /// The native call is bounded at 2 s but still blocks its thread on the
  /// shared client mutex, so it runs off-isolate like [peerPnetStatus].
  Future<List<String>> listenTransports() async {
    _ensureOpen();
    final handleAddr = _handle.address;
    return Isolate.run(() => _listenTransportsWorker(handleAddr));
  }

  /// Run one explicit, bounded UDP hole-punch attempt toward a registered
  /// peer (real-P2P epic, Stage B: punch in the call path). The daemon
  /// drives reflector mapping discovery, coordinator signaling, the
  /// token-authenticated simultaneous punch, same-socket QUIC promotion
  /// and normal session registration under one 5-second budget. Returns a
  /// [VeilHolePunchStatus]: [VeilHolePunchStatus.connected] means a live
  /// direct session now exists (and [peerPnetStatus] reports
  /// `admitted: true` the standard way); every other value names the exact
  /// stage that ended the attempt. Repeat calls are idempotent; concurrent
  /// calls for the same peer join the in-flight attempt daemon-side.
  ///
  /// The native call is bounded at 10 s and HOLDS the shared client mutex
  /// for the attempt's duration — sequence it before/after other control
  /// RPCs on this client (do not poll [peerPnetStatus] concurrently) and
  /// keep it off the UI thread (runs off-isolate like [peerPnetStatus]).
  Future<VeilHolePunchStatus> attemptP2PHolePunch(Uint8List peerNodeId) async {
    _ensureOpen();
    if (peerNodeId.length != 32) {
      throw ArgumentError.value(
          peerNodeId.length, 'peerNodeId', 'must be 32 bytes');
    }
    final handleAddr = _handle.address;
    final peerCopy = Uint8List.fromList(peerNodeId);
    final wire =
        await Isolate.run(() => _attemptHolePunchWorker(handleAddr, peerCopy));
    return VeilHolePunchStatus.fromWire(wire);
  }

  /// Ask the daemon to assemble a bootstrap-invite URI from its own
  /// `[identity]` + first `[[listen]]` advertise (Epic 489.7 generator
  /// side, "share my invite" flow).  Returns the canonical URI suitable
  /// for encoding as a QR code OR pasting into a sharing channel.
  ///
  /// [password] = `null` → plain `veil:bootstrap?…` URI (most
  /// common, fastest QR render).  [password] = `'…'` → encrypted
  /// `veil:pair?…` envelope (Argon2id-derived KEK).  Empty /
  /// whitespace-only passwords surface as
  /// [CreateBootstrapInviteStatus.badPassword] so the UI can re-prompt
  /// rather than emitting an envelope encrypted under a trivial key.
  ///
  /// Throws [VeilException] only on transport-level failures (IPC
  /// stall, daemon panic) — missing-config / invalid-password come
  /// through as status codes the UI should branch on.
  Future<CreateBootstrapInviteResult> createBootstrapInvite({
    String? password,
  }) async {
    _ensureOpen();
    return Future(() {
      final pwC = (password == null) ? nullptr : password.toNativeUtf8();
      final outStatus = calloc<Uint8>();
      final outUri = calloc<Pointer<Utf8>>();
      final errOut = calloc<Pointer<Utf8>>();
      try {
        final rc = ffi.veilCreateBootstrapInvite(
          _handle,
          pwC,
          outStatus,
          outUri,
          errOut,
        );
        if (rc != ffi.veilOk) {
          throw VeilException(
            'create_bootstrap_invite failed: ${_readErrAndFree(errOut)}',
            code: rc,
          );
        }
        final status = CreateBootstrapInviteStatus.fromWire(outStatus.value);
        final uriPtr = outUri.value;
        String uri = '';
        if (uriPtr != nullptr) {
          uri = uriPtr.toDartString();
          ffi.veilFreeString(uriPtr);
          outUri.value = nullptr;
        }
        // Detail (if any) are written via err_out — see FFI implementation.
        final errPtr = errOut.value;
        String? detail;
        if (errPtr != nullptr) {
          detail = errPtr.toDartString();
          ffi.veilFreeString(errPtr);
          errOut.value = nullptr;
        }
        return CreateBootstrapInviteResult(
          status: status,
          uri: uri,
          detail: detail,
        );
      } finally {
        if (pwC != nullptr) {
          // Wipe the passphrase bytes before releasing the native buffer
          // (mirrors the cookie/HMAC zeroize) so the secret can't linger in
          // freed heap / a core dump.
          zeroizeNative(pwC.cast<Uint8>(), pwC.length);
          calloc.free(pwC);
        }
        calloc.free(outStatus);
        calloc.free(outUri);
        calloc.free(errOut);
      }
    });
  }

  /// Register a sealed push envelope with the daemon (Epic 489.10).
  /// Daemon attaches it to the matching rendezvous-publisher entry so
  /// the next maintenance tick re-signs every active RendezvousAd with
  /// the new envelope.  Pass an empty [envelope] (`Uint8List(0)`) to
  /// clear push registration without disrupting the rendezvous itself —
  /// use case: user disabled push in settings.
  ///
  /// [rendezvousNodeId] and [authCookie] must match a previously-
  /// registered rendezvous-publisher entry (the daemon's
  /// `register_rendezvous_publisher_with_push` call).
  ///
  /// [envelope] must already be sealed against the push-relay's
  /// X25519 pubkey — typically built via
  /// [VeilPush.sealPushEnvelope].  Daemon does NOT seal — keeps
  /// the FCM/APNs token out of daemon plaintext.
  ///
  /// Throws [VeilException] on transport / argument errors.
  /// Returns true on OK, false on NoMatchingRendezvous (graceful
  /// "no active rendezvous to attach to"); throws on TOO_LARGE.
  Future<bool> setPushEnvelope({
    required Uint8List rendezvousNodeId,
    required Uint8List authCookie,
    required Uint8List envelope,
  }) async {
    _ensureOpen();
    if (rendezvousNodeId.length != 32) {
      throw ArgumentError(
          'rendezvousNodeId must be 32 bytes, got ${rendezvousNodeId.length}');
    }
    if (authCookie.length != 16) {
      throw ArgumentError(
          'authCookie must be 16 bytes, got ${authCookie.length}');
    }
    if (envelope.length > ffi.veilMaxPushEnvelopeLen) {
      throw ArgumentError(
        'envelope length ${envelope.length} exceeds veilMaxPushEnvelopeLen '
        '(${ffi.veilMaxPushEnvelopeLen})',
      );
    }
    return Future(() {
      final rzPtr = calloc<Uint8>(32);
      final cookiePtr = calloc<Uint8>(16);
      final envPtr =
          envelope.isEmpty ? nullptr : calloc<Uint8>(envelope.length);
      final errOut = calloc<Pointer<Utf8>>();
      try {
        rzPtr.asTypedList(32).setAll(0, rendezvousNodeId);
        cookiePtr.asTypedList(16).setAll(0, authCookie);
        if (envelope.isNotEmpty) {
          envPtr.asTypedList(envelope.length).setAll(0, envelope);
        }
        final rc = ffi.veilSetPushEnvelope(
          _handle,
          rzPtr,
          cookiePtr,
          envPtr,
          envelope.length,
          errOut,
        );
        switch (rc) {
          case ffi.veilPushOk:
            return true;
          case ffi.veilPushNoRendezvous:
            return false;
          case ffi.veilPushTooLarge:
            throw VeilException('envelope exceeds 512 B cap', code: rc);
          default:
            throw VeilException(
              'set_push_envelope failed: ${_readErrAndFree(errOut)}',
              code: rc,
            );
        }
      } finally {
        calloc.free(rzPtr);
        // authCookie is a 16-byte mailbox capability secret — wipe before free.
        zeroizeNative(cookiePtr, 16);
        calloc.free(cookiePtr);
        if (envPtr != nullptr) calloc.free(envPtr);
        calloc.free(errOut);
      }
    });
  }

  /// Register a sealed wake-HMAC envelope with the daemon (Epic 489.10
  /// slice 4.3.4 — analog to [setPushEnvelope]).  The daemon embeds
  /// the envelope in every subsequent signed RendezvousAd refresh.
  ///
  /// `envelope` is a sealed [`veil_crypto::wake_hmac::WakeHmacKey`]
  /// (build via [VeilPush.sealWakeHmacKey]).  Empty envelope clears
  /// the registration — receiver falls back to the legacy rate-limited
  /// wake path.
  ///
  /// Returns `true` on OK, `false` on NoMatchingRendezvous; throws on
  /// TOO_LARGE or other failure.
  Future<bool> setWakeHmacEnvelope({
    required Uint8List rendezvousNodeId,
    required Uint8List authCookie,
    required Uint8List envelope,
  }) async {
    _ensureOpen();
    if (rendezvousNodeId.length != 32) {
      throw ArgumentError(
          'rendezvousNodeId must be 32 bytes, got ${rendezvousNodeId.length}');
    }
    if (authCookie.length != 16) {
      throw ArgumentError(
          'authCookie must be 16 bytes, got ${authCookie.length}');
    }
    if (envelope.length > ffi.veilMaxWakeHmacEnvelopeLen) {
      throw ArgumentError(
        'envelope length ${envelope.length} exceeds veilMaxWakeHmacEnvelopeLen '
        '(${ffi.veilMaxWakeHmacEnvelopeLen})',
      );
    }
    return Future(() {
      final rzPtr = calloc<Uint8>(32);
      final cookiePtr = calloc<Uint8>(16);
      final envPtr =
          envelope.isEmpty ? nullptr : calloc<Uint8>(envelope.length);
      final errOut = calloc<Pointer<Utf8>>();
      try {
        rzPtr.asTypedList(32).setAll(0, rendezvousNodeId);
        cookiePtr.asTypedList(16).setAll(0, authCookie);
        if (envelope.isNotEmpty) {
          envPtr.asTypedList(envelope.length).setAll(0, envelope);
        }
        final rc = ffi.veilSetWakeHmacEnvelope(
          _handle,
          rzPtr,
          cookiePtr,
          envPtr,
          envelope.length,
          errOut,
        );
        switch (rc) {
          case ffi.veilPushOk:
            return true;
          case ffi.veilPushNoRendezvous:
            return false;
          case ffi.veilPushTooLarge:
            throw VeilException('wake_hmac_envelope exceeds 128 B cap',
                code: rc);
          default:
            throw VeilException(
              'set_wake_hmac_envelope failed: ${_readErrAndFree(errOut)}',
              code: rc,
            );
        }
      } finally {
        calloc.free(rzPtr);
        // authCookie is a 16-byte mailbox capability secret — wipe before free.
        zeroizeNative(cookiePtr, 16);
        calloc.free(cookiePtr);
        if (envPtr != nullptr) calloc.free(envPtr);
        calloc.free(errOut);
      }
    });
  }

  // ── Multi-device pairing (Epic 489.8) ─────────────────────────────

  /// Source-side: generate a pair-invite URI + initialize ceremony.
  /// [password] is the master_sk decryption passphrase (required —
  /// daemon's `master.enc` lives encrypted at rest).
  Future<PairCreateInviteResult> pairSourceCreateInvite({
    required String password,
  }) async {
    _ensureOpen();
    return Future(() {
      final pwC = password.toNativeUtf8();
      final outStatus = calloc<Uint8>();
      final outUri = calloc<Pointer<Utf8>>();
      final errOut = calloc<Pointer<Utf8>>();
      try {
        final rc = ffi.veilPairSourceCreateInvite(
          _handle,
          pwC,
          outStatus,
          outUri,
          errOut,
        );
        if (rc != ffi.veilOk) {
          throw VeilException(
            'pair_source_create_invite failed: ${_readErrAndFree(errOut)}',
            code: rc,
          );
        }
        final status = PairSourceStatus.fromWire(outStatus.value);
        String uri = '';
        final uriPtr = outUri.value;
        if (uriPtr != nullptr) {
          uri = uriPtr.toDartString();
          ffi.veilFreeString(uriPtr);
          outUri.value = nullptr;
        }
        String? detail;
        final errPtr = errOut.value;
        if (errPtr != nullptr) {
          detail = errPtr.toDartString();
          ffi.veilFreeString(errPtr);
          errOut.value = nullptr;
        }
        return PairCreateInviteResult(status: status, uri: uri, detail: detail);
      } finally {
        // Wipe the passphrase bytes before releasing the native buffer.
        zeroizeNative(pwC.cast<Uint8>(), pwC.length);
        calloc.free(pwC);
        calloc.free(outStatus);
        calloc.free(outUri);
        calloc.free(errOut);
      }
    });
  }

  /// Source-side: process Hello bytes from Target, returns Cert
  /// bytes + 6-digit OOB code.
  Future<PairOobResult> pairSourceHandleHello({
    required Uint8List helloBytes,
  }) async {
    _ensureOpen();
    return Future(() => _pairOobCall(
          helloBytes,
          (helloPtr, helloLen, statusPtr, oobPtr, certBuf, certCap, certLen,
                  errOut) =>
              ffi.veilPairSourceHandleHello(
            _handle,
            helloPtr,
            helloLen,
            statusPtr,
            oobPtr,
            certBuf,
            certCap,
            certLen,
            errOut,
          ),
        ));
  }

  /// Source-side: process Confirm bytes — finalizes the ceremony.
  Future<PairStatusResult> pairSourceHandleConfirm({
    required Uint8List confirmBytes,
  }) async {
    _ensureOpen();
    return Future(() {
      final confirmPtr =
          confirmBytes.isEmpty ? nullptr : calloc<Uint8>(confirmBytes.length);
      final outStatus = calloc<Uint8>();
      final errOut = calloc<Pointer<Utf8>>();
      try {
        if (confirmBytes.isNotEmpty) {
          confirmPtr.asTypedList(confirmBytes.length).setAll(0, confirmBytes);
        }
        final rc = ffi.veilPairSourceHandleConfirm(
          _handle,
          confirmPtr,
          confirmBytes.length,
          outStatus,
          errOut,
        );
        if (rc != ffi.veilOk) {
          throw VeilException(
            'pair_source_handle_confirm failed: ${_readErrAndFree(errOut)}',
            code: rc,
          );
        }
        final status = PairSourceStatus.fromWire(outStatus.value);
        String? detail;
        final errPtr = errOut.value;
        if (errPtr != nullptr) {
          detail = errPtr.toDartString();
          ffi.veilFreeString(errPtr);
          errOut.value = nullptr;
        }
        return PairStatusResult(status: status, detail: detail);
      } finally {
        if (confirmPtr != nullptr) calloc.free(confirmPtr);
        calloc.free(outStatus);
        calloc.free(errOut);
      }
    });
  }

  /// Target-side: consume scanned URI, returns Hello bytes to relay
  /// back to Source.
  Future<PairFrameResult> pairTargetConsumeUri({required String uri}) async {
    _ensureOpen();
    return Future(() => _pairFrameCall(
          (statusPtr, bufPtr, bufCap, lenPtr, errOut) {
            final uriC = uri.toNativeUtf8();
            try {
              return ffi.veilPairTargetConsumeUri(
                _handle,
                uriC,
                statusPtr,
                bufPtr,
                bufCap,
                lenPtr,
                errOut,
              );
            } finally {
              calloc.free(uriC);
            }
          },
        ));
  }

  /// Target-side: process Cert bytes, returns 6-digit OOB code.
  Future<PairOobResult> pairTargetHandleCert({
    required Uint8List certBytes,
  }) async {
    _ensureOpen();
    return Future(() {
      // Target.handle_cert returns no Cert bytes (only OOB) — pass a
      // zero-cap output buffer; FFI checks len before write.
      final certPtr =
          certBytes.isEmpty ? nullptr : calloc<Uint8>(certBytes.length);
      final outStatus = calloc<Uint8>();
      final outOob = calloc<Uint8>(6);
      final errOut = calloc<Pointer<Utf8>>();
      try {
        if (certBytes.isNotEmpty) {
          certPtr.asTypedList(certBytes.length).setAll(0, certBytes);
        }
        final rc = ffi.veilPairTargetHandleCert(
          _handle,
          certPtr,
          certBytes.length,
          outStatus,
          outOob,
          errOut,
        );
        if (rc != ffi.veilOk) {
          throw VeilException(
            'pair_target_handle_cert failed: ${_readErrAndFree(errOut)}',
            code: rc,
          );
        }
        final statusByte = outStatus.value;
        final oobCode =
            String.fromCharCodes(outOob.asTypedList(6).where((b) => b != 0));
        String? detail;
        final errPtr = errOut.value;
        if (errPtr != nullptr) {
          detail = errPtr.toDartString();
          ffi.veilFreeString(errPtr);
          errOut.value = nullptr;
        }
        return PairOobResult(
          statusByte: statusByte,
          oobCode: oobCode,
          responseBytes: Uint8List(0),
          detail: detail,
        );
      } finally {
        if (certPtr != nullptr) calloc.free(certPtr);
        calloc.free(outStatus);
        calloc.free(outOob);
        calloc.free(errOut);
      }
    });
  }

  /// Target-side: emit Confirm bytes based on user's OOB-compare
  /// decision.  `confirmed = true` triggers identity persistence.
  Future<PairFrameResult> pairTargetBuildConfirm({
    required bool confirmed,
  }) async {
    _ensureOpen();
    return Future(() => _pairFrameCall(
          (statusPtr, bufPtr, bufCap, lenPtr, errOut) =>
              ffi.veilPairTargetBuildConfirm(
            _handle,
            confirmed ? 1 : 0,
            statusPtr,
            bufPtr,
            bufCap,
            lenPtr,
            errOut,
          ),
        ));
  }

  /// Shared helper for ops that take input bytes + return OOB + Cert
  /// bytes (Source.handle_hello shape).
  PairOobResult _pairOobCall(
    Uint8List inputBytes,
    int Function(
      Pointer<Uint8> inputPtr,
      int inputLen,
      Pointer<Uint8> statusPtr,
      Pointer<Uint8> oobPtr,
      Pointer<Uint8> certBuf,
      int certCap,
      Pointer<IntPtr> certLen,
      Pointer<Pointer<Utf8>> errOut,
    ) call,
  ) {
    final inputPtr =
        inputBytes.isEmpty ? nullptr : calloc<Uint8>(inputBytes.length);
    final outStatus = calloc<Uint8>();
    final outOob = calloc<Uint8>(6);
    final certBuf = calloc<Uint8>(ffi.veilMaxPairCeremonyBytes);
    final certLen = calloc<IntPtr>();
    final errOut = calloc<Pointer<Utf8>>();
    try {
      if (inputBytes.isNotEmpty) {
        inputPtr.asTypedList(inputBytes.length).setAll(0, inputBytes);
      }
      final rc = call(
        inputPtr,
        inputBytes.length,
        outStatus,
        outOob,
        certBuf,
        ffi.veilMaxPairCeremonyBytes,
        certLen,
        errOut,
      );
      if (rc != ffi.veilOk) {
        throw VeilException(
          'pair op failed: ${_readErrAndFree(errOut)}',
          code: rc,
        );
      }
      final responseBytes =
          Uint8List.fromList(certBuf.asTypedList(certLen.value));
      final oobCode =
          String.fromCharCodes(outOob.asTypedList(6).where((b) => b != 0));
      String? detail;
      final errPtr = errOut.value;
      if (errPtr != nullptr) {
        detail = errPtr.toDartString();
        ffi.veilFreeString(errPtr);
        errOut.value = nullptr;
      }
      return PairOobResult(
        statusByte: outStatus.value,
        oobCode: oobCode,
        responseBytes: responseBytes,
        detail: detail,
      );
    } finally {
      if (inputPtr != nullptr) calloc.free(inputPtr);
      calloc.free(outStatus);
      calloc.free(outOob);
      calloc.free(certBuf);
      calloc.free(certLen);
      calloc.free(errOut);
    }
  }

  /// Shared helper for ops that return only a byte payload (Hello /
  /// Confirm shape).
  PairFrameResult _pairFrameCall(
    int Function(
      Pointer<Uint8> statusPtr,
      Pointer<Uint8> bufPtr,
      int bufCap,
      Pointer<IntPtr> lenPtr,
      Pointer<Pointer<Utf8>> errOut,
    ) call,
  ) {
    final outStatus = calloc<Uint8>();
    final outBuf = calloc<Uint8>(ffi.veilMaxPairCeremonyBytes);
    final outLen = calloc<IntPtr>();
    final errOut = calloc<Pointer<Utf8>>();
    try {
      final rc = call(
        outStatus,
        outBuf,
        ffi.veilMaxPairCeremonyBytes,
        outLen,
        errOut,
      );
      if (rc != ffi.veilOk) {
        throw VeilException(
          'pair frame op failed: ${_readErrAndFree(errOut)}',
          code: rc,
        );
      }
      final bytes = Uint8List.fromList(outBuf.asTypedList(outLen.value));
      String? detail;
      final errPtr = errOut.value;
      if (errPtr != nullptr) {
        detail = errPtr.toDartString();
        ffi.veilFreeString(errPtr);
        errOut.value = nullptr;
      }
      return PairFrameResult(
        status: PairTargetStatus.fromWire(outStatus.value),
        bytes: bytes,
        detail: detail,
      );
    } finally {
      calloc.free(outStatus);
      calloc.free(outBuf);
      calloc.free(outLen);
      calloc.free(errOut);
    }
  }

  /// Notify the daemon that the host's mobile-background tier changed.
  /// Drives keepalive scaling and suppresses background maintenance on
  /// `lowPower` (Epic 489.4).
  Future<void> setBackgroundMode(MobileBackgroundMode mode) async {
    _ensureOpen();
    return Future(() {
      final errOut = calloc<Pointer<Utf8>>();
      try {
        final rc = ffi.veilSetBackgroundMode(_handle, mode.wireByte, errOut);
        if (rc != ffi.veilOk) {
          throw VeilException(
              'set_background_mode failed: ${_readErrAndFree(errOut)}',
              code: rc);
        }
      } finally {
        calloc.free(errOut);
      }
    });
  }

  /// Notify the daemon that the local network attachment changed
  /// (Epic 489.5).  Triggers eager gateway-failover so the app does
  /// not wait for keepalive timeout to detect dead sessions on a
  /// Wi-Fi → Cellular flip.
  /// Completes after the daemon dispatches the notification, before remote
  /// connections necessarily recover. Safe to close a temporary client then.
  Future<void> notifyNetworkChanged(NetworkKind kind, {int mtuHint = 0}) async {
    _ensureOpen();
    // Native waits for the daemon's inline dispatch receipt, up to the RPC
    // deadline. A Future on this isolate still blocks audio delivery, timers
    // and UI for that entire wait. Send only scalars, never this client's
    // NativeCallable. Await keeps the Finalizable owner alive through the call.
    final handleAddr = _handle.address;
    final kindByte = kind.wireByte;
    await Isolate.run(
      () => _notifyNetworkChangedWorker(handleAddr, kindByte, mtuHint),
    );
  }

  /// Bind an ephemeral application endpoint.  Returns an [AppHandle]
  /// the caller uses to send + receive datagrams.
  Future<AppHandle> bind({
    required String namespace,
    required String name,
    int endpointId = 0,
  }) async {
    return _bindCommon(
        namespace: namespace, name: name, endpointId: endpointId, named: false);
  }

  /// Bind a well-known persistent endpoint — `app_id = BLAKE3(node_id || ns || name)`,
  /// stable across reconnects.  Only one client per node may hold a
  /// given (ns, name, endpointId) at a time.
  Future<AppHandle> bindNamed({
    required String namespace,
    required String name,
    int endpointId = 0,
  }) async {
    return _bindCommon(
        namespace: namespace, name: name, endpointId: endpointId, named: true);
  }

  /// Bind a well-known persistent endpoint under this node's DEVICE id rather
  /// than the sovereign identity it publishes.
  ///
  /// For a node with no sovereign document the two ids are the same value and
  /// this is [bindNamed] by another name. For one that HAS adopted a document
  /// it is the only way to be addressable by a SIBLING device: an identity is
  /// shared by every device of one person, so a frame meant for one of them
  /// cannot be addressed to it.
  ///
  /// Bind this BESIDE the identity endpoint, never instead of it — a contact
  /// still holds the identity address and nothing about that path changes.
  Future<AppHandle> bindDeviceScoped({
    required String namespace,
    required String name,
    int endpointId = 0,
  }) async {
    return _bindCommon(
      namespace: namespace,
      name: name,
      endpointId: endpointId,
      named: true,
      deviceScoped: true,
    );
  }

  /// Bind a secret stable capability alias. Unlike [bindNamed], its app id is
  /// independent of this node id and can therefore be shared by several
  /// sovereign devices hosting the same capability.
  Future<AppHandle> bindCapability({
    required String namespace,
    required String name,
    int endpointId = 0,
  }) async {
    _ensureOpen();
    final ns = Uint8List.fromList(utf8.encode(namespace));
    final nm = Uint8List.fromList(utf8.encode(name));
    if (ns.isEmpty || nm.isEmpty) {
      throw ArgumentError('capability namespace and name must not be empty');
    }
    final handleAddr = _handle.address;
    final appAddr = await Isolate.run(
      () => _bindCapabilityWorker(handleAddr, ns, nm, endpointId),
    );
    return AppHandle._(Pointer<ffi.VeilApp>.fromAddress(appAddr));
  }

  Future<AppHandle> _bindCommon({
    required String namespace,
    required String name,
    required int endpointId,
    required bool named,
    bool deviceScoped = false,
  }) async {
    _ensureOpen();
    // Native bind waits for the IPC response (up to BIND_TIMEOUT_DEFAULT),
    // including behind earlier requests on that connection. Future(() {...})
    // would still block this isolate's timers, media handling and UI. Transfer
    // only the opaque token and scalar arguments, never this client's callback.
    // Await retains the Finalizable client; construct the app owner here.
    final handleAddr = _handle.address;
    final appAddr = await Isolate.run(
      () => _bindEndpointWorker(
        handleAddr,
        namespace,
        name,
        endpointId,
        named,
        deviceScoped,
      ),
    );
    return AppHandle._(Pointer<ffi.VeilApp>.fromAddress(appAddr));
  }

  /// Close the connection.  Aborts any active event subscription and
  /// releases the C handle.  Safe to call multiple times.
  ///
  /// Order matters: the native handle is closed FIRST, and `veil_close` does
  /// not return until the native event task has actually stopped — it retires
  /// the callback slot, aborts the task and then JOINS it (audit V-01).  So by
  /// the time this line completes the trampoline is provably unreachable and
  /// deallocating it is safe.
  ///
  /// This used to be followed by two `await Future.delayed(Duration.zero)`
  /// yields, on the theory that giving the isolate a couple of turns let any
  /// in-flight Rust-side call land first.  That was a timing guess, not a
  /// guarantee — nothing bounded how long a native dispatch already past the
  /// callback-pointer read would take, and the docstring said as much by
  /// calling the situation an audit-flagged race.  With the native side
  /// synchronising properly the yields prove nothing, so they are gone.
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    final ec = _eventCallable;
    final ctl = _eventController;
    _eventCallable = null;
    _eventController = null;
    _veilClientFinalizer.detach(this);
    ffi.veilClose(_handle);
    if (ec != null) ec.close();
    if (ctl != null) await ctl.close();
  }

  void _ensureOpen() {
    if (_closed || _ipcEnded) {
      throw VeilException('handle already closed', code: ffi.veilErrClosed);
    }
  }
}

/// GC-time safety-net for [AppHandle].  Same shape as
/// [_veilClientFinalizer] — fires `veil_app_close` if the Dart
/// object is GC'd without an explicit [AppHandle.close].
final _appHandleFinalizer = NativeFinalizer(
  ffi.veilAppCloseFinalizerPtr.cast<NativeFinalizerFunction>(),
);

/// Bound application endpoint — used to send + receive datagrams.
class AppHandle implements Finalizable {
  AppHandle._(this._app) {
    final out = calloc<Uint8>(32);
    try {
      ffi.veilAppGetAppId(_app, out);
      _appId = Uint8List.fromList(out.asTypedList(32));
    } finally {
      calloc.free(out);
    }
    _endpointId = ffi.veilAppGetEndpointId(_app);
    _appHandleFinalizer.attach(this, _app.cast(), detach: this);
  }

  final Pointer<ffi.VeilApp> _app;
  late final Uint8List _appId;
  late final int _endpointId;
  bool _closed = false;
  bool _receiveEnded = false;
  Future<void>? _closeFuture;

  StreamController<IncomingMessage>? _msgController;
  NativeCallable<ffi.VeilRecvCbV2Native>? _recvCallable;

  /// 32-byte deterministic identifier of this endpoint.
  Uint8List get appId => _appId;

  /// Configured local endpoint id.
  int get endpointId => _endpointId;

  /// Submit a fresh measurement to this host's producer admission.
  /// [recoveryProbe] permits a limited lossy trial while growth stays held.
  /// False means
  /// unsupported or expired; true means queued, not acknowledged by the daemon.
  Future<bool> reportLocalSourcePressure({
    required bool pressured,
    required DateTime sampledAt,
    DateTime? growthHoldStartedAt,
    bool recoveryProbe = false,
  }) async {
    _ensureOpen();
    final appAddr = _app.address;
    final sampledAtMs = sampledAt.millisecondsSinceEpoch;
    final heldAtMs = growthHoldStartedAt?.millisecondsSinceEpoch;
    return Isolate.run(() => _reportLocalSourcePressureWorker(
        appAddr, pressured, sampledAtMs, heldAtMs, recoveryProbe));
  }

  /// Send a datagram to a remote peer.
  /// With [boundedReliable], the caller retains its own delivery receipt and
  /// retries. Payloads up to 4096 bytes use a bounded local pipeline with the
  /// ordinary reliable transport and sealing.
  /// [retryViaRelay] also uses this bound and prefers a different first hop
  /// from an existing direct session to the recipient.
  Future<void> send({
    required Uint8List dstNodeId,
    required Uint8List dstAppId,
    required int dstEndpointId,
    required Uint8List data,
    bool boundedReliable = false,
    bool retryViaRelay = false,
  }) async {
    _ensureOpen();
    if (dstNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('dst_node_id and dst_app_id must be 32 bytes');
    }
    final appAddr = _app.address;
    return Isolate.run(() => _sendWorker(appAddr, dstNodeId, dstAppId,
        dstEndpointId, data, boundedReliable, retryViaRelay));
  }

  /// Choose this endpoint's queue (0..3), without a relay priority or role.
  /// [anonymous] preserves authenticated onion-only routing.
  Future<void> sendOnLocalLane({
    required Uint8List dstNodeId,
    required Uint8List dstAppId,
    required int dstEndpointId,
    required Uint8List data,
    required int localLane,
    bool anonymous = false,
  }) async {
    _ensureOpen();
    if (dstNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('dst_node_id and dst_app_id must be 32 bytes');
    }
    if (localLane < 0 || localLane > 3) {
      throw RangeError.range(localLane, 0, 3, 'localLane');
    }
    final appAddr = _app.address;
    return Isolate.run(() => _sendOnLocalLaneWorker(appAddr, dstNodeId,
        dstAppId, dstEndpointId, data, localLane, anonymous));
  }

  /// Send to the OTHER DEVICES of this identity.
  ///
  /// [myNodeId] is our own identity address — the one every device of this
  /// identity answers to, which is exactly why a plain [send] there does not
  /// work: the node cannot tell "me" from "my other devices" and delivers the
  /// frame locally, where it never leaves the machine. This says which is
  /// meant; the node seals a copy per sibling and leaves ours out.
  Future<void> sendToMyDevices({
    required Uint8List myNodeId,
    required Uint8List dstAppId,
    required int dstEndpointId,
    required Uint8List data,
  }) async {
    _ensureOpen();
    if (myNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('my_node_id and dst_app_id must be 32 bytes');
    }
    final appAddr = _app.address;
    return Isolate.run(() => _sendToMyDevicesWorker(
        appAddr, myNodeId, dstAppId, dstEndpointId, data));
  }

  /// Send loss-tolerant signaling on an active direct peer session using a
  /// source channel separate from native audio and video. No route discovery
  /// or relay fallback is attempted;
  /// callers should catch failure and keep a durable transport for control
  /// messages that must eventually arrive.
  Future<void> sendRealtime({
    required Uint8List dstNodeId,
    required Uint8List dstAppId,
    required int dstEndpointId,
    required Uint8List data,
  }) async {
    _ensureOpen();
    if (dstNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('dst_node_id and dst_app_id must be 32 bytes');
    }
    final appAddr = _app.address;
    return Isolate.run(() =>
        _sendRealtimeWorker(appAddr, dstNodeId, dstAppId, dstEndpointId, data));
  }

  /// Send a loss-tolerant datagram over the non-onion Delivery relay path at
  /// realtime priority. This is the low-latency fallback for control traffic
  /// when no direct peer session has been admitted.
  Future<void> sendRelayRealtime({
    required Uint8List dstNodeId,
    required Uint8List dstAppId,
    required int dstEndpointId,
    required Uint8List data,
  }) async {
    _ensureOpen();
    if (dstNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('dst_node_id and dst_app_id must be 32 bytes');
    }
    final appAddr = _app.address;
    return Isolate.run(() => _sendRelayRealtimeWorker(
        appAddr, dstNodeId, dstAppId, dstEndpointId, data));
  }

  /// Send [data] as an AUTHENTICATED anonymous message over the
  /// onion/rendezvous transport: the relays don't learn our location while the
  /// recipient cryptographically verifies WHO sent it. Fire-and-forget (no
  /// end-to-end ack); the recipient must have opted in to receiving.
  Future<void> sendAnonymousAuthenticated({
    required Uint8List dstNodeId,
    required Uint8List dstAppId,
    required int dstEndpointId,
    required Uint8List data,
  }) async {
    _ensureOpen();
    if (dstNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('dst_node_id and dst_app_id must be 32 bytes');
    }
    final appAddr = _app.address;
    return Isolate.run(() => _sendAnonymousAuthenticatedWorker(
        appAddr, dstNodeId, dstAppId, dstEndpointId, data));
  }

  /// Like [sendAnonymousAuthenticated], but attach a one-time reply block so the
  /// recipient can answer WITHOUT either side publishing a public ad. The reply
  /// is delivered back to (this app, [replyEndpointId]) and surfaces as a
  /// non-zero [IncomingMessage.replyId]; answer it with [sendReply].
  Future<void> sendAnonymousAuthenticatedWithReply({
    required Uint8List dstNodeId,
    required Uint8List dstAppId,
    required int dstEndpointId,
    required int replyEndpointId,
    required Uint8List data,
  }) async {
    _ensureOpen();
    if (dstNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('dst_node_id and dst_app_id must be 32 bytes');
    }
    final appAddr = _app.address;
    return Isolate.run(() => _sendAnonymousAuthenticatedWithReplyWorker(
        appAddr, dstNodeId, dstAppId, dstEndpointId, replyEndpointId, data));
  }

  /// Like [sendAnonymousAuthenticatedWithReply], but the caller GIVES the
  /// relay's KEM key ([dstX25519Pk], 32 bytes) directly — so the daemon routes
  /// the source-routed onion STRAIGHT to ([dstNodeId], [dstX25519Pk]) with NO
  /// rendezvous-ad self-resolve (the flaky lookup that returned NoRendezvous).
  /// Still authenticated (the relay verifies us). The KEM-key-given mailbox
  /// FETCH and ACK; [dstX25519Pk] is a PUBLIC key (the relay's published KEM
  /// key).
  ///
  /// A non-zero [replyEndpointId] attaches a one-time reply block delivered back
  /// to (this app, [replyEndpointId]), surfacing as a non-zero
  /// [IncomingMessage.replyId]. Pass **0** when the target never answers: no
  /// block, and no ephemeral reply circuit built to carry it. Endpoint 0
  /// receives nothing, so such a block could not be delivered anyway.
  Future<void> sendAnonymousAuthenticatedDirectWithReply({
    required Uint8List dstNodeId,
    required Uint8List dstX25519Pk,
    required Uint8List dstAppId,
    required int dstEndpointId,
    required int replyEndpointId,
    required Uint8List data,
  }) async {
    _ensureOpen();
    if (dstNodeId.length != 32 ||
        dstX25519Pk.length != 32 ||
        dstAppId.length != 32) {
      throw ArgumentError(
          'dst_node_id, dst_x25519_pk and dst_app_id must be 32 bytes');
    }
    final appAddr = _app.address;
    return Isolate.run(() => _sendAnonymousAuthenticatedDirectWithReplyWorker(
        appAddr,
        dstNodeId,
        dstX25519Pk,
        dstAppId,
        dstEndpointId,
        replyEndpointId,
        data));
  }

  /// Reply to a message received over the authenticated anonymous transport,
  /// addressing it by the opaque [IncomingMessage.replyId] it carried. Routed
  /// back over the original sender's rendezvous path — no public ad either side.
  Future<void> sendReply({
    required int replyId,
    required Uint8List data,
  }) async {
    _ensureOpen();
    final appAddr = _app.address;
    return Isolate.run(() => _sendReplyWorker(appAddr, replyId, data));
  }

  /// Open a reliable bidirectional byte-stream to a remote endpoint.
  /// Returns once the daemon-side stream FSM is established (the open
  /// handshake doesn't await peer ACK — call [VeilStream.write] and
  /// the daemon flow-controls against the configured `initialWindow`).
  ///
  /// [initialWindow] sets the receive-window the daemon advertises to
  /// the peer (bytes the peer may send before waiting for a window
  /// update).  Default 64 KiB matches the FFI surface default.
  Future<VeilStream> openStream({
    required Uint8List dstNodeId,
    required Uint8List dstAppId,
    required int dstEndpointId,
    int initialWindow = 65536,
  }) async {
    _ensureOpen();
    if (dstNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('dst_node_id and dst_app_id must be 32 bytes');
    }
    if (initialWindow <= 0) {
      throw ArgumentError('initialWindow must be > 0, got $initialWindow');
    }
    // veil_stream_open BLOCKS the calling thread until the daemon-side stream
    // FSM is set up (observed ~seconds on-device — it does NOT return instantly).
    // Run it on a worker isolate so it can never ANR/freeze the UI.
    final appAddr = _app.address;
    final addr = await Isolate.run(() => _openStreamWorker(
        appAddr, dstNodeId, dstAppId, dstEndpointId, initialWindow));
    return VeilStream.fromFfi(Pointer<ffi.VeilStreamFfi>.fromAddress(addr));
  }

  /// Open a media channel whose outgoing RTP/RTCP is sent as direct app
  /// datagrams from this endpoint to the peer's media endpoint, sealed with the
  /// required directional call-media keys (see [VeilClient.openMediaChannel]).
  /// [secondarySender] must bind the same app identity on another local IPC
  /// connection; keep it open until the media channel closes.
  Future<int> openDirectMediaChannel({
    required Uint8List dstNodeId,
    required Uint8List dstAppId,
    required int dstEndpointId,
    required Uint8List txKey,
    required Uint8List rxKey,
    AppHandle? secondarySender,
    AppHandle? screenSender,
  }) async {
    _ensureOpen();
    secondarySender?._ensureOpen();
    screenSender?._ensureOpen();
    if (dstNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('dst_node_id and dst_app_id must be 32 bytes');
    }
    if (txKey.length != 32 || rxKey.length != 32) {
      throw ArgumentError('call-media keys must be 32 bytes');
    }
    final appAddr = _app.address;
    final secondaryAppAddr = secondarySender?._app.address ?? 0;
    final screenAppAddr = screenSender?._app.address ?? 0;
    return Isolate.run(() => _directMediaOpenChannelWorker(
        appAddr,
        dstNodeId,
        dstAppId,
        dstEndpointId,
        txKey,
        rxKey,
        secondaryAppAddr,
        screenAppAddr));
  }

  /// Open a media channel over the non-onion Delivery relay path, sealed with
  /// the required directional call-media keys (see
  /// [VeilClient.openMediaChannel]). This is the fallback for calls where both
  /// identities are direct but P2P is unavailable.
  /// [secondarySender] isolates local video writes and must bind the same app
  /// identity. Keep it open until the media channel closes.
  /// A caller that currently needs only audio can set [primaryOnlyPreparation]
  /// to prepare the primary lane. Visual lanes remain available on upgrade.
  Future<int> openRelayMediaChannel({
    required Uint8List dstNodeId,
    required Uint8List dstAppId,
    required int dstEndpointId,
    required Uint8List txKey,
    required Uint8List rxKey,
    AppHandle? secondarySender,
    AppHandle? screenSender,
    bool primaryOnlyPreparation = false,
  }) async {
    _ensureOpen();
    secondarySender?._ensureOpen();
    screenSender?._ensureOpen();
    if (dstNodeId.length != 32 || dstAppId.length != 32) {
      throw ArgumentError('dst_node_id and dst_app_id must be 32 bytes');
    }
    if (txKey.length != 32 || rxKey.length != 32) {
      throw ArgumentError('call-media keys must be 32 bytes');
    }
    final appAddr = _app.address;
    final secondaryAppAddr = secondarySender?._app.address ?? 0;
    final screenAppAddr = screenSender?._app.address ?? 0;
    return Isolate.run(() => _relayMediaOpenChannelWorker(
        appAddr,
        dstNodeId,
        dstAppId,
        dstEndpointId,
        txKey,
        rxKey,
        secondaryAppAddr,
        screenAppAddr,
        primaryOnlyPreparation));
  }

  static bool get supportsMediaFeedbackSender =>
      ffi.supportsMediaFeedbackSender;

  /// Same media app on its own IPC connection; retained until channel close.
  bool configureMediaFeedbackSender(int chan) {
    _ensureOpen();
    if (!supportsMediaFeedbackSender) return false;
    final err = calloc<Pointer<Utf8>>();
    try {
      if (ffi.veilMediaChannelSetFeedbackSender(chan, _app, err) != 0) {
        throw VeilException('media feedback sender: ${_readErrAndFree(err)}');
      }
      return true;
    } finally {
      calloc.free(err);
    }
  }

  /// Compact call state requires a separately bound IPC sender with this
  /// channel's app identity. The sender must live until the channel closes.
  static bool get supportsCallControl => ffi.supportsCallControl;

  bool configureCallControl(int chan) {
    _ensureOpen();
    if (!supportsCallControl) return false;
    final err = calloc<Pointer<Utf8>>();
    try {
      final rc = ffi.veilMediaChannelSetControlSender(chan, _app, err);
      if (rc != 0) {
        throw VeilException('call control sender: ${_readErrAndFree(err)}');
      }
      return true;
    } finally {
      calloc.free(err);
    }
  }

  /// Nonblocking queue admission, not a delivery acknowledgment.
  bool sendCallControl(
    int chan,
    Uint8List payload, {
    bool relayPrimary = false,
  }) {
    _ensureOpen();
    if (!supportsCallControl ||
        payload.isEmpty ||
        payload.length > ffi.veilCallControlMaxBytes) return false;
    final buf = calloc<Uint8>(payload.length);
    try {
      buf.asTypedList(payload.length).setAll(0, payload);
      if (relayPrimary && ffi.supportsCallControlOnRelayPrimary) {
        return ffi.veilMediaSendCallControlOnRelayPrimary(
                chan, buf, payload.length) ==
            0;
      }
      return ffi.veilMediaSendCallControl(chan, buf, payload.length) == 0;
    } finally {
      calloc.free(buf);
    }
  }

  /// Poll bounded authenticated state; no native callback enters Dart.
  List<Uint8List> pollCallControl(int chan) {
    _ensureOpen();
    if (!supportsCallControl) return const [];
    final buf = calloc<Uint8>(ffi.veilCallControlMaxBytes);
    try {
      final packets = <Uint8List>[];
      for (var i = 0; i < 8; i++) {
        final n = ffi.veilMediaPollCallControl(
            chan, buf, ffi.veilCallControlMaxBytes);
        if (n <= 0) break;
        packets.add(Uint8List.fromList(buf.asTypedList(n)));
      }
      return packets;
    } finally {
      calloc.free(buf);
    }
  }

  /// Select the endpoint-local capture queue before starting screen capture.
  /// Clear it after capture stops. This never changes any network role label.
  int setMediaScreenSharing(int chan, bool on) {
    _ensureOpen();
    return ffi.veilMediaChannelSetScreenSharing(chan, on ? 1 : 0);
  }

  /// Pin authenticated call destinations for sealed delivery observations.
  /// This handle supplies the identity-scoped direct reply. [relaySender]
  /// supplies the physical-device relay reply. Neither network source fields
  /// nor a probe payload can change these destinations. Anonymous channels
  /// reject this configuration.
  Future<bool> configureMediaPathProbes(
    int chan, {
    required AppHandle relaySender,
    required Uint8List directPeer,
    required Uint8List directPeerApp,
    required Uint8List relayPeer,
    required Uint8List relayPeerApp,
    required int peerEndpoint,
  }) async {
    _ensureOpen();
    relaySender._ensureOpen();
    for (final value in [directPeer, directPeerApp, relayPeer, relayPeerApp]) {
      if (value.length != 32)
        throw ArgumentError('probe addresses must be 32 bytes');
    }
    final directAddr = _app.address;
    final relayAddr = relaySender._app.address;
    return await Isolate.run(() => _configureMediaProbesWorker(
            chan,
            directAddr,
            relayAddr,
            directPeer,
            directPeerApp,
            relayPeer,
            relayPeerApp,
            peerEndpoint)) ==
        0;
  }

  /// Prove delivery through a candidate without replacing any native RTP
  /// receiver or sender. An unknown/old peer, a late answer or a closed
  /// candidate returns false; local queue admission never returns true.
  Future<bool> qualifyMediaPath(
    int chan, {
    Duration budget = const Duration(milliseconds: 600),
  }) async {
    _ensureOpen();
    if (budget.inMilliseconds < 100 || budget.inMilliseconds > 1000) {
      throw ArgumentError('probe budget must be 100..1000 ms');
    }
    if (ffi.veilMediaChannelBeginPathProbe(chan, budget.inMilliseconds) != 0) {
      return false;
    }
    final deadline = Stopwatch()..start();
    while (deadline.elapsed <= budget) {
      final status = ffi.veilMediaChannelPollPathProbe(chan);
      if (status == 1) return true;
      if (status != 0) return false;
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    return false;
  }

  /// Consume a fresh authenticated request to probe relay for this channel.
  bool takeRelayProbeRequest(int chan) {
    _ensureOpen();
    return ffi.supportsRelayProbeObservation &&
        ffi.veilMediaChannelTakeRelayProbeRequest(chan) == 1;
  }

  /// Select the batching wire format on a direct/relay media channel.
  /// [compact] keeps relay cells small; video batches only packets from an
  /// already complete frame. It is valid on relay channels only.
  /// This is a wire-format choice, not a security one: every mode seals
  /// identically and the batch envelope travels inside the seal.
  int setRelayMediaBatching(int chan, bool on, {bool compact = false}) {
    _ensureOpen();
    return ffi.veilMediaChannelSetBatching(chan, on ? (compact ? 2 : 1) : 0);
  }

  /// Snapshot relay drain timing without touching media payloads. Returns null
  /// if the channel closed between the caller's state read and this probe.
  Map<String, int>? mediaChannelStats(int chan) {
    _ensureOpen();
    final out = calloc<ffi.VeilMediaChannelStatsStruct>();
    try {
      if (ffi.veilMediaChannelGetStats(chan, out) != 0) return null;
      final stats = out.ref;
      return {
        'relay_video_frames_enqueued': stats.videoFramesEnqueued,
        'relay_video_frames_started': stats.videoFramesStarted,
        'relay_video_queue_depth': stats.videoQueueDepth,
        'relay_video_queue_max_depth': stats.videoQueueMaxDepth,
        'relay_video_queue_age_max_ms': stats.videoQueueAgeMaxMs,
        'relay_video_queue_holds_75ms': stats.videoQueueHolds75ms,
        'relay_sender_lock_max_ms': stats.senderLockMaxMs,
        'relay_sender_lock_holds_16ms': stats.senderLockHolds16ms,
        'relay_video_frame_ipc_max_ms': stats.videoFrameIpcMaxMs,
        'relay_video_frame_ipc_holds_33ms': stats.videoFrameIpcHolds33ms,
        'relay_ipc_cell_max_ms': stats.ipcCellMaxMs,
        'relay_ipc_cell_holds_16ms': stats.ipcCellHolds16ms,
        'relay_ipc_send_failures': stats.ipcSendFailures,
      };
    } finally {
      calloc.free(out);
    }
  }

  /// Local per-path framing and aggregate replication model. No network query
  /// is sent; null denotes unavailable/unprepared native source metadata.
  Map<String, Object?>? mediaPacketCost(int chan,
      {required int packetBytes,
      MediaPacketSource source = MediaPacketSource.audio}) {
    _ensureOpen();
    if (packetBytes < 12 || packetBytes > 1460) return null;
    final querySource = ffi.veilMediaChannelSourcePacketCost;
    final queryAudio = ffi.veilMediaChannelPacketCost;
    // An old SDK's audio snapshot cannot describe another prepared child.
    if (querySource == null &&
        (source != MediaPacketSource.audio || queryAudio == null)) return null;
    final value = querySource != null
        ? querySource(chan, source.localLane, packetBytes)
        : queryAudio!(chan, packetBytes);
    if (value == nullptr) return null;
    try {
      final decoded = jsonDecode(value.toDartString());
      return decoded is Map<String, dynamic> ? decoded : null;
    } finally {
      ffi.veilFreeString(value);
    }
  }

  /// Install the native direct-media receive pump on this endpoint. Incoming
  /// RTP/RTCP is source-app verified and dispatched native-to-native, avoiding
  /// a copy and scheduling hop through the Dart UI isolate for every packet.
  void startDirectMediaReceiver({
    required String sourceNamespace,
    required String sourceName,
  }) {
    _ensureOpen();
    final ns = Uint8List.fromList(utf8.encode(sourceNamespace));
    final name = Uint8List.fromList(utf8.encode(sourceName));
    if (ns.isEmpty || name.isEmpty) {
      throw ArgumentError('sourceNamespace and sourceName must be non-empty');
    }
    final nsPtr = calloc<Uint8>(ns.length)
      ..asTypedList(ns.length).setAll(0, ns);
    final namePtr = calloc<Uint8>(name.length)
      ..asTypedList(name.length).setAll(0, name);
    final errOut = calloc<Pointer<Utf8>>();
    try {
      final rc = ffi.veilMediaStartDirectReceiver(
        _app,
        nsPtr,
        ns.length,
        namePtr,
        name.length,
        errOut,
      );
      if (rc != ffi.veilOk) {
        throw VeilException(
          'direct media receiver failed: ${_readErrAndFree(errOut)}',
          code: rc,
        );
      }
    } finally {
      calloc.free(nsPtr);
      calloc.free(namePtr);
      calloc.free(errOut);
    }
  }

  /// Wait up to [timeout] for a remote peer to open an inbound byte-stream to
  /// this endpoint. Returns the [VeilStream], the initiator's 32-byte node_id
  /// and what this device KNOWS about that id ([SenderProvenance]), or `null`
  /// on TIMEOUT (so a server loop can poll/abort). The receive-side counterpart
  /// to [openStream]; used for any-size file transfer.
  ///
  /// X/V-01: both of veil's open paths authenticate the initiator today, so
  /// `provenance` is normally [SenderProvenance.sessionPeer] or
  /// [SenderProvenance.localIpc]. Gate on it rather than on `srcNodeId` alone —
  /// "the comment said it was authenticated" is exactly how the datagram path
  /// stayed spoofable.
  Future<
      ({
        VeilStream stream,
        Uint8List srcNodeId,
        SenderProvenance provenance
      })?> acceptStream({
    Duration timeout = const Duration(seconds: 2),
  }) async {
    _ensureOpen();
    // veil_stream_accept BLOCKS the calling thread for up to `timeout` — run it
    // on a worker isolate (like VeilStream.read) so an accept LOOP can't freeze
    // the UI. The native handle table is process-global, so the worker hands back
    // the raw pointer address and we re-wrap it here.
    final appAddr = _app.address;
    final ms = timeout.inMilliseconds;
    final r = await Isolate.run(() => _acceptStreamWorker(appAddr, ms));
    if (r == null) return null;
    return (
      stream: VeilStream.fromFfi(
          Pointer<ffi.VeilStreamFfi>.fromAddress(r.streamAddr)),
      srcNodeId: r.src,
      provenance: SenderProvenance.fromWire(r.provenance),
    );
  }

  /// Subscribe to inbound datagrams.  Replaces any prior handler —
  /// matches the C-FFI single-subscriber contract.
  Stream<IncomingMessage> messages() {
    if (_msgController != null) {
      return _msgController!.stream;
    }
    _ensureOpen();
    final controller = StreamController<IncomingMessage>.broadcast();
    final callable = NativeCallable<ffi.VeilRecvCbV2Native>.listener(
      (
        Pointer<Void> _,
        Pointer<Uint8> srcNode,
        Pointer<Uint8> srcApp,
        Pointer<Uint8> srcDevicePtr,
        int provenanceByte,
        int replyId,
        Pointer<Uint8> dataPtr,
        int len,
      ) {
        // V3 signals EOF out-of-band with all pointers null. Existing
        // zero-length datagrams still have a real 96-byte backing buffer.
        if (srcNode == nullptr) {
          _receiveEnded = true;
          if (!controller.isClosed) unawaited(controller.close());
          return;
        }
        final src = Uint8List.fromList(srcNode.asTypedList(32));
        final app = Uint8List.fromList(srcApp.asTypedList(32));
        final device = srcDevicePtr == nullptr
            ? null
            : Uint8List.fromList(srcDevicePtr.asTypedList(32));
        final data = len > 0
            ? Uint8List.fromList(dataPtr.asTypedList(len))
            : Uint8List(0);
        // cycle-7 H6: srcNode/srcApp/dataPtr are offsets into ONE callee-owned
        // buffer — v2's [nodeId(32) | appId(32) | device(32) | data], the
        // device slot present even when srcDevicePtr is NULL; free it via the
        // base pointer (srcNode) with the total length, after copying.
        // `replyId` and `provenanceByte` are by-value scalars (not in the
        // buffer) — nothing to free.
        // This callback runs on the isolate AFTER the Rust frame returned, so
        // reading these pointers was a use-after-free before they became owned.
        ffi.veilFreeBuf(srcNode, 96 + len);
        if (controller.isClosed) return;
        controller.add(IncomingMessage(
          srcNodeId: src,
          srcAppId: app,
          data: data,
          replyId: replyId,
          srcDevice: device,
          // X/V-01: what the node knows about `src`. `fromWire` fails closed,
          // so a byte this build does not recognise arrives as
          // `SenderProvenance.claimed` — never as a level it cannot vouch for.
          provenance: SenderProvenance.fromWire(provenanceByte),
        ));
      },
    );
    final errOut = calloc<Pointer<Utf8>>();
    try {
      final rc = ffi.veilAppSetRecvHandlerV3(
        _app,
        callable.nativeFunction,
        nullptr,
        errOut,
      );
      if (rc != ffi.veilOk) {
        callable.close();
        controller.close();
        throw VeilException(
            'set_recv_handler failed: ${_readErrAndFree(errOut)}',
            code: rc);
      }
    } finally {
      calloc.free(errOut);
    }
    _msgController = controller;
    _recvCallable = callable;
    return controller.stream;
  }

  /// Close the endpoint.  Aborts any active recv loop and releases the
  /// C-side AppHandle.  Safe to call multiple times.
  ///
  /// Same close-ordering as `VeilClient.close` — native handle first, then
  /// `NativeCallable` trampoline.  `veil_app_close` retires the recv-callback
  /// slot, aborts the recv task and joins it before returning, so the
  /// trampoline is unreachable by the time it is dropped; the two microtask
  /// yields that used to stand in for that synchronisation are gone (audit
  /// V-01, see `VeilClient.close`).
  Future<void> close() => _closeFuture ??= _closeOwned();

  Future<void> _closeOwned() async {
    if (_closed) return;
    _closed = true;
    final cb = _recvCallable;
    final ctl = _msgController;
    _recvCallable = null;
    _msgController = null;
    _appHandleFinalizer.detach(this);
    final address = _app.address;
    // Native close joins the receive callback and the endpoint's owned
    // teardown. Never occupy the UI isolate while that work settles.
    await Isolate.run(() => _closeAppWorker(address));
    if (cb != null) cb.close();
    if (ctl != null) await ctl.close();
  }

  void _ensureOpen() {
    if (_closed || _receiveEnded) {
      throw VeilException('app already closed', code: ffi.veilErrClosed);
    }
  }
}

void _closeAppWorker(int address) {
  ffi.veilAppClose(Pointer<ffi.VeilApp>.fromAddress(address));
}
