/// Dart-FFI bindings for the veil daemon (Epic 489.3).
///
/// Usage:
/// ```dart
/// final client = await VeilClient.connect('/run/veil/app.sock');
/// final identity = await client.nodeId();
///
/// // Subscribe to push events for battery-friendly UI updates.
/// client.events().listen((ev) {
///   if (ev.kind == VeilEventKind.sessionsChanged) {
///     print('Sessions changed: ${ev.sessionCount}');
///   }
/// });
///
/// // Bind an endpoint and exchange messages with peers.
/// final app = await client.bind(namespace: 'demo', name: 'echo');
/// app.messages().listen((msg) => print('Got ${msg.data.length} B'));
/// await app.send(
///   dstNodeId: peerNodeId,
///   dstAppId:  peerAppId,
///   dstEndpointId: 0,
///   data: Uint8List.fromList([1, 2, 3]),
/// );
/// ```
library veil_flutter;

export 'src/abi_contract.dart' show veilErrPublicationTimeUnavailable;
export 'src/background.dart' show VeilBackground, VeilBackgroundRetirement;
// Debug-only: runtime toggle for the embedded node's slow-inbound-dispatch
// trace (call-RTT-spike investigation) — driven by the xVeil debug hook.
export 'src/bindings.dart' show veilDebugSetRtTrace;
export 'src/client.dart'
    show VeilClient, AppHandle, MediaPacketSource, veilSealBytes, veilUnsealBytes;
export 'src/identity.dart'
    show
        generateMasterPhrase,
        hasBip39WordCount,
        restoreIdentity,
        restoreIdentityEncrypted,
        validateBip39Phrase;
export 'src/lifecycle.dart' show VeilLifecycleBinding;
export 'src/mailbox.dart' show MailboxOpened, VeilMailbox;
export 'src/nickname.dart'
    show
        NicknameMineOutcome,
        ResolvedNickname,
        claimNickname,
        nicknameOwnerNodeId,
        claimNicknameAsync,
        mineNicknameChunk,
        mineNicknameChunkAsync,
        nicknameLengthFloor,
        normalizeNickname,
        resolveNickname,
        resolveNicknameAsync;
export 'src/multi_device_pairing.dart'
    show VeilMultiDevicePairingDialog, PairingRole;
export 'src/pairing.dart' show VeilPairingDialog;
export 'src/push.dart' show VeilPush, PushProvider;
export 'src/share_invite.dart' show VeilShareInviteDialog;
export 'src/sovereign_signer.dart'
    show
        VeilSovereignSigner,
        createHybrid512SovereignBundle,
        exportSovereignRecoveryCertificate,
        generateSovereignRecoveryCode,
        verifySovereignSignature;
export 'src/space_discovery.dart'
    show
        SpaceDiscoveryRouteKind,
        decodeSpaceDiscoveryReplicaBuffer,
        publishSpaceDiscoveryRecord,
        publishSpaceDiscoveryRecordAsync,
        resolveSpaceDiscoveryRecords,
        resolveSpaceDiscoveryRecordsAsync;
export 'src/crypto.dart' show VeilCrypto;
export 'src/stream.dart' show VeilStream, VeilAnonStream;
export 'src/types.dart'
    show
        CreateBootstrapInviteResult,
        CreateBootstrapInviteStatus,
        IncomingMessage,
        JoinBootstrapResult,
        JoinBootstrapStatus,
        MailboxBlob,
        MailboxPutResult,
        MailboxPutStatus,
        MobileBackgroundMode,
        NetworkKind,
        SenderProvenance,
        VeilEvent,
        VeilEventKind,
        VeilException,
        VeilHolePunchStatus,
        VeilPeer,
        VeilPeerState,
        VeilPeerDirection,
        PairCreateInviteResult,
        PairFrameResult,
        PairOobResult,
        PairSourceStatus,
        PairStatusResult,
        PairTargetStatus,
        RendezvousReplica,
        WakePayloadVerdict;
