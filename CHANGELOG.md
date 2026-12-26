# Changelog

## Unreleased

## v0.12.15 — 2026-12-26

- Wait briefly for send capacity on established direct sessions when application data competes with other traffic. Recheck session admission before using the available capacity.
- Preserve relay fallback and the original send deadline. When an alternate hop disappears, retry the same sealed frame on the direct session once if time remains.
- Update the locked etherparse dependency to 0.20.5 for RUSTSEC-2026-0720 and RUSTSEC-2026-0721.

## v0.12.14 — 2026-12-21

- Reuse responding Mainline DHT nodes across lookups and restarts. Accept numeric startup contacts through `global.mainline_seeds`. Rotate silent contacts while retaining fresh publication tokens for the current lookup.
- Let embedded clients store verified Mainline contacts in their own encrypted profiles and restore public mailbox candidates for offline delivery.
- Add native APIs for expiring signed Nostr events carrying sealed envelopes, certificate refresh timing and a temporary volunteer relay with a bounded lifetime.
- Regenerate the native ABI contract. Rebuild embedded applications with the matching Flutter bindings and native library.

## v0.12.13 — 2026-12-20

- Recheck current device authorization when sending application traffic to a live identity, including delivery retries and direct copies after restart.

## v0.12.12 — 2026-12-20

- Allow signed browser seed advertisements for direct WSS endpoints on public IPv4 addresses with TLS on port 443. Local and special-use ranges remain excluded.

## v0.12.11 — 2026-12-16

- Publish opt-in browser WSS endpoints through Nostr from a supervised tunnel's verified address file, bound to the node's transport signing key so a rotating Quick Tunnel name stays tied to one seed identity.
- Verify native hybrid identities, authenticated mailbox envelopes and device routing from WebAssembly, and share Ed25519 verification, ML-KEM fanout and session identity challenge with the browser build.

## v0.12.10 — 2026-12-16

- Bound discovery time across Nostr relays and rendezvous labels so a slow relay cannot stall the search.

## v0.12.9 — 2026-12-14

- Recover one-way conversations after device key rotation or restoration
  of reserved send positions, including simultaneous connection attempts.
- Confirm ambiguous session restarts with a device-bound challenge over
  direct and relayed routes. Retry limits now use elapsed time.

## v0.12.8 — 2026-12-14

- Synchronize the isolated filesystem test fixture with the released
  veil-util version. This restores locked builds for downstream tests.
  Runtime behaviour is unchanged from 0.12.7.

## v0.12.7 — 2026-12-14

- Allow an existing device to publish its signed document and mailbox keys
  through a single storage peer after a cold start with an incorrect date.
- Scope each grant to the selected holder, publishing device and document.
  Measure expiry using elapsed time and keep the original deadline on refresh.
- Verify session signatures during transport bootstrap without granting
  identity rights or inheriting a cached delegation from an earlier connection.
- Expose the local certificate clock to embedded clients so their diagnostics
  use the same time reference as the native verifier.

## v0.12.6 — 2026-12-14

- Build the isolated filesystem test library with the same portable locking
  implementation as the SDK. No changes to network or storage behaviour.

## v0.12.5 — 2026-12-13

- Restore Android mailbox key rotation and publication after identity renewal
  by locking epoch checkpoints with Android's native file locking API.
- Use the same exclusive locks for folder publication, policy storage,
  configuration writes and updates. Skip cleanup and refuse installation
  if the installer cannot acquire a lock.

## v0.12.4 — 2026-12-13

- Spread private media routes across relays and avoid opening redundant
  fallback circuits while authenticated offers are in flight.
- Release mailbox reply circuits sooner and bound overlapping registrations.
- Recover stalled group video with targeted retransmissions, listener-specific
  audio feedback and more frequent keyframes at low frame rates.

## v0.12.3 — 2026-12-13

- Locate production time services through opt-in public rendezvous and
  authenticated Veil handshakes without bundling fixed service addresses.
- Keep missing routes separate from trust anchors. Support a first signature
  with one reachable service while preserving independent verification.
- Expose route discovery to embedded clients through the C ABI.

## v0.12.2 — 2026-12-13

- Sign document and delegated key placement separately for each reachable
  replica holder, including networks with one connected holder.
- Support initial provisioning from one live pinned time reply. Keep that
  reply isolated from verification, renewal and device enrollment.
- Retain the last confirmed mailbox rotation during outages and support
  in-flight mail across the first rotation after single-response setup.
- Carry elapsed retention age across replica forwarding and support signed
  target-clock probes for ephemeral rendezvous. See docs/target-clock.md.

## v0.12.1 — 2026-12-12

The v0.12.0 build was stopped before publication. This release includes
its clock changes and the dependency fixes below.

### Dependencies

- Update serde_json to 1.0.157 and ecdsa to 0.17.1.
- Use local Falcon bindings without the optional Serde decoder affected
  by RUSTSEC-2026-0651. Keep the existing PQClean code and wire format.
  Check upstream advisories separately alongside the workspace audit.

### Added

- Support named, optionally keyed permanent rendezvous points for discovery
  across different device calendars.
- Support signed publication time from three pinned witnesses. A Linux
  witness checks kernel clock synchronization before signing. Clients
  can issue and verify device delegations using two agreeing replies,
  including when the third endpoint stalls. This requires explicit
  configuration and reachable witnesses.

### Fixed

- Use elapsed time for local delivery stalls, relay lifetimes, fragment
  reassembly and mailbox pacing. Preserve elapsed age across same-boot
  restarts where the platform supplies a boot identifier.
- Bind short-lived publication evidence to the boot and configured
  witnesses. A look-ahead window cannot hide a regressing elapsed clock.
- Choose a fresh gateway routing seed independently of the local calendar.
- Report local delivery refusal and IPC termination and recover unanswered
  ratchet initialization.

## v0.11.63 — 2026-12-07

### Added

- Add authenticated recovery certificate protection modes with either a
  user-selected Argon2id password or an explicitly unprotected bearer file.
  Reissuing a certificate retains the sovereign identity and node ID.
- Expose per-player audio gain and native playback rate acknowledgements.

### Fixed

- Keep opposite-direction direct stream numbers disjoint; coalesce bounded
  receive fragments and report actual direct stream write progress.
- Bound Windows local IPC stream admission, queued frames and response
  writes, and keep local QUIC on the intended loopback path.
- Bound delivery failure diagnostics and report local send admission
  accurately without discarding unrelated routing intent.

### Security

- Bind stored file pieces to their authenticated address and fix the
  recovery password KDF costs before processing untrusted certificates.

## v0.11.62 — 2026-12-06

### Fixed

- Keep reliable stream and rendezvous registration work moving when a relay,
  lookup or previous stream route stalls. Retry independent routes instead of
  blocking unrelated delivery on the same failed attempt.
- Recover private media circuits after failed route discovery and superseded
  connection attempts. Keep the first available authenticated path usable.
- Maintain recipient registrations and learned routes on mobile connections
  while reducing redundant discovery, keepalives and route gossip during idle
  operation.
- Bound bootstrap registration waits, expose actual Android node retention
  state, and refresh stale mailbox and peer records when connections change.

### Security

- Update the Dalek and pin-project-lite dependencies and synchronize the fuzz
  lockfile with the workspace.

## v0.11.61 — 2026-11-26

### P-Net

- Reconcile ogate admission in paced batches and restore active routes after either endpoint or the local daemon reconnects. Routed private IPv4 and IPv6 can use authenticated gateway proofs across relays without a direct peer session.
- Issue and mirror owner-signed address policies. Enforce expiry and revocation on both the daemon and the packet path, and support recovery through a pre-enrolled offline owner key.
- Use configured private entry points, check membership and gateway admission locally, and verify fleet configuration and packet paths during rolling deployment.
- Withdraw stale relay routes, steer ordered private traffic around a congested hop, and pace its return. Peers negotiate the optional congestion signal and can continue to use the established framing.
- In an emulated two-link Linux test, tunnel replies returned within 1.8 s after the first link was cut. Losing both links expired routed admission in 16 s. Restoring one link recovered both IP families in about 7 s. Unacknowledged SDK messages sent during the interruption can be lost.

### Security

- Update `etherparse` to 0.20.4 to address RUSTSEC-2026-0596.

## v0.11.59 — 2026-11-24

### Fixed

- Open audio playout before starting microphone capture. Maintain a bounded
  receive-side reserve during recurring late audio and recover video once
  current playout and transport measurements agree.
- Separate audio packet arrival delay from receive-side playout age. Expire
  stale pressure and avoid counting repeated RTCP loss reports twice.
- Preserve paced camera fragments across short transport stalls and expire
  queued QUIC datagrams on schedule.
- Recover cold mailbox lookups and refresh signed relay and replica keys
  before retrying delivery.

### Security

- Update `url` to 2.5.9 to address RUSTSEC-2026-0592.

## v0.11.58 — 2026-11-22

### Fixed

- Keep transport parameters when sharing and importing bootstrap nodes.
- Try the next address for the same bootstrap node when the first
  connection fails.
- Reset audio timing after RTP timestamp or decoder discontinuities.
  Audio due to a loss or a decoder reset no longer raises video pressure.

### Diagnostics

- Report the duration of audio supplied before encoding when the media
  engine exposes it.

## v0.11.57 — 2026-11-21

### Fixed

- Release incomplete relayed message fragments when their envelope expires so
  they stop consuming reassembly slots needed by later messages.
- Reassemble call signaling sent through multiple relays even when each path
  delivers only part of the same encrypted envelope.
- Bound the queue and admission wait for the optional reliable call fallback.
  Keep signaling eligible for transport capacity reserved from bulk traffic.
- Prepare Media Foundation camera readers before opening Windows cameras and
  preserve camera startup and format errors for diagnostics.
- Continue call relay preparation as sessions become available. Recover
  ordered relay connections after stalled writes or missing acknowledgments.
- Answer authenticated call path probes on their receiving channel.

### Diagnostics

- Correlate local signaling queue admission and drops with opaque forwarding
  frames in operator traces.

## v0.11.56 — 2026-11-19

### Fixed

- Retry preparation of a call's relay route when a usable session appears.
  Check live session ownership before declaring a direct path ready.
- Preserve established relay routes when a local queue is full and try an
  alternative route when the first candidate cannot accept a media packet.
- Bound the wait for the initial obfs4 acknowledgement on Android so a stalled
  transport can recover after a network change.

### Diagnostics

- Correlate relay queue admission and retirement with opaque local generation
  counters in operator traces.

## v0.11.55 — 2026-11-18

### Fixed

- Remove the node's Unix application IPC socket when the listener task is
  cancelled during shutdown or reload. Keep any replacement socket at the
  same path.

## v0.11.54 — 2026-11-18

### Fixed

- Recheck realtime recipients against current device authorization before
  sending. Expose verified device revocations to hosts with identity scoping
  so they can retire cached device routes.
- Keep the host application's signal handlers in charge when an embedded
  node starts or stops.

### Diagnostics

- Correlate physical TCP dial starts with their local connection attempts in
  operator traces. Add regression coverage for data delivery during session
  replacement and for an ordered connection pool with stalled handshakes.

## v0.11.53 — 2026-11-17

### Fixed

- Respect Media Foundation camera format changes, stop reads after terminal
  capture errors and validate frame stride and dimensions before conversion.
  Retain numeric capture diagnostics when a camera fails to start.
- Expose actual group camera capture state so the host can stop advertising
  video after its source has stopped.
- Expose an owned Android daemon retirement boundary so hosts can verify native
  resource release before profile erasure instead of trusting a Dart cache.

### Dependencies and release validation

- Update libz-sys to 1.1.33 and the vendored Quinn protocol/UDP bases to
  0.11.19 / 0.5.16. Keep local transport extensions and audit registry bases
  behind path overrides as well as the main and independent fuzz lockfiles.
- Bind generated media libraries to the source digest captured before build
  and the final postprocessed binary SHA. Carry producer records into platform
  staging so unchanged exports cannot admit an older implementation.

These changes do not establish the cause of the reported Windows 10 camera
failure or every interruption during mobile network handover.

## v0.11.52 — 2026-11-13

### Fixed

- Run Flutter endpoint binds outside the calling Dart isolate while waiting for
  local IPC. Preserve native outcomes and return app ownership to the caller,
  including when an admitted bind completes after the parent client closes.

## v0.11.51 — 2026-11-12

### Fixed

- Negotiate supported Windows camera formats when the requested dimensions are
  rejected, and report startup failures and terminal capture state accurately.
- Retain Apple camera session ownership across queued startup and teardown,
  avoiding access to a destroyed capturer.
- Sign finished update manifests on a separate runner without rebuilding
  dependencies after the signing identity becomes available.

- Sign release UpdateManifests in the publishing job from the checksum-checked
  host artifact. Keep release identities out of dependency build runners and
  remove the temporary key on both success and signing failure.

## v0.11.50 — 2026-11-12

### Fixed

- Restore the system microphone when a saved Windows input disappears. Preserve
  the previous capture/output device if a live selection fails, including camera
  selection failures and audio output changes on non-Windows platforms.
- Add root-scoped, pinned file handles and recoverable same-parent publication
  for folder downloads. Refuse replacing unrelated local edits and retain saved
  versions for explicit recovery or guarded cleanup.
- Reject WebSocket upgrades without reflecting untrusted request paths in the
  response.
- Keep Darwin host proc macros and packaged release binaries loadable. Stage
  release executables from the actual Cargo output directory, including external
  targets, instead of accepting a stale conventional-target binary.

### Dependencies and build validation

- Update Hickory resolver, net and proto together to 0.26.2 and rustix to 1.1.6.
  Keep the vulnerability audit enabled without new exceptions and audit the
  compiler-fixture lockfile as well as application and fuzz dependencies.
- Remove local source paths from media diagnostics and bind local media builds
  to their source digest. The updated audio changes require rebuilt engines;
  an unchanged ABI alone does not prove that a binary contains these fixes.

## v0.11.49 — 2026-11-10

### Fixed

- Destroy Windows audio modules on the thread that created them. The final
  release previously uninitialized the caller's COM apartment and could break
  notification cancellation after calls. Direct and group calls, including
  construction failure cleanup, retain the module until owner-thread release.
- Expose the Windows system audio output as an explicit role. Check each stage
  of a live output switch, restore the previous output on failure and report
  failure instead of silently accepting an unusable route.
- Resolve the Windows VPN DNS cleanup tool through the Windows system directory,
  instead of searching an untrusted application directory or PATH.

### Validation

- A real-DLL Windows probe reproduces caller COM corruption in four original
  engine/apartment combinations; all four pass with the fix. Separate portable
  lifetime and output-selection checks cover error cleanup and rollback.
- Isolated Android/Windows calls confirmed live speech in both directions.
  Repeated calls, output switches and application lock/unlock completed on the
  repaired engine. These checks do not qualify every audio device or provider.

## v0.11.48 — 2026-11-09

### Fixed

- Reconnect promptly on network changes, cancel stale handshakes without
  interrupting unrelated dials, and retire every session task and writer with
  its owner. Keep replacement leaf sessions and private media routes bound to
  their exact live connection registration.
- Restore ordered-channel readiness after a failed child without reserving
  unopened channels or holding unrelated record handshakes behind their ACK.
  Bound incomplete incoming records from their first byte.
- Return cold discovery replies over authenticated reverse paths, address
  device-family copies to the verified transport device, and reserve local
  discovery capacity without weakening reputation or authorization checks.
- Recheck revocation floors after singular certificate lookups. Restore
  locally verified instance keys before opening retained ratchet state.
- Reject unrecognized PoW challenge trailing bytes and conflicting QUIC/NAT
  reflector UDP binds before starting a partially configured node.

### Audio and Android

- Enable call echo cancellation and noise suppression by default with live
  processing controls. Preserve the adaptive speech reserve on jittery paths
  and distinguish video payload losses from padding probes in delivery feedback.
- Present scoped incoming-call controls above the Android keyguard, including
  caller presentation, while keeping the main application behind the lock.
- Extend opt-in anonymous Android diagnostics with bounded network-policy
  categories. Keep detailed TCP/circuit observations behind operator gates;
  identifiers, endpoints and raw traces do not enter anonymous exports.

### Qualification and known limits

- Call recovery has improved in controlled tests, but network-handover audio
  pauses and transport stalls remain under investigation. A provider's website
  allowlist may prevent connecting to overlay nodes even when Android reports
  the default network as validated; this release does not bypass that policy.
- Speech-processing code and diagnostic controls require freshly built media
  engines. An unchanged native ABI is insufficient evidence of current code.
- Historical documentation and test fixtures have been anonymized. Commit
  identities use the project pseudonym and public contact address; source
  hashes changed during the history cleanup.

## v0.11.47 — 2026-10-31

### Dependencies

- Update libz-sys to 1.1.31 (RUSTSEC-2026-0418) and zstd-sys to 2.1.2
  (RUSTSEC-2026-0410). Keep the vulnerability gate enabled without exceptions.
  The former requires cc >=1.6 to expose build environments (this snapshot
  pins cc 1.2.62); the latter affects wasm32, outside the shipped native targets.

### Fixed

- Keep file-backed peer authorization fail-closed until its snapshot is
  durable, including retry notification after a failed write. Preserve host
  floors awaiting checkpoint under cache pressure and refuse transactional
  restore that would forget revocations learned during native boot.
- Recheck the live authorization floor before returning asynchronous family
  certificate results, so a revocation received during the network walk
  cannot be bypassed by its old document snapshot.
- Verify legacy signed sleep notices outside the shared peer-key cache lock.
- Deliver local identity-document change notices through the bounded interactive
  TX queue rather than letting best-effort background replication delay or
  reject a revocation behind unrelated publication records.
- Send the current identity document to a newly admitted neighbor that missed
  reload-time notifications. Revalidate live peer authorization when a verified
  document is stored, without waiting for another application packet.

- Request a fresh authenticated agreement when a restored ratchet chain uses
  a sender key absent from the current verified certificates for that instance.
  Preserve receive state until repair instead of consuming and acknowledging
  plaintext that applications must reject as unproven. Reuse bounded direct or
  signed relayed repair replies; retain replay and prologue freshness checks.
- Preserve explicitly staged Android native libraries when Cargo is skipped,
  even if a shared Cargo target contains an older library.

### Reliability

- Keep receiver flow control authoritative across reordered ACK/DATA, notify
  senders when reads reopen a small window and preserve retry budgets during
  zero-window persistence. Bound overlapping receive data and queued repairs.
- Pace BBR streams from the start, drain before accepting a larger minimum RTT
  and replace obsolete bandwidth seeds with sustained fresh measurements.
- Bind circuit lifetime to its exact live TX registration. Prepare and confirm
  independent inbound/outbound paths concurrently within existing bounds, and
  prevent old timeout callbacks from quarantining replacement paths.
- Complete FIN/ACK teardown after lost control packets without holding bulk
  admission slots. Resume interrupted transfers through current circuit paths.
- Bind certificates to the requested instance before caching, overlap bounded
  cold lookups and release all pending state when searches are cancelled.
- Avoid redundant DHT work and repair identity replica placement when sessions
  change. Refresh the selected Windows outbound interfaces for each new socket.

### Validation

- Local runtime/dispatcher/onion-stream gates passed: 1190 tests, with 11
  ignored tests reported separately. Four isolated process scenarios verified
  device revocation, including offline and warm-cache reconnect variants.
- Slow large-backlog application catch-up remains under investigation. This
  release does not claim full multi-device, physical Windows 10 or long-offline
  qualification, nor a demonstrated fix for deferred historical complaints.
- Expand the wire-decoder panic sweep by 25 entrypoints and check the registry
  against public inherent decoders in production source. No wire change.

## v0.11.46 — 2026-10-26

### Fixed

- Retain up to five independently signed Public Space holder samples per route
  with bounded deterministic ranking, instead of replacing every replica with
  one holder. Merge publication, direct and recursive STORE, mirror and periodic
  republish updates atomically, including stale-refresh and concurrent writers.
- Resolve indexed holder samples within the existing 16 KiB wire limit and
  reserve the complete signed carrier overhead in application payloads.
  Preserve singleton compatibility, expiry validation and storage quotas.

## v0.11.45 — 2026-10-25

### Fixed

- Update Tokio to 1.53.3 for RUSTSEC-2026-0386 and use its explicit descriptor
  registration API with owned descriptors on Apple/FreeBSD paths. Update the
  application and fuzz lockfiles; retain the advisory-policy gate.
- Update k256 to 0.14.0, crypto-bigint to 0.7.9 and ctutils to 0.4.5 for
  RUSTSEC-2026-0387/RUSTSEC-2026-0385 constant-time arithmetic fixes. Retain
  raw-prehash BIP-340 Nostr signatures and the existing discovery wire format.
- Recover reliable anonymous streams after route churn, local backpressure,
  interrupted transfers and source restarts. Preserve authenticated receiver
  binding, accepted-byte accounting, sequence-wrap ordering and final ACK/FIN
  evidence; bound SYN admission and out-of-order bookkeeping.
- Correct SACK/RACK repair timing and BBR delivery sampling, including sparse,
  app-limited and degraded paths. Keep ready alternative circuits usable while
  replacements warm up; exclude explicitly non-circuit publishers.
- Persist signed device-revocation floors, refresh cached authorization and
  route anonymous identity traffic through currently authorized devices.
  Embedded hosts can checkpoint peer authorization in their encrypted store
  instead of leaving separate persistent peer-store files.
- Bootstrap anonymous call routes through authenticated family delivery and
  give each call independent fallback-producer ownership. Retire isolated
  circuits and pending opens when their owning call closes.
- Keep video flowing when local audio is muted and across Opus packet-duration
  changes. Finish or retry native worker cleanup before destroying calls.
- Explain Unix admin socket user mismatches instead of an unqualified broken
  pipe. Bound IPC per-connection queued bytes and report busy admission.
- Export numeric receive time-stretch sample counters in endpoint JSON to
  distinguish preemptive expansion, acceleration and forced catch-up.
- Encode group video-delivery peer keys as hex in native JSON. Binary map keys
  previously introduced NUL/non-UTF-8 bytes and truncated group statistics.
  Require metric presence and printable JSON in the real group recovery gate.
- Recover Android AAudio capture and playout after the OS disconnects a
  stream during speaker, headset or other device changes. Serialize reopen
  on an owned worker, reject retired generations and join it at teardown.
  Propagate initial requestStart failures instead of reporting live audio.
- Do not drain the decoder below its adaptive reserve solely to catch up with
  upstream RTP age. Keep the independent hard local-buffer budget unchanged.
  Cover the regression and schedule recurring-jitter test arrivals by source
  RTP time rather than host callback timing, without relaxing test thresholds.
- Coalesce ready reliable-stream receive frames into one bounded read instead
  of returning one IPC fragment per FFI/Dart worker round-trip. Preserve prompt
  short reads, partial-frame ordering, empty DATA handling and exact credits.
- Derive the unicast audio congestion-control ceiling from route framing so
  the fixed 96-kbit ceiling cannot permanently prevent 40-ms Opus recovery
  and retain video's packetization hold. Keep the speech payload ceiling,
  congestion estimate, measured audio pause and relay policies unchanged.
- Distinguish a retired stream's write credit from an exited IPC writer in
  stream errors; retain closed-stream FFI classification and independent writes.

### Compatibility and limitations

- Rebuild native bindings, transport and call wrappers together. No relay media
  classification/priority, call mailbox fallback or container-format change.
- Optional endpoint traces aid diagnosis; normal reports exclude identifiers
  and absolute native timestamps. Removed runtime publication-pause controls.
- Physical P2P, relay and anonymous calls have been exercised, but remaining
  video stalls and audio interruptions are documented by the xVeil stand.
  Cellular call quality and universal startup/latency guarantees are not claimed.

## v0.11.44 — 2026-10-22

### Changed

- Add optional encrypted decoder feedback for delivery-driven video source
  probes, including replay, freshness and receiver-generation checks.
- Keep ready source channels during relay route churn and warm preferred
  paths without withdrawing a working fallback.
- Preserve ACK-funded source flight through bounded growth holds and exclude
  unrelated background control debt from the measured healthy allowance.
- Distinguish original video admission failures from rejected repairs.
- Keep individual first-hop warnings from overriding fresh consumer health;
  retain conservative overload protection when consumer feedback is absent.
- Compile synthetic camera sources and test bitrate overrides only into
  explicitly enabled media test builds.

### Compatibility

- Older call engines retain the existing adaptation path. Rebuild the media
  wrapper to enable decoder-driven probes; no required C ABI export is added.
- Relays still forward opaque traffic with no media classification or priority.
  No mailbox fallback or storage-format change is introduced.

## v0.11.43 — 2026-10-21

### Fixed

- Update rustls-webpki to 0.103.16 and webpki-roots to 1.0.10 in application
  and fuzz lockfiles, addressing RUSTSEC-2026-0382 and RUSTSEC-2026-0381
  certificate-verification and trust-store advisories.
- Retire warm authorization for revoked devices when a newer signed identity
  document arrives; notify connected verifiers when the local identity changes.
- Seal relay delivery for the intended device instance and resolve complete
  recipient families, including newly linked devices and offline siblings.
- Restore own-identity group sealing before the first sibling is linked.
- Improve source flight accounting, cancelled-work reclamation, audio playout
  recovery and measured audio/video adaptation without media hints or priority
  at relays. Bound low-cadence frame costs and retain independent QUIC sources.
- Harden IPC queued-work admission, FFI lengths and secret cleanup, routing
  cache resizing, and Linux VPN helper requests verified before privileged use.
- Verify the bootstrap installer and destructive-operation inputs; correct
  Quinn provenance and strengthen workflow pin and parser checks.

### Compatibility and verification

- Linux managed VPN uses the new digest-checked helper v2 entry point; rebuild
  the host and FFI together. The legacy unsigned helper entry point refuses.
- No container format change and no call/own-device mailbox fallback added.
- Targeted multi-device, native media and FFI regressions pass. This is not a
  guarantee of instantaneous revocation across disconnected network partitions
  or a subjective acoustic-quality certification.

## v0.11.42 — 2026-10-17

### Fixed

- Restore nickname ownership after deferred startup of an existing standalone
  Ed25519 identity, retaining its key and address. Corrupt documents remain
  errors instead of silently replacing an identity.
- Resolve cold identity delegation before admitting call rendezvous routes.
- Keep private media paths alive through their datagram carrier and reject
  closed prepared channels before replacing a healthy transport.
- Pace complete authored video work after frame assembly and retain original
  packet deadlines through bounded capacity retries. Relays remain opaque and
  do not assign media priority.
- Preserve stable decoded-audio loss identities across engine recreation and
  reject feedback for retired decoders without poisoning the active sequence.

### Diagnostics

- Add local group RTCP, retransmission, keyframe and source-scheduling counters
  with regression coverage. Timing capture remains explicit and bounded.

### Known limitations

- Intermittent audio latency under simultaneous group video and file transfer
  remains under investigation: retained complete runs include both a 180-ms
  pass and a 220-ms failure against the unchanged strict 200-ms audio gate.
- Group video repairs still fan out to participants that did not request them.

## v0.11.41 — 2026-10-16

### Fixed

- Group calls now use the bounded decoded-audio catch-up factory already used
  for one-to-one calls. A delayed render callback discards stale decoded audio
  instead of continuing to play an old backlog.
- Group media statistics expose additive room-local recovery, discarded-audio
  and fallback counters so endpoints can reduce competing video after recovery.

### Tests

- Add a three-engine Opus/mixer regression with two remote voices per receiver,
  a paused render callback, and held video queues. The fixed engine recovers
  fresh mixed audio; disabling catch-up reproduces the stale-audio failure.

## v0.11.40 — 2026-10-15

### Changed

- Separate endpoint-owned audio, video, screen, feedback, signaling and data
  traffic into independent transport resources where negotiated, including
  QUIC connections and ordered relay paths. Relays continue to forward opaque
  traffic without knowing media roles or granting media priority.
- Bound local source admission and packet lifetimes. Competing file transfers,
  replication and route maintenance yield when endpoint audio measurements
  show pressure; reliable data retains backpressure instead of being discarded.
- Isolate native audio processing from video capture, encoding, rendering and
  group fanout work. Adaptive Opus accounts for transport framing with the
  same codec path on protobuf-enabled and protobuf-free WebRTC bundles.

### Added

- Endpoint-local diagnostics and regression fixtures for transport queueing,
  RTCP loss, decoded audio timing, source admission and complete encrypted file
  delivery under media load. Native timing capture is opt-in and bounded.

### Fixed

- Update rustls to 0.23.46 and the locally patched quinn-proto to 0.11.18.
  Include upstream fixes for empty datagram queue exhaustion, stream reassembly
  limits, connection-ID retirement bounds, empty unordered reads and ACK-delay
  validation. Preserve local datagram deadlines and timing diagnostics, and
  charge datagram metadata when admitting complete frames.
- Preserve fresh video bursts across temporary independent-transport capacity
  pressure without extending their original deadline or blocking audio.
- Recover excessive unicast decoded audio backlog with bounded catch-up while
  preserving usable speech on decoder failures. Extra discarded decoder pulls
  no longer advance the packet-arrival estimator's clock.
- Preserve framing limits and partial-write admission on proxied TCP/TLS and
  Darwin sockets, and tolerate reordered circuit carriers without changing
  relay limits or collapsing independent source connections.
- Keep audio and video RTCP feedback separate, retain sub-percent loss
  witnesses, and report current group playout revisions without counting
  repeated stats reads as fresh receiver observations.

- A first relay accepts a sender identity only when the originating device's
  live session has cryptographically proved that identity. Identity-addressed
  ratchet envelopes were otherwise rejected as a device-address mismatch before
  reaching their recipient. The sender-to-relay-to-recipient regression now
  covers ordinary sends, call-control fallback and fanout with cold/warm key
  caches. Unproved identities, another device's identity and unrelated claims
  remain rejected; relay scheduling and terminal authentication are unchanged.

- Relayed ratchet messages name the sender identity used during sealing,
  including the call-control fallback and per-device fanout. Previously a
  transport device address could differ from the identity in authenticated
  data, preventing a receiver with a cold key cache from decrypting the frame.
  Sender authentication, anonymous envelopes and relay scheduling are unchanged.

Applications must rebuild their FFI bindings and native media libraries from
the matching sources. Physical call latency spikes are still under
investigation; this release does not claim uninterrupted calls on every path.

## v0.11.39 — 2026-09-30

### Added

- A key-tree ratchet can recover an out-of-order message without exhausting a
  fixed skipped-key window. Deliveries name their source device so replies can
  return to the device that sent them.
- Peer lists can identify anonymity relays and IPC can address a device by a
  name known only to its sibling devices.

### Fixed

- Identity sends are sealed separately for each device. Relayed ratchet frames,
  certificates, anonymous streams, and fallback sends now resolve the correct
  identity and device, including after a device joins or an identity restarts.
- Mailbox relays serve deposits without IPC; unreachable peers no longer hold
  the send queue or cause repeated immediate redials. NAT failures and rejected
  attachments report their actual outcome.
- Sibling devices no longer overwrite each other's rendezvous slots, and
  topology changes republish the complete identity document.

The FFI ABI changed; applications must rebuild their veil bindings and native
libraries together.

## v0.11.38 — 2026-09-20

### Fixed

- **A contact is an identity, and seven places routed by the device.** A
  sovereign identity has one `node_id` and as many device keys as it has
  devices. Peers know the identity — that is what an invite, a certificate and
  a contact list all carry — while a session is registered under whichever
  device is connected. Seven places asked the registry for the device id and
  got nothing back, silently, because the caller had named an identity: peer
  admission accepted only the device, so a contact with a live session measured
  as not admitted; unicast sends resolved one peer id, so an identity with two
  devices reached neither; the ratchet opened sealed payloads under the device,
  so the sender it derived never matched the one that sealed them; and app
  endpoints bound their `app_id` under the device, so every `app_id` a peer
  derived from our published address named an endpoint that did not exist.
  Measured on a two-device stand as both ends of a p2p call sitting in
  `active tr=p2p` while every `XVSG` signalling frame was received, counted and
  dropped with `routed=false`.

  `FrameBroadcaster` gains `devices_of()` with an empty default and
  `send_to_peer_or_identity()`, which fans out to every device of an identity
  rather than resolving one. `IpcServer` keeps `node_id` as the DEVICE — local
  clients look their embedded services up by it — and gains `bind_node_id` for
  the address peers derive from. Both are logged side by side at `ipc.start`,
  so a wrong one shows up as a wrong address instead of as silence.

- **The build script for the macOS media engine resolved its own directory
  after `cd`-ing elsewhere**, so a relative invocation died with
  `cd: macos: No such file or directory` — a message about a missing directory
  when the fault was a stale relative path.

### Added

- **Opus is configured for a lossy link**: `stereo=0`, `useinbandfec=1`,
  `usedtx=1`. The format was built with no parameters at all, which takes
  WebRTC's defaults — FEC off, DTX off. Inband FEC is the one that matters:
  LBRR embeds a low-rate copy of the previous frame in each packet, so a lost
  packet is reconstructed rather than concealed, and it costs bitrate only in
  proportion to the loss the encoder is told about. Not a wire break: these are
  encoder-side choices inside a self-describing Opus bitstream, and nothing
  about what this build accepts has changed. `ptime` stays at 20 ms — a longer
  frame would cut the packet rate further and add its own latency.

- **The media ingress says why it dropped a cell.** `dispatch_inbound_auto`
  returned early without a word both when no channel was registered for the
  peer and when the seal failed to open, and `dispatch MISS` could not cover
  either: it lives inside `dispatch_inbound`, which is reached only once the
  key was found and the cell already opened. A key mismatch therefore left no
  counter, no log, and nothing to tell it apart from "the wire delivered
  nothing". Each drop now names its reason and prints what IS registered
  instead, throttled. The arrival counter alongside matters as much: "no
  mismatch was logged" reads as "the demux is fine" when it equally means
  "nothing ever reached the demux".

### Changed

- **Relicensed to `MIT OR Apache-2.0`**, all 57 crates, with both licence texts
  shipped so the choice means something. Every crate declared
  `AGPL-3.0-or-later` and nothing in the history says why: `deny.toml` has
  always demanded permissive licences of everything veil pulls in, and no crate
  here carries copyleft code.

- **The GPL dependency is gone.** `socks5-impl` is `GPL-3.0-or-later` and
  reached veil through the vendored `tun2proxy`, under the `packet-tunnel`
  feature. `src/socks5_proto.rs` replaces it with a clean-room codec written
  from RFC 1928 and RFC 1929 — handshake and username/password exchanges,
  `Request`/`Response`, the UDP header, `Address`, `UserKey` and the two stream
  traits the rest of the crate is written against — with 28 tests, each one an
  RFC clause the codec can get wrong. `deny.toml`'s exception list is now
  empty.

## v0.11.37 — 2026-09-17

### Fixed

- **The Windows half of `veilclient-ffi` compiles.** `rules_json` returned its
  tail as a `String` where the signature says `Result<String, String>` — a
  one-line type error in code that is `#[cfg(windows)]` in its entirety, so no
  gate, no test and no reviewer on macOS or Linux had ever handed it to a
  compiler. It shipped in v0.11.36 and failed 57 minutes into xVeil's release
  run, in the Windows bundle, which is the most expensive place to find it.

### Added

- **A Windows type-check in the hygiene job** (`scripts/check-windows-typecheck.sh`).
  `cargo check -p veilclient-ffi --target x86_64-pc-windows-gnu` with the
  feature set the Windows bundle actually builds. It reddens on exactly the
  error above, verified by putting it back. The local mirror of the job skips
  the toolchain install alongside it: a hygiene CHECK has no business needing
  root, so a step that does belongs to the runner.

## v0.11.36 — 2026-09-17

### Fixed

- **An anycast advertisement now says when its own owner published it.**
  Records for one service tag share a single DHT value and the store can only
  date the value, so any provider's refresh restarted the expiry clock for every
  record in it — including one belonging to a provider that departed and will
  never publish again. On a busy tag that provider was held alive indefinitely,
  which is the blackhole the per-record TTL was added to stop. A v4 record
  (magic "AF") carries a signed `issued_at`, and both the resolver and the STORE
  gate age such a record by that instead of by the blob. The timestamp is inside
  the signature and rides only a signed record: an unsigned one is
  peer-controlled, and a back-dated one would be an eviction of somebody else's
  live record. For the same reason the merge refuses a record that is an older
  publication of one it already holds (report9 V-06, report27 V03).

- **A control row can be judged by the key's window at the moment it arrived.**
  `veil_identity_document_authorizes` answers "is this key listed" and ignores
  the key's own validity window, so a device secret kept the authority its
  delegation granted long after the delegation lapsed.
  `veil_identity_document_authorized_at` verifies the DOCUMENT at now and the
  KEY's window at a given moment, which survives renewal. `at = 0` gives the
  listed-only answer, so a caller with nothing honest to pass is unchanged
  (report27 V02).

- The rest of report27's veil findings: an install is one transaction with its
  staging file owned; a one-sided pinned relay, a claim nobody released and a
  keepalive addressed by slot; an eviction that gives back its own claim and
  nobody else's; one cell delivered once and one endpoint with one spelling; a
  config unit outside ASCII that panicked the parser.

### Changed

- **A node publishes the timestamped anycast wire by default**
  (`anycast.publish_timestamps`). READING v4 is unconditional in this build;
  writing it is a deliberate flag day. A resolver that predates v4 does not
  recognise the magic, abandons the record walk at the first v4 entry, keeps
  nothing, and rewrites the key with only its own record — so while the network
  is mixed, a node on this build empties a service tag for every peer that is
  not, and once both sides republish the damage is mutual. The window closes as
  the fleet updates. Set the key to `false` on a node that must stay legible to
  peers on an older build.

## v0.11.35 — 2026-09-16

### Fixed

- **A client lost the seed whose id sorted below its own, and never got it
  back.** The rule that decides which side of a pair places the call —
  `ours < theirs` — needs two sides. At a public meeting point this node only
  READS, there is only one: whoever was found there holds no row for the finder
  and has never heard of it, so the dial this rule cancels can never be made by
  anybody else. `outbound_ignores_directional` has said exactly that about
  `PeerSource::Rendezvous` since 0.11.32, but the rendezvous pass itself went
  on applying the raw comparison — and that is the half that decides whether
  the row is created again at all after a session ends. The first meeting
  worked (an empty cache answers "we call"), so it looked like a network that
  had worked yesterday and lost a seed today.

  Measured on the production network: a phone held three of the four seeds and
  never the fourth, and the missing one was `1c3ec09b…`, the smallest of the
  four ids — the one the most clients sort after. A node that announces nothing
  now keeps every outbound, whatever the ids say; a node that announces is in
  the mutual case the tiebreak was written for and keeps it.

## v0.11.34 — 2026-09-16

*A node remembers where it has been, and a seed can choose when to be findable.*

A peer met at a meeting point used to live in memory and nowhere else —
`save_config` is called from an admin command and from tests, from nothing on
any discovery path — so every launch paid the whole discovery round again.
`global.remembered_peers` is a list of addresses and nothing else: no key, no
claim about who is there. They take the road a rendezvous address takes, dial
and let the handshake say who answered, which is why they are plain strings
rather than `[[bootstrap_peers]]` and why this costs no wire or ABI change.

`global.announce_schedule` decides WHEN a node offers itself, as opposed to
whether. `always`, a daily UTC window like `01:00-09:00` that may wrap
midnight, `every 2h for 20m`, or `derived:8h` — a window drawn from the node's
own id and today's date, needing no coordination and moving every night.

This matters most to a seed, because the production seed list ships empty: a
client learns a seed at a meeting point or not at all, so an address that is
not announced right now is unobtainable rather than merely quiet. Four seeds on
eight-hour shifts show an index-watcher one or two at a time, and not the same
one or two tomorrow.

Said plainly where it is defined: `derived` does not guarantee coverage — four
nodes can land in the same eight hours by chance. A window does, and a test
walks the four-seed schedule minute by minute to prove it. Nodes sharing a
schedule do not flip together either; the offset comes from the node id,
because a synchronised flip across several hosts is itself a signature.

Announcing is all this governs. A seed outside its window still accepts, still
relays, and still serves every node that already knows it.

## v0.11.33 — 2026-09-15

*A thousand hosts at the meeting point, and everyone rang the same door.*

A node that knows nobody asks a public index — Nostr relays, the Mainline DHT —
and calls whoever it finds there. WHICH of them it called had no answer: both
loops walked the index's own list from the top. A relay honours `limit` by
returning the NEWEST records, and the DHT walk towards a rotating infohash is
deterministic, so two clients that look in the same minute get near-identical
lists. At four announcing hosts that is invisible. At a thousand it means the
few that republished most recently carry everyone, and a position at the front
is bought with a cron job rather than earned.

The order is now the node's own: a fresh random point each pass, and each
candidate's place derived from it. The nearest is tried first and the walk
widens outward as dials fail, under the budget that was already there.

The point is drawn fresh and is never this node's identity, though Kademlia
invites exactly that. Peers-you-ring as a function of who-you-are is a
fingerprint that a relay operator or a DHT node could read off the dials, and
one that survives a new address, a restart and a fresh relay key.

Measured rather than assumed: the obvious XOR-distance version of this is
biased — candidates sit in a trie and a random point lands in Voronoi cells of
very different sizes — and the fairness test caught it at 650 and 1215 leads
out of 10000 where 1000 was expected. The key is hashed from the point and the
address together instead.

Also: rustls 0.23.45 for RUSTSEC-2026-0285, TLS 1.3 handshake messages accepted
across encryption level boundaries.

## v0.11.32 — 2026-09-14

*Whether a node could join at all was decided by how its name sorted.*

A client finds its first peer at a public meeting point, dials whoever it
finds, and proves who answered. Then the rule that decides which side of a
pair makes the lasting dial — ours sorts before theirs — cancelled the dial on
one side and waited for the other side to make it. A seed found that way holds
no row for the client that found it: this layer only READS the index, it
announces nothing there. The dial it waited for did not exist.

So a client whose node id sorted after every seed sat at zero sessions
forever, and one whose id fell between them reached only the seeds above it.
On the production network, with seeds at `3d3575c9`, `c6ace22e` and
`c92b85df`, that is roughly one identity in five that could not reach the
network at all — drawn fresh with every new identity, which is why it looked
like it used to work.

Measured, same config and same clean state, only the binary differing: an
identity minted to sort after all three went from 0 sessions to 3; a control
at `827ba8f2` went from 2 to 3.

`bootstrap_only` used to carry the exemption, and `dial_and_learn` clears that
flag the moment the handshake proves an identity — right for what the flag
otherwise means, fatal for this. The question now belongs to the row's SOURCE
and is answered exhaustively, so a source added later has to decide rather
than inherit; and the handshake and the reconnect loop, which used to answer
it apart, now share one answer.

Client-side only: a seed already accepts an inbound from a peer it has no
record of, which is why the two reachable seeds were reachable.

## v0.11.31 — 2026-09-13

*Four honest nodes made each other look like attackers.*

Found by rolling 0.11.30 onto the production seeds and reading their logs.
Within minutes every seed was refusing its neighbours' stores as
`Store: invalid NicknameRecord`, counting each refusal as a session violation,
and auto-banning — 5 seconds at first, 45 seconds twenty minutes later, the
duration escalating with the count.

ONE record caused it: a v1 `NicknameRecord` for a name claimed before v2
existed, left in every holder's store. 0.11.29 made the record name the
IDENTITY and refuses v1 rather than grandfathering it, which is right — and
the republish driver kept re-fanning that record to every peer anyway, because
its filter asked whether the TYPE is self-authenticating and never whether
THIS record would be accepted.

So a sender was posting what it would itself refuse, and taking the blame for
it. Any format change does this: the moment a type gains a version, every node
still holding an old record becomes, to its peers, a source of invalid stores.

The republish filter now applies the receiver's own rule before sending —
`nickname_store_decision`, the same call the STORE gate makes. A record this
node would refuse on arrival does not go out. `XS` already worked this way for
its own reason; nicknames now do, and the shape generalises to whatever gains
a version next.

Guarded by `a_record_this_node_would_refuse_is_not_republished`, with the
control that a valid record still goes out — otherwise the fix is just "stop
republishing nicknames".

Gate 18/18 and the four test commands green after the bump: 5762, 184, 86,
doctests.

## v0.11.30 — 2026-09-13

*An identity was a name the network could not use.*

A sovereign identity is meant to be the thing a contact knows you by: an
address that survives losing a phone, shared by every device you own. Three
strands of this release found that it was not one. Each was measured against
running nodes rather than read off the code, and in every case the reading had
been wrong about at least one step.

**A hybrid identity could hold exactly one device.** `delegate_device`,
`revoke_identity_device` and the renewal path each rebuilt the master key from
the 24 words — which reproduce the Ed25519 half and nothing else, so a hybrid
master (`ed25519 ‖ falcon512`, 929 bytes) never matched its own document and
every device operation was refused. One place now decides which master signs,
and it takes the master the document names. A device that let its delegation
lapse can renew itself with the one secret it already has, instead of taking
the identity down with it; a recovery certificate provisions a device under a
hybrid identity without the phrase; and the FFI can be asked when a delegation
runs out rather than discovering it at the refusal.

**Nothing was reachable at an identity address.** A rendezvous ad was
published under the DEVICE's transport key while every contact looks it up by
the identity — true since hybrid masters and certificate restore existed, and
invisible before them because the two values coincided. Delivery turned out to
be four steps, and an end-to-end scenario found three of them: the ad now goes
up at both addresses (the device id stays, so no sender loses reachability),
the identity document binds a device key to the address it answers for, the
recipient binding accepts either of a receiver's addresses, and a relay finds
the subscriber an introduce names — that last without a wire change, because
the handshake had already validated the peer's identity and nobody had asked
it. Store-and-forward mail was never affected: the deposit names the identity
and the fetch proves the asker, so the box was always filled and opened under
the same address.

**Anycast had never distributed anything.** `advertise` wrote to the local
store, the republish filter had no arm for its magic, and the receiving STORE
gate had none either — so a resolver on any other node got nothing, always,
while forty in-process tests passed because advertise and resolve shared one
store. The list is now replicated and MERGED on arrival rather than replaced,
which it has to be: one value belongs to every provider of a tag, and a plain
store would have them deleting each other on every republish. The record also
named the device rather than the identity, and index 0 was read as "the master
signed" when `create_identity` files a device subkey there — so the first
device of every real identity was refused. And `veil-cli anycast
advertise|resolve|withdraw` now exists: until this release nothing outside a
node could reach the capability at all, which is why none of the above was
noticed sooner.

Guarded: two simulation scenarios carry the cross-node anycast claims (an
advertisement reaching another node, and two providers of one tag that a third
node sees BOTH of); the authenticated-rendezvous scenario now sends to the
receiver's identity address and asserts it arrives; the admin-socket test runs
advertise → resolve → withdraw against a real node. Every one of them
break-checked.

Gate 18/18 and the four test commands green after the bump: 5761, 184, 86,
doctests.

## v0.11.29 — 2026-09-11

*A nickname belonged to a device, so no real identity could hold one.*

The design says a nickname is owned by the sovereign identity "so a name
survives device changes". The code bound it to a device key instead, and the
gap was not a corner case. `create_identity` mints the per-device subkey from
`OsRng` and has the master certify it — for every algorithm, on the FIRST
device, before any second device exists. `is_standalone()` is therefore false
for every identity made through the master ceremony, and the claim refused all
of them: on every device, including the only one. A hybrid master could not
even be expressed, its public key being 929 bytes where the owner field held
32.

The record now names the IDENTITY. `owner_pubkey` is the master key,
`owner_node_id` is BLAKE3 of it — the address contacts already use — and the
signature is in that key's own algorithm, so a hybrid identity signs with its
hybrid master. Record version 2; v1 is refused rather than grandfathered,
because a v1 record names a DEVICE and honouring one would let it contest an
identity-owned name by weight forever. For the single case that could have
published a valid v1 record — a standalone identity, master == device — the
owner id is unchanged, so mined seeds keep their full weight and re-claiming
costs one signature rather than a re-mine.

The master secret never reaches the node. `nickname_claim` takes a public key
and a closure; the FFI passes an open sovereign signer handle and asks it for
one signature; the host opens its encrypted credential for that moment and
closes it again. A caller whose key lives behind a handle — one day a hardware
token — satisfies the same interface without materialising bytes.

Mining moves to the identity id too (`veil_nickname_owner_node_id`). The
proof-of-work is bound to the owner (`blake3(name ‖ owner ‖ seed)`), so mining
under the device id proved nothing for the record that would be published: on
any identity whose master lives elsewhere the work was lost before the refusal
was even reached.

Guarded: a hybrid identity owns a name end to end; a device subkey is refused
by the binding; a v1 record is refused at parse; the ceremony identity is
shown to be non-standalone — the premise that made this unreachable; and the
claim is structurally barred from taking its owner from `local_node_id`.
Break-checked three ways: binding only the ed half reddens the hybrid test,
dropping the binding reddens the device test, and restoring `local_node_id` as
the owner reddens the structural guard.

## v0.11.28 — 2026-09-10

*A path's permissions now come from the object, not from its name.*

**The Windows launch guard read permissions by NAME**, through PowerShell
`Get-Acl`, and the code saying so also said what it was: the part of the fix
that could be written without a Windows host to verify on. Reading by name is
wrong twice — the name is resolved once to read the permissions and again to
use the file, and a name can cross a junction whose target's permissions say
nothing about who can repoint it.

`veil_path_security_facts` opens the path once and answers from that one
handle: `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT` so a link is seen
rather than followed, `GetFinalPathNameByHandleW` so a link ABOVE the leaf
shows up as a path that does not match the one asked about, and
`GetSecurityInfo` — the handle-based call, not its named twin, which would
look the name up again.

Measured on a Windows 11 ARM64 host rather than reasoned about: real ACLs on
`C:\Windows` and `C:\Program Files`, a user-writable directory reported as
such, a `mklink /J` junction refused with its reason, and a path THROUGH that
junction answered with `finalPath=\\?\C:\Windows\System32` — the fact
PowerShell could never report. The crate itself does not build on that host
(its BoringSSL dependency fails under CMake for the target), so the same Win32
code ran there in a standalone harness.

**Five more families leave the FFI surface.** `veilclient-ffi/src/lib.rs`
9 758 → 6 544: the mailbox, the nicknames, the media entry points with the
plane they drive, the anonymous stream, and the onion services. Each was
chosen by what the C names say rather than by the banners in the file — the
third cut found eight anonymous-stream calls sitting in two runs with three
hundred lines of media queue internals wedged between them.

**Sending and NAT traversal leave the services facade.**
`runtime/node_services.rs` 6 066 → 3 216, into `sending.rs` and
`nat_punch.rs`, each a family where the ORDER or the CHOICE is the content: a
descent through fallbacks that each give away more than the last, and five
roads out of the node that share one failure — every one resolves something
first, and every one can find an answer still signed and no longer true.

**A doc promised a limit that does not exist.** `SECURITY.md` said the mailbox
rejects when full with no eviction and a global 100K cap. There is no such
cap, and it evicts oldest-first at 10 GiB. Corrected in both languages with
the numbers the code actually has.

## v0.11.27 — 2026-09-09

*Four modules nobody could hold in their head, and the things that came out
from under them.*

**The three biggest files in the crate are half what they were.**
`runtime/service_tasks.rs` 10 647 → 2 868, `runtime/mod.rs` 12 257 → 4 702,
`veilclient-ffi/src/lib.rs` 14 209 → 9 758. Twelve new modules, each a bounded
lifecycle rather than a line range: discovery, push, the IPC bridges, NAT
traversal, key rotation, bootstrap, the IPC server, `NodeServices`, the
rendezvous resolver, the boot sequence, and three FFI families. Every move was
checked line by line against the original — no line lost, nothing changed but
the visibility the callers that stayed behind required.

**The FFI split changes the ABI contract hash**, c7997d50… → d7b09ba6…. The
generated header is reordered and nothing else: it holds the same multiset of
lines before and after (4 185 = 4 185, none unique to either side), and the
Dart bindings differ in exactly one line. The hash is the pairing between a
library and the bindings that ship with it, not a wire format; an installed
build carries its own pair and is unaffected. Declared `pub mod` deliberately:
cbindgen skips `pub` items it finds in a private module, and the first attempt
dropped the `VEIL_JOIN_*` constants from the header without a word.

**Five tests where there were none.** The three IPC bridges — the whole surface
an app on this machine uses for offline mail and the outbox — had no test at
all, and every security property they have was written in a comment and checked
by nobody: that a push envelope lands only on the row matching BOTH the
rendezvous node id and the auth cookie, that the wake-HMAC setter does not write
the push field, that a wrong fetch cookie reads as an empty mailbox and takes
nothing, that a wrong ack cookie removes nothing, and that a node with no cookie
registry authorises nobody.

**Two gates were reading the wrong thing.** `check-mutex-poison-policy.sh`
decided what counted as test code by FILE NAME, so a test file moved unchanged
became a production violation; it now reads the declaration — a module the
compiler only builds under `cfg(test)` is test code wherever it sits — and
resolves a child of `foo.rs` in `foo/`, which the first version of that rule did
not. And a source guard in `runtime/mod.rs` searched a whole file for a function
name, found the literal inside its own `assert!`, and went on passing against
its own text; both guards there now anchor on the indentation a definition is
written with and ignore commented-out lines.

**A doc comment was on the wrong function.** `rotate_and_announce` carried a
paragraph describing `spawn_ticket_key_rotation_task` — orphaned long before
this work and invisible while both lived in the same ten thousand lines.

No behaviour changed. 5724 workspace tests, 175 FFI, 86 IPC, doctests, hygiene
18/18 — all green, and unchanged in count from the release before.

## v0.11.26 — 2026-09-09

*Findings from report24, and the guards that would have caught them.*

**A record could be written to a slot its own content does not name.** Five
types reach the DHT store gate decoded but not signature-verified — ML-KEM
certificate, identity document, instance registry, relay key, name claim — and
the gate waved them through, on the argument that their fields are
attacker-chosen so a derived key proves nothing, and the resolver re-verifies
on read anyway. That answers whether a forged record is BELIEVED. This gate
decides where one may be WRITTEN, and a write evicts: the store removes the
incumbent before inserting, comparing neither type nor owner nor signature. So
a peer's own valid certificate, stored under a victim's AppEndpoint key, took
that endpoint out of the store — and refusing to read a certificate as an
endpoint does not put the endpoint back. Each of the five is bound to the key
its content derives, which an attacker cannot aim: the key is a hash of the
fields (V4-STORE-01).

**A probe reply erased the penalty on an unverified route.** An announcement
about a third node is a claim — the signature proves the neighbour said it, not
that the path exists — so it carries a floor that keeps it under a route we
confirmed ourselves. A route reply from that same neighbour then rescored the
entry from hop count and reachability alone, and the floor was gone, on the
evidence that the NEIGHBOUR answered: never the thing in doubt. Broken
deliberately in a test, the claimant takes the destination away from the
confirmed route. The cache keeps the fixed half of the cost apart from the
dynamic half now, and a snapshot carries it, so a restart does not drop it
either (V4-ROUTE-01).

**Two concurrent updates could lower the anti-rollback floor.** The older apply
reads the floor, is overtaken by a newer release that installs and commits, and
then writes its own smaller timestamp over the top — re-admitting the release
it just recorded as superseded, with every signature still valid. The state
write is a commit now: it re-reads and refuses to move the floor down. The
apply also re-reads the floor after staging and before anything destructive,
which narrows the binary-ordering window to the rename itself (UPDATE-P4-M2).

**Discovery kept publishing the port it saw at startup.** All three publishers
— mainline, Nostr and the LAN announcer — composed what they say about this
node once, before their loop, and repeated it for the life of the process. A
listener that rotates takes a new port and the old one closes when its grace
ends, so a stranger who found this node at a meeting point could not reach it.
Each asks per pass now, and the LAN announcement is replaceable so its payload
follows (RUNTIME-3).

**A LAN neighbour could end up admitted with no connector at all.** Reclaiming
a stale candidate aborts its reconnect task, and an abort is scheduled rather
than immediate: the task's guard gives its per-node-id claim back at some later
poll. The announce that triggered the reclaim is admitted in the same turn,
finds the claim still held, wakes a task that is already dying, and spawns
nothing — after which every later announce is dropped as already seen. The
eviction gives the claim back synchronously, and a connector's guard gives back
only the claim it made (RUNTIME-2).

**The first peer a node reached was never written down.** The persist decision
is an insert's return value, and an insert added earlier on the same path — for
that very symptom — consumed the answer, so the discovered-peer file was never
written and every cold start walked the rendezvous again (RUNTIME-1).

**A received keyframe sized libvpx's buffers before anything of ours ran.**
Both video paths bounded a frame where it ARRIVES, and libvpx allocates before
either: it reads the keyframe's own 14-bit dimensions and sizes four YV12
reference buffers from them, about 1.5 GiB of requests at the codec's ceiling,
in builds compiled `-fno-exceptions` where a refused allocation aborts. The
geometry is read from the frame before a decoder is given it — in the
video-note player, and through a bounded decoder wrapper for calls (MEDIA-3).

Four low findings ride along: an unreachable refusal arm that now has a test
and an honest contract, a test named for a fixture it did not build, two
identical short-id formatters merged into one call, and a dead-code allow
narrowed to the builds where it is true.

## v0.11.25 — 2026-09-08

*0.11.24 did not build for a 32-bit phone.* `st_mode` was compared with
`S_IFMT` directly: both are `u16` on macOS, both are `u32` on Linux, and on
`armv7-linux-androideabi` the field is `u32` while the constants are `u16`.
Every gate before that tag was green because not one of them ever asked that
target a question — the mobile matrix runs on the tag, which is to say after
the release exists. Both sides now widen through `Into` rather than `as`, so a
widening cannot quietly become a truncation, and the matrix's 32-bit leg runs
on every push to `main`: this class now fails on a branch instead of in a
release.

*A positional read on such a phone could have returned the wrong bytes.*
`offset as off_t` wraps in silence where `off_t` is 32 bits — an offset of
4 GiB + 5 becomes 5, and the caller is handed a SUCCESSFUL read of a different
part of the file. Linux and Android now use `pread64`/`pwrite64`, whose offset
is 64-bit whatever the word size is; everywhere else the conversion is checked
and refuses an offset it cannot express. The test asserts that refusal by its
words, because a wrapping cast fails the same call too — with the system's
EINVAL, while leaving the wrap in place on the one platform where it happens.

## v0.11.24 — 2026-09-08

*A file can now be opened, and created, beneath a granted root without its name
being looked up twice.* `veil_fs_open_beneath` and `veil_fs_create_beneath`
walk to the parent one component at a time — each step opened relative to the
descriptor before it, and refusing to follow a link rather than traversing one
— and then read or write through that descriptor alone. A caller that checked a
path and then acted on the name was trusting that nothing moved in between;
these entry points remove the second lookup, so a component swapped after the
check cannot redirect the read or the write. A refusal is told apart from an
inability: `ENOTDIR` on macOS and `ELOOP` on Linux mean the same thing here, so
the classification asks `fstatat` what the component is instead of reading the
error text.

*The same walk exists on Windows.* Win32 has no `openat`, but `NtCreateFile`
resolves a name against a directory handle, and `OBJ_DONT_REPARSE` refuses a
junction or a symlink where `O_NOFOLLOW` would. Its tests ran on a Windows
machine rather than under cross-compilation: six of them, the junction case
carrying a control that proves an ordinary read does walk through what the
guarded one refuses. Windows also declines to rename a directory that holds an
open file, so the swap the POSIX test performs cannot even be staged there —
that test asserts both halves, since either alone would be satisfied by a
descriptor that had already died.

## v0.11.23 — 2026-09-08

*The documented way to sign a config had been failing since it changed.*
`OPERATIONS.md` told an operator to sign with the active `[identity]` keypair
and printed a command with no `--signer-key` — a flag that became required when
signing moved to an offline key. Both language pages now mint the key first and
say why the config's own identity may not be used: a signature made with a key
stored inside the signed file attests only that the file agrees with itself.

*Every tool CI installs is pinned.* `cargo install cargo-ndk` took whatever
crates.io served at the moment the job ran, so two runs of the same commit
could build the mobile artifacts with different tooling — somebody else's code
deciding what a release is made of, changing without a commit here to point at.
`scripts/check-workflow-pins.sh` is a step in the hygiene job, not a script
beside it: this repository derives its local gate FROM that job, so a check
that is not a step is a check nobody runs.

## v0.11.22 — 2026-09-06

*A bootstrap dial that could not ask for contacts said nothing at all.* A peer
found at a rendezvous is dialled for one reason — to be asked for contacts, and
then broken. The ask waits for the session outbox to register, so a session
that ends first takes the ask with it, and the task then returned in silence.
Measured on a fresh identity with nothing configured: three seeds dialled,
three `peer.connect.success`, three sessions opened and closed inside the same
millisecond, and not one `bootstrap.find_node_done`. The node reported itself
connected with zero peers for the rest of the process, which reads exactly like
having no network at all. It now logs `bootstrap.find_node_skipped` and returns
there rather than asking on a dead session — an ask that could not happen used
to be reported as a peer that answered with nothing.

*A session said that it ended, never how long it lived.* `session.close` is
written by our own teardown after the runner returns, so a far end that hung up
and an orderly local wind-down produce the same line. `session.ended` now
carries `lived_ms` and whether the peer was bootstrap-only: for a bootstrap
dial that is the whole diagnosis, since a millisecond means it taught us
nothing.

*An overwritten cold copy stayed on the byte books forever.* Demoting a hot
entry over an existing cold one counted the new bytes without discounting the
copy it replaced, so the store's total drifted upward for the life of the
process and evicted against a number that was never true.

*A rendezvous ad encoder could emit what its own decoder refuses.* The KEM key
size was checked when reading and not when writing, so an oversized key was
encoded happily and rejected at the far end.

*Any process of that user could stop an elevated VPN tunnel.* The helper took
its stop signal from a file any process could create. It travels on a control
pipe that names the asking process, the status moved out of reach, and the
request is bound to the launch that was approved.

## v0.11.21 — 2026-09-05

**Findings from the audit backlog, most of them checked on a real Windows
machine rather than reasoned about.**

*The elevated VPN helper applied whatever request.json said at read time.* The
request is staged in the user's own `%TEMP%` — the host is unelevated when it
writes it, so it has to be — and the helper read it back after UAC returned,
checking only that it was a regular file of sane size in the right directory.
Nothing bound the CONTENTS. A process of the same user could rewrite it while
the person was looking at the prompt and have administrator-level routes, DNS
and a SOCKS endpoint applied from a file nobody approved. The host now passes
the SHA-256 of the bytes it wrote on the elevated command line, which is fixed
when the approved process is created, and the helper refuses anything else.

*And the helper's own status could be written by any process of that user.*
It was published beside the request, in the same user-writable directory, so a
forged `running` for a tunnel that never came up — or a forged `error` that
tears down a working one — cost nothing. The token in the file was never a
defence: it is in the request the same user can read. Status now goes under
`%ProgramData%` in a directory this process creates with a protected DACL:
Administrators and SYSTEM write, Users read.

*A camera pulled mid-call could never be started again.* Starting the camera
answered OK on the existence of the capturer object, and the capturer outlives
its camera — the capture loop ends on its own when the device goes away. Every
retry after an unplug reported success and no frame ever came for the rest of
the call. Measured on the stand: pulling the camera returns
`MF_E_VIDEO_RECORDING_DEVICE_INVALIDATED` from the pending read in 292 ms.

*A decoded frame's size was the sender's to choose.* Both media containers
bound what their header declares; nothing bound what the DECODER reports, and
libvpx takes that from the VP8 keyframe — which on a receive path belongs to
whoever sent it. Three sinks sized a buffer from it, up to a gigabyte from a
few crafted bytes, in builds where a refused allocation is an abort.

*The Windows CI steps mined a real 24-bit proof of work against a 300s
timeout* and lost the race on a shared runner — a consequence of pointing them
at the crate that actually holds their tests.

## v0.11.20 — 2026-09-05

**A phone dialled every seed it found with its own listener's transport.**

A meeting point carries an address and no scheme — the DHT has nowhere to put
one, and a relay record belongs to a stranger, so its scheme is not ours to
take. The node supplies it, and the first source it consulted was what this
node ADVERTISES about itself, ahead of everything else including a transport
the operator had named.

A listener says what this node ACCEPTS. The dial needs what the other end
SERVES, and on a client those are chosen by different people: the app gives
every phone `quic://0.0.0.0:9000` for its own inbound while every seed serves
obfs4-tcp on 5556. So a phone found all three seeds and could reach none of
them — measured on a device, and reproduced exactly on a desktop by adding one
QUIC listener to a config that had just joined in under a second:

```text
nostr.looked          wss://nos.lol: 3 record(s) at the rendezvous
peer.connect.attempt  peer_id=0x92000000 transport=quic://…:5556
peer.connect.failure  error=connection timed out after 10s
```

on a loop, forever. A node that advertised NOTHING fell through to obfs4-tcp
and joined immediately, so having a listener was strictly worse than having
none — which is why no desktop stand ever saw this.

What the node listens on is no longer consulted: the operator's own peer
answers first, obfs4-tcp otherwise. Verified end to end with the phone's exact
shape — `role = "leaf"`, a QUIC listener, no peers — which now meets all three
seeds and holds three sessions.

**And on Android the node's own log went nowhere.**

`logs = "stderr"` is the default; Android has no console and nothing captures
that fd, so every line the node wrote about itself was discarded on the one
platform where the question is hardest to answer. Debugging a phone meant
counting sockets. `stderr` now resolves to logcat there, under the tag the FFI
already registers.

## v0.11.19 — 2026-09-04

**A discovered peer was never written down, so every cold start walked the
rendezvous again from nothing.**

`persist_discovered_peers` keeps a peer only if it is in `NodeState::handshaked`
— persist what we actually reached, so an unproven peer-exchange entry does not
seed the next boot with dial targets nobody can reach. Nothing in production
ever put anything in that set. The only insert was the snapshot RESTORE path,
which re-adds ids that were already in a snapshot; the only other writers were a
`retain` and a `remove`. On a fresh install the set started empty and stayed
empty, so no peer learned at a meeting point, by exchange, or by any other route
was ever written to disk.

The identity-mismatch path has always removed from that set, with a comment
explaining why. A set with only takers is what that leaves. The verified
handshake now records the id it proved; the snapshot's own filters still decide
which of those are ours to keep.

**An evicted LAN candidate left its row, its contact and its task behind.**

Reclaiming the slot of an announced neighbour that never connected deleted the
local bookkeeping and nothing else. The next eight announces reused the same
fixed slots, so an attacker on the broadcast domain added up to eight more rows,
contacts and reconnect tasks every five minutes, without bound, for the life of
the process. A candidate now owns what its admission created and eviction takes
all of it — the row only while it is still that candidate's, because a `PeerId`
is a local slot that outlives its occupant.

LAN peers also get a `PeerSource` of their own instead of borrowing `Bootstrap`.
As the operator's list they were not ours to retire, so an identity mismatch
could not drop a LAN row at all. `identity_mismatch_drops_record` is exhaustive
now rather than a negative match: a list of who may NOT delete hands the right to
every source added later, silently.

**The media singletons registered an exit destructor against a live thread.**

`AdmHostThread` and `MfPlatform` each start a thread with `.detach()` and park it
in `task_cv_.wait` holding the object's own mutex, and both carried a comment
saying the object is never destroyed. That was true of the thread and false of
the object: a function-local static with non-trivially destructible members has
its destructor registered for process exit. The heap form registers nothing,
which is the lifetime both comments always claimed.

## v0.11.18 — 2026-09-03

**The Windows CI job's two test steps were running zero tests.**

Both filtered by a module path inside `veilcore` — a crate that holds neither
set. `cargo test` with a filter that matches nothing exits 0 and prints
`test result: ok. 0 passed`, which to a workflow is a pass. So the step whose
own comment says the `admin_tcp` tests are `#[ignore]`-marked "because their
parallel flakiness on Linux hides real Windows regressions; running them
explicitly here is their reason to exist" had never run one.

Measured on a Windows machine rather than argued: as written, 0 of 107
selected; against `veil-node-runtime`, where they live, 3 of 535 for the admin
tests and 7 of 531 for the token-file helpers. All ten pass.

Both steps now name the right crate, and both fail when they select nothing. A
filter is a name, and a name goes stale in silence; the exit code cannot tell
you that, so the count is what is checked.

**And playout says whether it started.**

`start_playout` returned `void` and only logged, while `start_capture` beside
it returned a bool both callers acted on. A call whose playout refused — no
output device, a driver that would not initialise, an ADM that was never
created — therefore reported success and set `audio_running`, so the interface
showed a live call while the person heard nothing, and a second start was a
no-op because running was already true (report19 V19-M3). It returns a bool
now, and both the direct and group paths report a refused playout exactly as
they already reported a refused capture.

## v0.11.17 — 2026-09-03

**A test behind an opt-in feature stopped compiling, and nothing local said
so.**

0.11.12 changed what the peer key cache holds — the key now carries the window
its owner signed — and one insert was missed: a test in `veil-ipc` that lives
behind `veilcore-internals-test`. The workspace passes resolve every crate to
its DEFAULT features, so that file is not merely untested there, it is never
handed to the compiler at all. The gate was 16/16, the workspace suite was
5673 green, and `main` went red on the step that builds it.

The insert is fixed. The reason it was missed is worth more than the fix, so
the hint the gate prints at the end now lists the WHOLE test job — four
commands, not one — and says why the workspace pass cannot see the other
three: the two single-crate feature runs, and the doctest pass that nextest
does not run at all.

## v0.11.16 — 2026-09-03

**A node now bounds its own fan-out, not just each sender's.**

Forwarding a `RouteRequest` costs a send to every session this node holds. The
gate in front of that was keyed by the peer the frame arrived from, which
bounds each sender and says nothing about the node: with enough peers each
staying comfortably inside their own allowance, the traffic this node emits
grows with the number of peers (report5b R5b-C-01). Nothing on the forward path
knows who the requester is — a relay never learns that — so the only thing left
to bound is our own output, and now it is: one pot, not keyed at all, spent
only on frames relayed for somebody else.

A refusal drops the frame rather than charging the peer that handed it over.
That peer is a courier and is not the reason the pot is empty; its own rate is
already answered for by the per-peer gate above.

Carried across a config reload rather than rebuilt, like every bucket beside
it: rebuilding refills, and a reload must not hand a flooder a fresh pot.

## v0.11.15 — 2026-09-03

**A snapshot is built on a blocking thread, not on the executor.**

The persistence loops hand their writes to `spawn_blocking`, but each one
BUILT its snapshot first, on the async task. One of them snapshots the DHT
value store: it clones every value while holding that store's lock, and the
store is capped at 400 MB by default. So every two minutes a node with a full
store stopped every other task on that worker for as long as the clone took
(report6 V6-H6b). Both halves now run on the blocking thread, through one
call the tick arm and the shutdown arm share, so they cannot drift apart again
— which is how the build ended up outside the blocking call in the first
place.

Said plainly: this moves the cost off the executor. It does not make the clone
cheaper, and the DHT's own lock is still held while it runs, so DHT work still
waits on it. What stops waiting is everything else.

Reachable only where `values_persist_path` is set without `cold_store_path` —
the docker image and `install-bootstrap.sh` both do that. Checked against the
three production seeds: none of them enables it, so none was affected.

## v0.11.14 — 2026-09-03

**A gossiped contact cannot move where we dial a peer we were told about
another way.**

The peer table is keyed by a local slot number, so "do we already know this
node" is answered by searching it for the node id — and that search returned
whichever row held the id, whoever had written it. The gossip loop then
overwrote that row: source, address and all. A peer on our walk path could
therefore rewrite the address of a peer from `[[peers]]`, mark it as
PEX-learned, and have the rewrite persisted to disk for the next restart
(report12 V-M1). A rumour carries an address nobody signed for; a configured
row is the operator's word.

The question now has three answers instead of two — refresh the row PEX minted
itself, leave alone the row somebody else owns, or mint a new one — and the
gossip loop skips the contact entirely in the middle case. There is nothing to
learn there: we already know how to reach that node.

The rule is walked over every peer source rather than written as a list of the
ones to refuse, so a source added later is pinned by default instead of
silently becoming overwritable. And because the call site is inside the gossip
task, where no unit test reaches, a structural guard checks that the loop
SKIPS a pinned row rather than folding it into "no row here" — which would
mint a second slot and dial the rumour regardless, with every other test still
green.

## v0.11.13 — 2026-09-03

**Two ways a stranger could aim this node's routing.**

*A courier is no longer charged for what it carried.* A `PowChallenge` and a
`PowResponse` are relayed frames: the acceptor signs the one, the requester
solves the other, and somebody else hands it over. Every fault the two
handlers could find — a signature that does not verify, a signature from a key
we have never held, a difficulty past the cap, a solution that does not check
out, a nonce nothing is waiting for, too many arriving at once — was recorded
as a violation against whoever delivered the frame, and five violations ban a
peer. So a stranger could choose which of our neighbours we would cut
ourselves off from: name the victim as the requester in an unsigned
`RouteRequest`, and the challenges come back through the victim's own relay
until the victim bans it (report5b R5b-V-04). Those are dropped and logged
now. A frame that does not decode is still a violation — the courier parsed it
before forwarding it, so that one is its own.

*A one-hop claim no longer beats a route we confirmed.* An announcement says
how far away the origin is, and the score used to be floored only above one
hop, on the reading that "one hop" means the peer is genuinely attached to the
origin. Nothing checks that. Any peer with a session could name any node,
score better than a signed `RouteResponse`, and pull that node's traffic
through itself — not to read it, since the payload is sealed end to end, but to
learn who talks to whom and to drop it (report5b R5b-V-02). Every announcement
about somebody else is now floored, at any hop count.

The floor is ADDED rather than clamped to, so honest relays still rank against
each other by distance. Clamping would have made a two-hop relay look exactly
as good as a one-hop one, and the old code already had that flaw above one
hop; widening the clamp would have spread it to every announcement instead of
fixing it.

## v0.11.12 — 2026-09-02

**A certificate stops being sealed to when its owner says it does.**

Two clocks decide whether a peer's key may still be used: how long ago this
node verified the row, and the window the OWNER signed on it. The second was
consulted on two of the four cache branches — and not on the two the ordinary
send path actually takes. Whenever a live session names which device of a
recipient's family a message is for, the send prefers the per-device caches,
and those tested the local read age alone. So a message went out sealed to a
certificate whose owner had stopped standing behind it, by up to a full cache
lifetime, to a key a retired device may still hold (report20 V18-M12).

Both per-device branches now ask both clocks, on the synchronous path and the
asynchronous one alike. The raw encapsulation-key cache carries the signed
window with the key rather than the key alone, so a read past it is a miss and
a miss walks the directory for a current certificate; keys learned from a route
answer, an ATTACH or a session rekey carry no such window and say so, instead
of passing for keys nobody put an end date on. The maintenance sweep drops them
on either clock.

**And the seal itself refuses.** Every one of those caches has its own idea of
freshness, and one of them was wrong for months while a unit test on the helper
they were meant to call stayed green. The refusal now sits where every caller
passes: before the lock, before anything is derived or written, so the
conversation is untouched and a send under a renewed certificate finds the
state it left. The boundary is the second the owner signed for, inclusive — a
check one second early would drop live traffic at every rotation — and each
half was broken in turn and the tests went red for each.

## v0.11.11 — 2026-09-02

**A rendezvous registration has an identity of its own.**

The cookie is derived per (identity, period, slot), so a service withdrawn and
registered again inside one period comes back with the SAME cookie — and
everything that told registrations apart by cookie took the new one for the
old (report20 V18-M5). Each hosted service now carries a registration number,
minted once and kept across rebuilds. What that changes:

*The deferred publish asks by number, and writes its row under the same lock
as the question.* It waited for the circuit ACK, asked "is a service with this
cookie still here?", let go of the lock, then wrote the publisher row. A
withdraw fitting between the two left a row behind that every tick re-signed,
for a service that was gone; and a successor with the same cookie satisfied
the old waiter, which then wrote a row for the OLD relay — an ad a sender
could resolve straight into `cookie_unknown`. The row now goes in with the
services lock held, so a withdraw waits and then removes what it finds. The
blinded descriptor's DHT write stays outside the lock: a withdraw landing
there leaves a descriptor to age out, which is what a withdraw after any
publish leaves, and all a DHT without delete can offer.

*A rebuild takes the publisher row along.* A path re-selection or a period
boundary re-keys the entry's `(relay, cookie)`; the row stayed under the old
pair, where a withdraw could no longer find it. It is re-keyed in the same
step as the entry, and an entry a re-registration displaces takes its row
with it too.

*Nothing is looked up by cookie any more.* The circuit registration hands back
its own number and confirm flag, so the "entry already evicted — publish
anyway" arm, which published for a service that was not there, is gone.

The lock order is one and the same everywhere — services, then publishers —
and no path takes the two the other way round. The fix was broken four ways
(the lock let go before the row, any registration satisfying the question,
the rebuild leaving the row behind, the withdraw unlocking before removing
rows) and the tests went red for each. This closes what the 0.11.10 note said
it had only narrowed.

## v0.11.10 — 2026-09-02

**A publisher slot goes to an entry that can become an ad.**

The slots are bounded and the publish tick signs what is in them, so an entry
the signer refuses — a validity window of zero or past the cap, an envelope or
a relay key over its limit, an algorithm named with no key behind it — took a
slot a working publisher could have had. Silently: the refusal landed later, on
a tick, in a log line nobody reads, while the registration itself had answered
"registered". The bounds are checked before anything is taken, and they are the
signer's own constants rather than numbers copied beside them.

*A withdraw no longer lets go between deciding and removing.* The rendezvous
cookie is derived per (identity, period), not minted per registration, so a
withdraw and a re-registration inside one period produce the same
`(relay, cookie)`. Releasing the service lock before clearing the publisher
rows left a window where a re-registration could put its service entry back and
the withdraw would then delete the publisher row it had just made — a service
registered and never advertised.

**Said plainly: that narrows the window, it does not close it.** The publisher
row is written by a deferred closure that runs when the circuit's `confirmed`
flag flips, and that closure takes only the publisher lock. A registration
whose confirm lands inside the withdraw can still leave a row behind. Closing
it means giving a registration an identity of its own — the cookie is not one,
which is the whole of report20 V18-M5 — and settling a lock order across the
three registries that each hold part of a registration. That is a design
decision, not an edit, and it is not in this release.

## v0.11.9 — 2026-09-02

**Two ways the tunnel's C boundary could be told a lie.**

*Unregistering a callback waits for the call already inside it.* The call runs
with the registry lock released — it has to, or a callback that logs takes the
lock its own caller is holding — and that left a window: the host unregisters,
frees the `ctx` it passed, and a thread already past the copy hands that freed
pointer straight back to it. The setter returning is what tells a host its
`ctx` is free, and it used to return while a call still held one. Both
registries, the log callback and the traffic callback, now wait — skipping the
calling thread, so a callback that installs another still does not wait for
itself.

*A finished run gives back its own slot, not whatever is in it.* The teardown
at the end of a tunnel run cleared the run token unconditionally, and there is
a window where what it holds belongs to somebody else: the run finishes, a stop
takes and cancels its token, a NEW run starts and installs the next one — and
the first run's teardown, resuming, removes it. The second tunnel then runs
with nothing able to stop it, and `tun2proxy_stop` answers -1 for the rest of
the process. The slot carries a generation now, and a run releases only its
own.

## v0.11.8 — 2026-09-02

**A traffic report never goes backwards.**

The running totals and the timestamp of the last report were separate mutexes,
taken one after the other. Two threads updating at once each copied their own
totals, then each read the timestamp and each decided to report — so the one
holding the SMALLER total could reach the callback second, and a consumer
watching a monotonic counter saw it go down. Anything computing a delta from it
got a negative one. The same check-then-act also let both of them report inside
a single interval.

One critical section decides everything now: the delta lands, and if the
interval has passed the slot is CLAIMED — the timestamp moves under the same
lock that read the totals, so a thread arriving behind adds its bytes and is
told to stay quiet. The lock is released before the callback runs, which is the
other half of this function's history: foreign code may reach back in, and
holding anything across it is a deadlock.

What that leaves, said plainly rather than papered over: two claims an interval
apart could still reach the callback out of order if the scheduler parks the
first between claiming and calling. Closing that means serialising the calls
themselves, which is the thing the deadlock fix forbids.

One finding from the same registry was checked and NOT taken. Wrapping a
generated keypair's base64 secret in `Zeroizing` MOVES the residue rather than
removing it: `Zeroizing` cannot be moved out of, so every consumer that needs
an owned `String` clones — minting a fresh unwiped copy where today it receives
the original by move. A `Drop` impl is worse, forbidding the moves outright so
that all twelve sites answer with the same clone. The shape that actually
removes it is the raw-bytes keypair this crate already has for exactly that
reason; the reasoning is now written beside it.

## v0.11.7 — 2026-09-02

**A conversation's exported state never outgrows the buffer it is written
into.**

`export_state` reserved `1_300 + skipped * 68` and then wrote the session into
it. Measured, an established session in either direction is **1 338 bytes** —
the number this function's own documentation gives — so the buffer grew
mid-write on every established conversation, not in some corner. A `Vec` that
grows COPIES what it already holds into a new allocation and abandons the old
one; by that point the old one holds the DH secret, the root key and both
chain keys. `Zeroizing` wraps the buffer that comes back. It never wraps the
one left behind.

The size is computed exactly now, so growth is unreachable rather than
unlikely, and an assertion keeps the arithmetic honest as fields are added.
The guard asserts capacity equals length — the property that says no growth
happened — and states, from a measurement rather than an argument, that the
old reservation really was short.

Two findings from the same registry were checked and NOT taken, because both
are already closed: the rendezvous encoders validate every length against the
caps their own decoder applies and return typed errors — there is no
debug-only check and no panicking path — and the provisioning script stages
its deployment PSK in a `0700 root:root` directory, splitting a `1770` corner
for the service account, with the reasoning written out beside it.

## v0.11.6 — 2026-09-02

**Every publisher registration goes through the one admission.**

`register_rendezvous_publisher_with_push` kept its own copy of "replace or
push", so it kept none of what the shared helper had been taught. It pushed
past the slot bound — an entry past it is cloned on every publish tick and
never signed, which is the growth report17 bounded and 0.11.3 made honest —
and its replace overwrote the relay key with the empty one it registers with,
the erasure 0.11.3 taught the helper to prevent. Both arrived through this
door instead. It now goes through `insert_publisher_entry` and reports a
refusal rather than pushing past it.

And setting a relay key clears the expiry of the key it replaces. This call
cannot say when the NEW key dies, so leaving the old stamp behind advertised a
fresh key under the lifetime of the one it superseded — the same defect, once
more through a different door.

## v0.11.5 — 2026-09-02

**A read that failed is not a value that is gone.**

Every repair the disk cold tier makes is a DELETE decided by a read — an
orphaned index row, a dangling one, a victim to evict — and each of them folded
an I/O error into "the value is not there". One transient failure was therefore
enough to take the index away from a value that was perfectly alive: nothing
counts it afterwards, nothing can evict it, the byte and entry caps stop seeing
it, and only the next successful open notices. The same fold decided whether a
put was an overwrite, so an unreadable reverse map moved the entry count in the
wrong direction and left a stale index row behind.

`Ok(None)` alone now means absence. The staging helpers hand their error back
rather than answering with a bool that cannot tell the two apart; the eviction
scan abstains for a pass instead of repairing on a picture it could not read;
open-time reconciliation keeps a verdict on whether it saw the whole tier and
DISCARDS its staged repairs when it did not, leaving the tier as it was for the
next open to retry; and a put whose reverse map cannot be read hands the value
back to its caller.

## v0.11.4 — 2026-09-02

**The meeting points, read as a stranger would write them.**

*A v4 address wearing a v6 coat is a v4 address.* `::ffff:127.0.0.1` is not
`Ipv6Addr::is_loopback` — only `::1` is — and none of the v6 rules looked at
the octets a mapped address carries. So every private, loopback and
metadata-endpoint refusal this node makes could be stepped around by writing
the address the other way. There is one predicate for "somebody's inside" now,
it normalises first, and both the DHT ingress and the dial path ask it.

*And it is asked ON INGRESS.* A lookup checked only that an address had a port
and was not unspecified, then sent it a KRPC datagram in the next round: a
responder could have this host probe its own network on its behalf. Its peer
list was not checked at all until the caller got it, so a hostile first answer
filled all sixty-four peer slots with addresses that would be thrown away and
an honest node answering later had nowhere to be recorded.

*Local discovery listens on both families, and announces on each
independently.* The v6 socket was bound, joined to its group and sent on — and
never read, so a neighbour on a segment with no IPv4 announced into silence.
On that same segment the v4 send failed first and returned, so the v6 announce
was never even composed.

*A node with nothing to announce still listens.* Having no advertisable
listener, or an identity key the LAN payload cannot carry, ended the whole task
before the socket was bound — the opposite of this layer's own rule that a node
which does not publish still asks and listens.

*What a node publishes about itself is public, and readable.* The helper
refused only "unspecified or loopback", so a listener on `192.168.1.5` was
posted to seven public relays. And it strips the brackets from a v6 literal, so
`{host}:{port}` produced `2001:db8::1:5556`, whose last colon belongs to the
address: every receiver split it in the wrong place.

*A rendezvous slot is claimed on terms the caller can see.* Taking a slot back
from a row that never learned who was there was indistinguishable from finding
a row that already held the address, so nothing replaced it: the dial went to
the previous tenant's URI, and whoever answered THAT was written down beside
the address we meant to call. And the rollback removed the row by number, so a
dial that failed could delete a proven peer the other pass had just written
into the same slot while ours was waiting.

*A `get_peers` response carries its IPv6 nodes.* The v6 half was computed and
dropped, so an answer to `want: n6` lost every v6 contact it had been given —
while the `nodes` response two arms above wrote both.

*One query at a time per socket.* A query owns its socket for its own window:
it reads until a datagram carrying ITS transaction id arrives and drops the
rest — including, with two in flight, the other one's answer, which then times
out having actually been replied to. The runtime asks sequentially, so this
changes nothing it does; it stops a second caller from being a bug. `ALPHA`
now says what the loop does rather than what it was going to do.

## v0.11.3 — 2026-09-02

**Eight defects out of the standing audit registry, all in the housekeeping
that runs while a node is idle.**

*An eviction now travels with the entry it makes room for.* The disk cold tier
wrote them as two batches: the oldest value left, and only then did the new one
arrive. Between the two is a state with neither — a crash there loses a value
to admit nothing, and when the second write failed the caller returned "not
stored" while dropping the victim from its answer, so the tier went on charging
bytes for a value it no longer had and evicted harder against a number that
only grew. One batch now, and the peer slot an eviction frees is handed back by
number rather than by counting rows, which is the same thing only while nothing
ever leaves.

*A rotated relay key replaces the one it supersedes.* Re-registering a meeting
point KEM-less deliberately keeps the key the app had supplied — that is what
stops the built-in tick from erasing a mailbox. But an entry that brought its
OWN key was treated the same way: the old key was kept and the NEW key's expiry
stamped onto it. The rotation reached no sender at all, and the key the
receiver had retired stayed advertised for another full window.

*A refused advertisement slot is no longer reported as a meeting point.* The
publisher slots are bounded and the re-pick loop threw the answer away, so a
relay that got no ad could still become the one the node waited at — a meeting
point no sender was ever told about.

*A clipped advertisement stops being re-signed every tick.* An ad whose life is
cut short by a shorter-lived relay key was measured against the window the
receiver had asked for, which it can never match. It was therefore never fresh:
new signatures and new DHT puts on every maintenance tick, forever, for an ad
that had not changed. Both halves of the question are asked of the ad's own
span now.

*Eight datagrams no longer close local discovery for the run.* The LAN cap
counted announcements, and an announcement costs nothing to send: anybody on
the segment could name eight keys, fill every slot before a single handshake,
and the real neighbour that announced ninth was ignored until restart. A slot
is held by a neighbour that CONNECTED; one that never did gives its slot back
after five minutes, and a neighbour we are talking to keeps its own however
long it holds it.

*What a node publishes is the port it BOUND.* Both publishers read the port an
operator had written down, and there are two ways for that not to be the port
in use: a listener configured on port 0 asks the system to choose one, so there
was nothing in the config to publish and such a node advertised itself at no
meeting point at all; and an ephemeral listener rotates to a fresh port every
interval while the config goes on naming the one it started with. The bound
address is recorded on every rebind, so it is the one that answers now — except
where an operator stated an `advertise` address, which is a claim about the
outside world and stands as written.

*A relay answers the question it was asked, or its answer is dropped.* The
filter names a kind and a label, and both go to a stranger's server. The
signature on what comes back proves who wrote it, not that it answers this
query — and nothing local checked, so a relay could hand back other kinds,
other labels, and four times as many events as were asked for, each one a
bootstrap dial attempt. The kind, the label and the caller's own limit are all
enforced on this side now.

*A diagnostic ping's sequence number starts somewhere nobody can name.* The
reply to an overlay probe carries no signature — it legitimately comes back
through relays — so the number is the whole of what an answer has to know, and
it counted up from 1. A peer could compose a reply for a probe it never saw.
The allocator now starts at a random point, and a reply naming a responder
other than the node that was pinged is not counted as an answer.

Three further findings from the same registry were checked and NOT taken:

The conversation-blob format was reported as a rollback hazard — a writer that
appends bytes while keeping the version 2 tag, against a reader that refuses
trailing bytes. The dates say otherwise: the strict reader and the appended
authorization stamp are both first released in v0.10.0, so no shipped build
ever sees a blob with a suffix it does not know. Loosening the reader would
also delete a guard the project put there on purpose. The layout is now
documented as CLOSED instead: the next field bumps the tag.

Unbounded peer accumulation in a Mainline lookup, and meeting-point
destinations reaching private and loopback addresses, are both already fixed —
`max_peers` bounds the collection inside the lookup, and every public-sourced
destination passes a globally-routable filter before it is dialled.

## v0.11.2 — 2026-09-02

**A cached certificate now expires when its owner said it would.** Two clocks
govern the ML-KEM certificate cache and only one was consulted: the TTL says
how long ago a row was verified, `valid_until_unix` is what the device's owner
signed. A certificate expiring in a minute entered the cache and was then
sealed to for the remaining twenty-nine of the half-hour TTL — to a key its
owner had already stopped standing behind. The field exists for exactly this:
its own documentation says it is carried through "so the answer can be asked
again at every use", and the two cache fast paths never asked. The store
already prunes on the same rule; this is the read path catching up with it.

Two findings from the same registry were checked and NOT taken, because each
contradicts a decision the code states outright:

`dht_candidate_peers` falling back to peers that opted out of DHT service is
deliberate — "a query that cannot be answered beats a query that is never
sent", written beside a measurement from the production network where a
contact request could not be sealed while the record sat on all three seeds.

And a node with `[dht] participate = false` still answering recursive queries
is what that flag promises: "a pure DHT router (responds to FIND_NODE /
FIND_VALUE but refuses to store values)". The lever for other people's traffic
is the byte budget beside it, and that one is enforced.

## v0.11.1 — 2026-09-02

Three from the report20 registry, each checked against the code first.

**A camera could read past the end of a sample.** The NV12 path proved the
luma plane fitted in the buffer and then handed `NV12ToI420` a chroma pointer
whose length it had never checked, so a short sample was read `stride * h/2`
bytes past the end. The YUY2 and RGB32 arms beside it always required their
whole plane, which is what makes this an oversight rather than a decision --
and the sample comes from a driver, which is not a place to take lengths on
trust.

**Thirty-two stalls at any point in a process forbade every tunnel
afterwards.** The counter that gated new packet tunnels only ever grew: a
thread stranded in a blocking read that returned an hour later still counted
against the limit for the life of the app. What is parked now and what was
ever parked are two different numbers; the gate reads the first, the FFI
metric keeps reporting the second, exactly as its own documentation promises.

**The Nostr relay list has been re-measured.** `relay.nostr.band` timed out on
every attempt for a day, from this client and from `curl` alike -- a relay
that never answers spends the pass's budget and returns nothing, so it is
dropped. Three that do answer are added, and all seven were verified live:
each accepted a published event and gave it back.

Also, the resets from `relay.damus.io` and `relay.primal.net` this project has
been logging are not a fault on this side. Both sit behind a CDN that answers
with a reset or a 503 when the relay's own origin is unwell; a plain TLS
handshake to them succeeds, and on re-measurement both accepted and returned
events. Nothing was changed for them.

## v0.11.0 — 2026-09-02

**Both meeting points now speak IPv6.** Neither did, and neither said so.

Mainline is two overlays over one key space: BEP 5 carries IPv4, BEP 32 carries
IPv6 in `nodes6` beside `nodes`, with eighteen-byte `values` entries beside the
six-byte ones. Only the first half was implemented, and the consequence was a
filter that quietly threw away every AAAA the public routers publish — two of
the four have one. A host with IPv6 only could not use the layer at all: the
routers resolved, the filter emptied the list, and the layer switched itself
off with "no router resolved". Nothing recorded that as a decision, because it
was not one.

Now: a second UDP socket, both compact formats, `nodes6` read and written, and
`want` asking for contacts of both families. A host without IPv6 binds what it
can and is unaffected.

`want` is part of the message rather than something the encoder adds, and that
matters more than it looks. Adding it unconditionally made this client's bytes
differ from the BEP's own examples — and a client whose bytes differ from the
specification differs from every other client on the wire, which is the one
thing a protocol built to blend in must not do. The round-trip test against
those examples caught it.

Local discovery had the same shape: `LSD_GROUP_V6` has been a public constant
with an encoding test since the layer was written, and nothing ever bound it.
It is bound now, on the same port with the same one-hop scope, and announces
carry their own salt per family so the two datagrams are not linkable to each
other.

## v0.10.7 — 2026-09-02

Four follow-ups from the review of 0.10.5 and 0.10.6, all confirmed against the
code before being taken.

**Choosing a peer slot and claiming it were two separate lock acquisitions.**
The Mainline and Nostr passes run concurrently, so both could see the same slot
free and the loser then dialled on the winner's row — writing a proven identity
against somebody else's address. Selection and reservation are now one critical
section.

**A peer was recorded under the algorithm we assumed rather than the one it
proved.** The handshake knows which signature algorithm was used and dropped it;
everything downstream wrote Ed25519 down as fact. That is not a label: the node
id the direction rule compares derives from the key and its algorithm, so a
mislabelled Falcon or hybrid peer puts the pair back to both ends dialling each
other. The proved algorithm now travels handshake → session → row → cache.

**A window full of tombstones could never admit another peer.** A dial refused
as a duplicate keeps its row on purpose — that is what stops the address being
dialled again — but such a row holds a hash of the address and no key, and
enough aliases for one host would have walled the window off for the life of
the process. A full window may now reclaim the lowest identity-less row; a row
that proved an identity is never taken, because something may be holding that
session.

**And two guards were passing on their own text.** Both read their own source
file to check a call site, and the string they searched for appears in the
assertion itself, so they matched regardless of what the production code did —
the break-check that should have caught it stayed green. They now read the file
with its test module removed.

## v0.10.6 — 2026-09-02

**An inbound connection could end a session that was working.** Two different
questions had one answer: whether an inbound may bypass the directional rule,
and whether it may take the place of a session that is still open. The second
was derived from the first, which is a NEGATIVE list — so every peer source
added after that list was written inherited, silently, the right to displace a
live session. `PeerSource::Rendezvous` arrived that way.

The eviction exists for a real case, and keeps it: a learned peer whose old
link died without either side noticing reconnects, and refusing it would strand
both until a reaper notices. The registry calls its victim "open-but-likely-
zombie", and *likely* is the whole of the evidence — nothing checks.

A rendezvous dial is not that case. It arrives on a schedule, and arriving
while we hold a healthy session is proof the peer did not abandon the old
connection. It cost one every time: the far side refuses its own duplicate and
closes the socket, so the newcomer that just displaced a live sender was dead
on arrival and both connections were gone. That is the mechanism behind the
session losses 0.10.5 measured and could not explain.

The two questions are now asked separately, and the answer is an exhaustive
match: a source added later must say which of the two rights it wants rather
than inherit either.

Found by an external review of 0.10.5, and confirmed here against the registry,
which states the rule it was breaking: "Don't replace a live policy-compliant
session — the first to register wins for that direction."

## v0.10.5 — 2026-09-02

**Both ends of a pair were calling each other.** For any two nodes exactly one
places the call — `we_keep_outbound = ours < theirs` — and the other waits.
`outbound_connector` has always honoured that. The rendezvous dial goes
straight to `connect_peer_active` and never did, so the node that should only
have been answering dialled too, at every pass, forever.

Its dial is refused as a duplicate, which is correct. What was not correct is
that the refusal was treated as a failure: the peer row was deleted, so the
next pass saw the address as unknown and dialled it again. The one thing that
would have taught it otherwise — a completed dial, which writes the
address-to-identity mapping — could never happen, because every dial was
refused. A closed loop, and around each refusal the working sessions were
observed closing and re-opening.

A refusal for that reason is now read as the answer it is: this address is
already ours, keep the row, stop dialling. And the direction rule reaches the
rendezvous dial as soon as the identity behind an address is known; a first
meeting still dials, because somebody has to call or the mapping is never
learned.

Measured on the production seeds, on the link that churned every 57 seconds:
reconnects went from 23 in 54 minutes to four, all inside the first 22 seconds
of start, and then none for the following 22 minutes. The node with the largest
id went from 24 refused dials to two, one per address, and then stopped.

## v0.10.4 — 2026-09-02

An external audit (report20) went through the meeting-point work. Four of its
findings were real, and this release closes them.

**A listener the operator hid was published at a meeting point.**
`build_advertised_transports` filters by `Visibility::is_advertisable()` and
says why: "Trusted and Hidden listeners stay invisible on the network — peers
learn about them only through invite-bundles." The two helpers that feed the
DHT, Nostr and LAN layers walked every listener with no such gate, so a
`hidden` or `trusted` endpoint was announced on the most public index there is,
and a `stealth` one could advertise a port that is not bound.

**`bootstrap = false` did not stop the LAN from announcing.** The flag's own
documentation is explicit — "this flag governs the ANNOUNCE and nothing else…
a node with this off still USES the permissionless layers: it asks and it
listens. Only publishing is opt-in." Layers 7 and 8 honoured that. Layer 6 put
a stable identity key, PoW nonce, port and scheme on the wire for every machine
on the segment regardless. It now listens either way and transmits only on the
opt-in.

**An address a stranger named could point into the private network.** A record
at a meeting point carries whatever its author wrote, and a DHT node answers
with whatever it likes; nothing checked that the address was globally routable
before dialling it. Loopback, RFC 1918, link-local (including the cloud
metadata address) and carrier-NAT destinations are now refused from public
sources. A private deployment reaches its peers through configured peers or the
local-network layer, which observes an address rather than being told one.

**A pass could be spent on attempts that never succeed.** The cap counted peers
met, so a failing address cost nothing against it; a rendezvous full of records
could hold a node in a dial loop for the length of a pass. Attempts are now
budgeted too, and one lookup keeps a bounded number of addresses rather than
every one it is handed.

Also: a placeholder row no longer overwrites a proven one — with slots stable
per address since 0.10.3, it would have traded a real identity for a hash and
then deleted the row on failure — and `SERVICE_COUNT` was one short of the
service list, which had left a unit test red since 0.10.0. The local gate now
prints, after its own green result, that it is the hygiene job and not the
tests.

## v0.10.3 — 2026-09-02

**A peer met at a rendezvous kept losing its row, and its session with it.**
The slot a learned peer occupied was `BASE + taken`, where `taken` counted
successful dials in the current pass and restarted every pass. Whoever was
dialled first each round took `BASE + 0` and overwrote the row of whoever held
it — the "two allocators, one concrete id" failure `synthetic_peer_id` exists
to prevent, arrived at from a single allocator using an ad-hoc literal outside
that list.

The overwritten peer's connector then found no row for its node id, which is
how a connector learns it has been retired, exited, and took a live session
down with it. From outside this looked like two seeds meeting each other again
at every rendezvous and rebuilding a link every few seconds.

A rendezvous address now keeps its slot: an address that has a row keeps it, a
new one takes the lowest free slot in a bounded window, and a full window
refuses to learn one more peer rather than evict one we are talking to.

Measured on a production seed, same node, comparable elapsed time: reconnects
to the busiest peer fell from 0.81/min to 0.19/min, `met` stopped repeating for
the same peer, and the peer table stopped emptying itself. Residual reconnects
remain and are not explained by this.

The two previous releases aimed at the same symptom (0.10.1, 0.10.2) changed
the rendezvous task's "already ours" check. That check was not the path the
re-dial came through; both fixes stand on their own merits and neither was the
cause.

## v0.10.2 — 2026-09-01

**A peer is recognised by who it is, not only by where we dialled it.** 0.10.1
stopped a node re-dialling peers it already had a session with, but only for
sessions it had opened itself: an inbound session reports our own listener as
its transport, and its remote address is the far side's ephemeral source port.
Seeds meet each other inbound, so they went on meeting each other again on
every rendezvous pass and rebuilding a session that was already working. The
check now derives the peer's id from the discovered-peer cache, which
`dial_and_learn` fills on every success, and compares that against the ids the
session layer holds.

## v0.10.1 — 2026-09-01

Two defects that 0.10.0 shipped and production found within the hour.

**A CLI convenience was killing the daemon.** `main` restored SIGPIPE to
`SIG_DFL` so that `veil-cli node dht list | head` ends in ten lines instead of a
panic. The comment beside it said this was confined to the CLI entry point, and
that a long-lived host must keep Rust's default "or an unrelated socket write
would take the whole process down". Both halves were right except the first:
`node run` enters through the same `main`. A seed was killed by SIGPIPE fifteen
minutes after starting, right after announcing itself to a Nostr relay, and
stayed down — systemd counts SIGPIPE among the clean exits, so
`Restart=on-failure` never fired and nothing logged anything at all. The
disposition is now restored only for invocations that print and exit.

**The peer table is not the record of who we are talking to.** Two seeds met
each other again on every rendezvous pass and rebuilt a session they already
had. A row learned at a meeting point lives in the autodiscovered range and is
scored out between passes, so the next pass read "not known" about a peer with
an open session, dialled it, and the far side dedupped the duplicate — taking
the working session with it. The check now also asks the session layer.

## v0.10.0 — 2026-09-01

A node can now find the network and actually join it. Until this release it
could only do the first half, and nothing said so.

**A dialler that does not know who it called was waiting to be spoken to.**
`perform_ovl1_handshake` picks which side writes its HELLO first from whether
the remote identity is known — the accepting side reads first, so a prober
that says nothing gets nothing back. That rule is worth keeping. But a peer
found at a meeting point comes with an address and no identity, so the dialler
took the accepting side and waited, while the real accepting side also waited.
Ten seconds of mutual silence, then `read OVL1 frame header: early eof`,
reported as a peer that could not be reached. One value was carrying two
unrelated facts; direction now comes from the session source, which knows it.

This is why local-network discovery worked and the DHT did not: a LAN
announcement happens to carry the peer's key, and six bytes of compact peer do
not.

**A rendezvous dial hung up on the peer it had just met.** It connected through
the debug-session path, where closing the handle is what dropping it means:
`session.open` and `session.close` eight milliseconds apart, and a node at zero
sessions having met everybody it was looking for. The row is a full peer by
then, so it goes to the ordinary reconnect loop.

Measured from a node with no peers, no bootstrap peers, no listener and no
compiled-in seeds: three peers met at the rendezvous and the sessions held.

**A third meeting point, on public Nostr relays.** The other two are UDP, so a
network that drops UDP leaves a node with no way in at all — an ordinary shape
for a hotel or an office. Relays speak WebSocket over TLS on 443.

Two things the specification does not mention, found while building it. The
event id is signed RAW: `k256`'s `Signer::sign` hashes the message first, and
signing `sha256(id)` produces signatures this code verified happily and every
relay rejected. And the author key is derived per epoch — the rendezvous label
rotates daily so nobody can watch one place and see who keeps arriving, and a
fixed author would have handed that straight back.

**A node no longer dials its own announcement.** A meeting point does not know
who is asking, so a node that announces itself reads its own record back on the
next pass. It was dialling its own listener and logging the timeout as an
unreachable peer, every fifteen minutes, for as long as it ran.

**The seed lists are empty, and now the build says so.** `production-seeds`
compiled whether the list held four entries or none, while the module doc said
the source shipped none — which is how it sat populated for months. The three
network flags settle which network a binary belongs to; none of them compiles
in an address, and a test requires both lists to stay empty.

## v0.8.5 — 2026-08-30

One fix, from the report18 audit, and it is about what an upgrade quietly
forgets.

**A bare authorization bit costs standing, not the conversation.** A build
older than the authorization stamp wrote a single bit: this peer was proven
once, and it cannot say for how long. Restoring that as `authenticated_until =
0` is right, and it is what stops a bit outliving a revocation — the test that
pins it says so and still does.

But `ever_proven()` was derived from that same field, and `ever_proven` is the
question EVICTION asks. So the migration also answered a question nobody meant
to answer: a conversation that had been vouched for came back **droppable**.
The documentation on `ever_proven` says in as many words that this must not
happen — a conversation whose evidence has merely gone stale still decrypts,
still belongs to the peer it was agreed with, and must not become a slot an
inbound prologue may take — and an upgrade is the one moment when every
conversation on the device is in that state at once. Under TTL or quota
pressure the proven session is dropped, the peer no longer attaches a
recoverable prologue, and the channel has no way back.

So the two questions get two fields. The history bit goes into
`proven_before`, restored from the byte the legacy blob already carried and
written back to that same byte: **no format change**, and an older reader sees
exactly what it always saw. Standing still comes from the stamp alone.

One test fixture had to say what it means. `plant` made an "unproven"
conversation by zeroing the stamp of a blob cut from a proven one — which under
these semantics is precisely a migrated legacy conversation, and deliberately
not droppable. It now clears the history bit too, so the five eviction tests
keep testing eviction.

## v0.8.4 — 2026-08-28

One fix, and it is why mail deposited for an offline peer never reached them.

**A sealed introduce has to fit TWO cells, and only one of them was checked.**
The sender packs an introduce into one 8192-byte anonymous cell on the way to
the rendezvous. The rendezvous then forwards that same ciphertext down the
RECEIVER's circuit, where it must fit one circuit-data cell. Nothing tied the
two numbers together — the cap's own documentation said as much — and on
2026-08-20 they crossed: circuits stopped sharing one global 16384-byte cell
and began choosing their own (2048 today, 1024 the protocol minimum), while
`MAX_INTRODUCE_CIPHERTEXT` stayed at 8058.

Everything in that gap was accepted by the sender, sealed, routed, and dropped
by the last relay, which cannot wrap it:

    anonymity.relay_chain.introduce.circuit_oversize
    introduce ct=4368 B exceeds one return cell; dropped

Measured live against all three production relays on 2026-08-28. A contact
request deposited for an offline peer was answered by the relay 58 times over
two hours and not one answer arrived, so the receiver never acked and the relay
kept re-serving it. The only answers that got through were the 2-byte EMPTY
ones from the relay that had nothing to send, which is why the mailbox looked
healthy from every angle except delivery.

The cap now takes the smaller of the two legs. A receiver's cell size is its
own choice and the sender never learns it, so the safe number is the smallest
any circuit may negotiate. Messages past the cap are not refused — they
fragment, as they did before the cell bumps.

**The android media-engine build named one ABI for all three.** Two lines in
`build_veil_media_so.sh` spelled `aarch64` by hand: the sysroot library path
and the API-26 retarget. armeabi-v7a and x86_64 searched an arm64 library
directory and failed at link with `cannot open crtbegin_so.o`, and compiled
against API 23 while `-D__ANDROID_API__` said 26. Both now read the triple
clang was actually given, and a toolchain missing an ABI says so by name.

## v0.8.3 — 2026-08-28

One fix, and it is why a contact request could not be sent on the production
network at all.

**A recursive DHT query went to peers that had opted out of serving one.**
`Contact::dht_service` says in as many words that it gates "store target, walk
hop, FIND_NODE referral" — a recursive GET is all three at once — and neither
candidate selection in the resolver consulted it. Both sorted the session peers
by XOR distance to the key and took the closest K.

The ordering made it worse rather than diluting it: an opted-out peer that
happens to sit close to the key is picked FIRST. A phone opts out by default,
so behind one NAT it is precisely the desktop's nearest session peer, and two
such peers exhaust a budget of K before a seed is ever asked.

What that looked like from the app: sealing a mailbox blob needs the
recipient's instance registry to know which devices to seal an envelope for.
The registry "did not resolve" while the record sat on all three seeds the
whole time, so nothing could be sealed, nothing was deposited, and a friend
request never arrived. Reproduced on two stand nodes against the production
seeds before the fix, and confirmed arriving after it.

Both selections now drop opted-out peers before sorting, and the filter cannot
empty the list: a node whose every session peer has opted out still asks them,
because a query that cannot be answered beats one that is never sent.

## v0.8.2 — 2026-08-28

The audit pass behind this release closed the low and medium findings of
report17 in this repository, and then went back and proved each fix is held
by a test that fails when the fix is removed.

**A refused send no longer costs a whole discovery round.** A PEX walk gave
up its entire round on the first peer that would not take the frame; it now
tries the next candidate, up to three attempts, so one unreachable neighbour
stops costing every neighbour behind it. The identity self-check spawned
alongside the republish task is owned by it as well, and dies with it instead
of outliving the runtime that started it.

**A relearned handshake nonce goes to the row it was learned from.** The
anti-replay write followed the peer's current row, so a peer that reconnected
at a new address had the nonce written against the wrong record. The row is
compared with the one that was dialled before anything is written or
persisted; a stale row skips the write without refusing the session.

**Diagnostic probes are bounded, numbered and stop when asked.** Ping and
trace took their count, interval, timeout and hop budget from the caller with
no ceiling, numbered their replies from a global counter that could collide
between concurrent operations, and kept running after the requester was gone.
Every parameter is clamped, sequence numbers come from a per-operation
allocator, and each loop stops as soon as its channel is closed. Latency
statistics are accumulated as running min/max/sum rather than a growing
vector.

**The ephemeral rendezvous signing key stops being printable.** It was a
`String` behind a derived `Debug`, so anything that formatted the
advertisement carried the private key into the log; it is now wrapped so it
is wiped on drop, and its `Debug` shows a redacted field.

**A put at the cold tier's cap cannot evict what it just wrote**, and the
overwrite of a key already on disk evicts nobody — the second half had no
test, and this release adds one that reads the bytes back through the
allocation rather than trusting the length.

**Documentation that had outgrown the code.** `mailbox_seal` announced itself
as wired into nothing while the node sealed and opened every mailbox blob
through it; the header now says so and a guard fails if the two disagree in
either direction.

## v0.8.1 — 2026-08-26

A patch release whose whole point is that the version now tells you which build
you have. Everything here was already on `main`; none of it was in a tag, so
two servers reporting `veil-cli 0.8.0` could differ on whether an exit checks
who it carries.

**An exit now knows whose traffic it carries.** A node with the exit switch on
served every peer that could reach it: there was no allowlist, so anyone who
turned it on was running an open proxy for the whole network.
`[proxy.exit]` gains `allowed_node_ids` and `allow_all`, admission is checked
BEFORE the destination header is read, and a node that is enabled but admits
nobody says so at startup (`proxy.exit.closed`) instead of failing every stream
in silence.

Read the compatibility note before upgrading a server: an exit configured
before this release names nobody, and an empty allowlist means NOBODY. Give
every exit its `allowed_node_ids` first, or set `allow_all = true` if an open
exit is what you want. Nodes that do not enable the exit are unaffected.

**A refused stream now says so.** Eight failure paths in the exit closed the
connection without answering, so the client waited out its own timeout and
reported a hang where the exit had made a decision. Each of them now writes a
status byte: denied, resolve failed, connect failed.

**A config the daemon cannot READ is not "no reflector".** An unreadable
config was treated as an empty one, so a permissions problem looked like a
deliberately empty reflector list.

**The hygiene gate can start again.** `fuzz/` is not part of the workspace, so
the v0.8.0 version bump left its lockfile pinning 0.7.0; `--locked` then killed
the FIRST step of the gate on every push, and fmt, clippy, policy and audit had
not run since the last release.

## v0.8.0 — 2026-08-25

The minor digit moves because two wire surfaces gain a field, both additively:
a mailbox FETCH may now carry a list of records the caller cannot use yet, and
the realtime datagram lane can rotate its key by negotiation. Old peers read an
empty list and never rotate; new peers reading an old one see what they saw
before. Nothing in this release is a flag day.

Most of what follows came out of a report audit, and the last of it out of
running the test suites on Windows and on aarch64 Linux for the first time.
That last step earned its keep twice over: it found a regression this very
cycle had introduced, and a defect that had been there all along.

**Durability on Windows was a comment, not a barrier.** `atomic_write` — the
helper under the identity document, the master file, the config store, the
runtime state and the updater's own installed-version file — fsynced its
content and then published it with a bare rename. `fsync_dir` is `Ok(())` on
non-Unix and std's rename passes only `MOVEFILE_REPLACE_EXISTING`, which
replaces the target without flushing it, so that platform took no barrier at
all. It renames through `MOVEFILE_WRITE_THROUGH` now. The first cut of that
change dropped std's `ACCESS_DENIED` fallback and broke a sibling project's
compaction outright; the fallback is back, and only running on Windows found
it.

**Owner-only writes never worked on Windows.** The staging file was opened for
`GENERIC_WRITE`, and `SetSecurityInfo` needs `WRITE_DAC` to put the owner-only
DACL on the handle, so every such write failed before a byte was written — and
that helper is what `sovereign_flow` saves identity secrets through. On that
platform they could not be saved at all. The mask now asks for what it uses.

**A rekeyed realtime lane could go deaf.** The receiver is told about a
rotation over a channel that held one slot, and the producer dropped a new
rotation when the slot was full, on the reasoning that the pending one
superseded it. It is the other way round: the pending one is stale and the
discarded one is what the peer had already moved to. A watch carries the
latest key now.

**PEX walks answer along the path they took.** A terminal challenge went
straight to the origin with no reverse route and the response went to the first
active peer rather than the challenger, so a multi-hop walk could neither
deliver its challenge nor answer the right node. The path is remembered per
walk, and one walk buys one proof rather than twelve.

**Accounting that a restart could reset.** A cold DHT record could buy another
lifetime by surviving a restart, and the per-origin quota did not survive one
at all. Both are now recomputed from what is on disk rather than from what a
process remembered.

**Beacons carry their provenance.** A public receive API erased `FrameOrigin`
and the documented wrapper then marked every frame `Sealed`, so a downstream
built from the recommended composition could give a plaintext LAN beacon
gateway privileges in a keyed realm.

**Admission that one peer could exhaust.** A flood of first contacts is drawn
from one pot now, the banked skipped ratchet keys have an aggregate ceiling,
and a peer's device keys are a set rather than one slot that siblings
overwrote.

Smaller: an operator can pin which DNS-discovered seeds they accept; identity
creation says up front whether that identity will ever be able to add a
device; a claimed key file with no bytes yet is no longer reported as corrupt;
two first starts on one directory settle on a single decapsulation key; and a
relayed cell is billed whichever way it travels.

## v0.7.0 — 2026-08-24

The minor digit moves because the wire breaks, and unlike v0.6.0 this one IS a
flag day. Three changes are length- or token-sensitive with no branch for the
old shape: circuit cells, the hole-punch token, and the LAN beacon port. A
v0.7.0 node and a v0.6.0 node still speak OVL1, but they cannot share a
circuit, cannot punch each other, and cannot hear each other's beacons. Network
and clients move together.

Most of what follows was found by measuring an idle phone rather than by
reading code, and the theme is the same throughout: a node was paying to talk
to itself, and paying in a shape an observer could match.

**A circuit's cells are the size that circuit negotiated, and that size is now
2048 bytes.** The cell size used to be one number for the whole network, and a
heartbeat showed what that costs: the eight-byte `CIRCUIT_HEARTBEAT_MAGIC` rode
a full 16410-byte cell every 15 seconds, measured live as 56% of an idle
phone's traffic, with RelayChain cells accounting for 73.8% of every body byte
exchanged. Bandwidth is the smaller half. The larger half is that one global
size is an invariant a classifier can write a rule against — 16410 bytes every
15.0 seconds, without decrypting anything. Uniformity has to hold where the
leak is, within one circuit against the hop that sees all of its cells; it
never had to be the same number everywhere. The setup layer now carries the
size, every hop stores it and refuses a cell of any other size, and the stream
frames to its circuit's MSS instead of a compile-time maximum. 2048 rather than
the 1024 floor: 1024 buys roughly 0.3 GB/month more while doubling the bulk
cost, turning a 5 MB transfer into ~2500 cells instead of ~310 and handing an
observer more timing samples per byte. What this does not buy is per-circuit
variety — the classifier's free invariant moves from 16410 to 2074, it does not
disappear.

**A hole punch belongs to a veil, not to whoever knows the token.** A punch was
authenticated by its attempt token alone, and the token travels over
signalling, so it crossed whatever boundary signalling crossed. Not
hypothetical: the production seed on one host held punched sessions with all
three testnet seeds and a testnet phone — 60 punches in one log window,
cross-network peers making up 52% of the production seed's frame traffic and
58% of the testnet seed's, while a debug phone whose seed assets list only
testnet spent 35% of its bytes on a network it has no business being in. A
punched QUIC path carries neither of the two things that separate the
deployments, since no listener port is involved and obfs4 is not in the path.
The token on the wire is now derived from the deployment's PSK plus the
signalled token rather than sent, so reading signalling is no longer enough to
punch. Packet layout is unchanged. Nodes with no PSK share a public tag and
keep working with each other exactly as before. This is a correctness boundary
and not a security one, and the code says so: the PSK ships inside every
release binary, so it stops accidents, not a deliberate joiner.

**The LAN beacon gets a port of its own, and finally leaves the host.** Two
nodes on one host could not both run mesh — the second bind failed and mesh was
silently disabled. `SO_REUSEPORT` on the realm socket was measured before being
taken, and the measurement forbade it: across two processes sharing one port,
broadcast reached 4/4 and 4/4, but unicast went 0/10 and 10/10. The realm
socket carries both, so sharing its port would have repaired discovery by
silently stealing half the data it exists to deliver. The beacon moved to
255.255.255.255:9101 on its own shared socket instead, the realm socket stays
exclusive, and a node no longer discovers itself — a shared beacon port means
its own broadcast comes back, and the receiver had no notion of who it was. In
the same area, the beacon had never actually left the machine: the socket was
missing `SO_BROADCAST`.

**A keepalive stops being the one frame with one size.** The OVL1 keepalive was
a bare 24-byte header on a jittered but steady cadence. Encryption hides what a
frame says, not how long it is, so that pair was matchable without decrypting
anything. It now carries 1..96 random bytes, and its ack draws independently
rather than mirroring the request, because a 60-byte question answered by a
60-byte answer is still a constant relationship. The body means nothing and is
never read, which is why a peer built before this accepts it and replies
normally — no flag day in this one.

**An idle node stops asking the network about itself.** `resolve_fresh_rendezvous_ads`
walked all eight DHT ad slots for any receiver including ourselves, though for
our own ad the local mirror is exactly what we published. The pinned-circuit
refresh fires every ~304 s forever on a node with no traffic, and each turn
drove a full eight-slot walk: 48 FIND_VALUE frames across a 1798 s capture,
about half of all recursive DHT traffic and roughly 9% of an idle phone's bill.
One walk began 22 seconds after the node wrote the very ads it then went
looking for. Alongside it: an idle node kept re-walking its own ad eight slots
at a time, a node was told how to reach itself, the ad TTL was short for a
reason that had been fixed five days earlier, republishing our own records is
now background work so frames can pack, a peer that already holds our records
is not sent them again, and route news is relayed once rather than repeatedly.
A coalescing window was measured and deliberately not taken.

**A peer's refusal to serve the DHT now outlives the things that kept erasing
it.** A refusal had to survive its contact being deleted, a session being
opened, a referral arriving from elsewhere, and a FIND_VALUE walk seeded from
sessions that erased the answer. Each of those was a separate path that read a
peer as willing again.

**A peer is written down only once a handshake proved it.** `persist_discovered_peers`
wrote every non-configured entry, and peer exchange inserts what it hears
before the first dial, so gossip reached `peers_discovered.json` with nothing
behind it and every start dialled the whole file forever. Three production
seeds came to advertise transports on a testnet port this way; deleting the
entries by hand brought them back within two hours, because the neighbours kept
handing them out. Peers are now persisted from the handshake path, and a PEX
response serves only peers we hold a live session with — expressed as a newtype
whose only constructor names the live set, so a later edit cannot quietly go
back to serving the pool. Which peers we walk is untouched; that is a separate
question from which peers we vouch for. A NAT probe also stops retrying a
target that will not answer.

### Fixed

- `cargo audit (fuzz lockfile)` had been failing on every main run since the
  cell-size work merged: two dependencies added by commits above never reached
  `fuzz/Cargo.lock`, and `--locked` refuses to update it silently. The local
  hygiene gate does not run that step, which is how a green run locally sat on
  top of a red main for a day.
- One node, one slot: a peer could occupy more than one.
- A closed pipe is no longer a crash in the CLI.
- The capture tool named onion cells after a family that no longer exists, so
  the instrument lied by name.
- A counter nothing renders is a counter nobody can read; circuit-table
  headroom is now exported, with a test that covers the accessor by the break
  it would actually take.
- A resumed handshake states nothing and must not overwrite what the peer said.
- Three quarters of every obfs4 frame's padding was the maximum, which is the
  opposite of padding.
- An address that is real somewhere is not real here.
- A home IP recorded in a June live-test note was redacted from the docs.

## v0.6.0 — 2026-08-19

The minor digit moves because the wire and the FFI both gained surface. Nothing
here is a flag day: a v0.6.0 node and a v0.5.2 node exchange frames normally.

**An identity can be more than one device.** A signed identity document names
every device key under one master; a device that holds nothing can be named
into a family and adopt the document that names it; a linked device is served
the history that predates it, in slices when one envelope no longer fits.
Revocation retires a key and leaves a tombstone that survives a merge, so an
older copy of the document cannot resurrect a device that was removed. The
merge is a union in both directions — wholesale adoption used to roll delegated
keys back.

**A peer may ask not to be a DHT service candidate.** `cap_flags` gained
`NO_DHT_SERVICE`, advertised from `[dht] participate`. The bit is NEGATIVE on
purpose: a node built before it advertises no flag and is read as willing, so a
mixed network keeps behaving as it did. A peer that declines stays in
everyone's routing table — the table is also the answer to "do I know this
node", and evicting it would make it unreachable, which is the opposite of what
it asked for. `veil_dht_no_service_skips_total` counts the candidate slots it
is passed over for, because a mechanism nobody can measure is one nobody can
tell from a mechanism that silently does nothing.

A defect found only by running it live: the bookkeeping that opens a session
inserted `Contact::new(peer, "")` through the TRUSTED path, which carries
defaults, so it erased the capabilities the handshake had just stamped a moment
earlier. `discovery_mode` had been losing the same argument since long before
this branch — a peer that asked not to appear in FIND_NODE answers reappeared
in them on every session open. Contacts now carry `caps_known`, and an insert
that states nothing keeps what is already known.

**The mailbox serves a device's own box**, drains oldest-first across both
boxes rather than starving one, gives every await inside a PUT a deadline — one
deposit that never returned used to wedge every other one — and stops
destroying a sender it could not resolve.

### Fixed

- Compaction waited on a lock it held itself; the shutdown chain was protected
  against exceptions but not against hangs.
- The hygiene gate had been failing at its first step since 2026-08-14, and
  behind it the TEST build did not compile in three crates: a handshake
  parameter and two struct fields added by the work above never reached the
  call sites in test code. An FFI entry point reached production the same way —
  it reads the node config through the OPTIONAL `veil-cfg` dependency and
  carried no feature gate, so it compiled only because every consumer happens
  to turn that feature on.
- `h2` to 0.4.16 for RUSTSEC-2026-0258. It arrives through the DNS resolver in
  `veil-bootstrap`, so it is linked into every client, not only into paths that
  speak HTTP.
- A test waited for the admin socket's PATH to appear when what it needed was a
  connection to be accepted; `bind(2)` creates the path and `listen(2)` is what
  makes a connect succeed.

## v0.5.2 — 2026-08-13

**A checkout without the prebuilt call engine now builds.** `veil_media`'s
Linux and Windows CMake raised `FATAL_ERROR` when `libveil_media` was absent,
and that library is gitignored — so `flutter build linux` on a clean clone of a
host project could not start. iOS was the same shape through the podspec's
`-force_load`. That is the opposite of how this project treats its other
optional natives, whose stated contract is that the bundle builds, runs, and
reports the feature as unavailable.

The strictness is not gone, because it was earning its keep: a host app once
shipped with no engine and every call, voice message, video note and
transcription threw at first use. It is now conditional, and the default is the
safe one. In order: `-DVEIL_MEDIA_REQUIRE_ENGINE`, then the environment
variable of the same name, then `CI` being set — which every runner does and no
developer shell does — and only then the permissive path. Forgetting to say
anything on a runner lands on strict; reaching permissive from a release takes
writing `=0` deliberately. The environment variable exists because
`flutter build linux|windows` drives cmake itself and forwards no cmake
arguments, so `-D` is not reachable from that path at all.

Verified on an aarch64 Linux host with the engine moved aside: the build
completes, warns, and produces a bundle with no engine in it; the same host
with the original CMakeLists fails, which is the reported symptom. And with the
engine restored: builds, no warning, engine present.

`veil_flutter`'s own `FATAL_ERROR` deliberately stays strict. That library is
built from this repository by `scripts/build-native.sh`, so its absence means a
skipped build step rather than a dependency nobody can obtain.

## v0.5.1 — 2026-08-13

**Windows stops shipping a library that exports nothing.** `veilclient-ffi`
carried `#![cfg(unix)]` at its crate root, so every entry point compiled away
off Unix. `cargo build` still exited 0 and produced a DLL, and that DLL
shipped: the published xVeil v0.9.1 Windows bundle contains a 105 KB
`veilclient_ffi.dll` whose export address table has **zero** entries, beside a
`hidden_volume_ffi.dll` with 285 in the same archive. The app on Windows had
no way to reach the network at all — no embedded node, and no `veil-cli` in
the bundle to fall back to.

The gate turned out to be over-broad rather than load-bearing. Its own comment
said it existed to keep a Windows type-check green "without breaking any actual
downstream consumer", and that assumption had simply stopped being true. The
pieces underneath were already written: the named-pipe listener in
`veil-local-transport`, the `#[cfg(windows)]` connect path in the IPC client,
and the `not(unix)` endpoint default in `veil-cfg`.

Measured rather than inferred, because a green build is what certified the
empty DLL in the first place: **131 exported `veil_*` entry points**, including
`veil_abi_contract_hash`, which the Dart side reads before any other symbol;
and an embedded node that boots on a real `C:\Users\…\Temp\…` runtime
directory, binds its admin endpoint and stops cleanly. The Windows gate now
asks that question on every run — it reads the export table `GetProcAddress`
consults, with a floor rather than a non-empty test, and it fails loudly when
it cannot run at all rather than reporting an absence it never measured.

Also here: three fixes to that gate itself, which had been red since a
toolchain pin landed. Cross targets were being installed onto the toolchain the
setup action brings rather than the one `rust-toolchain.toml` pins, so the
aarch64 leg had been failing for a week with `can't find crate for 'core'`; a
named-pipe test panicked in its own setup outside a tokio runtime and had never
passed since it was written; and the embedded-node job blamed a test filter for
what was really an absent crate.

No wire, ABI or on-disk change. A v0.5.0 node and a v0.5.1 node are
interoperable, and the v0.5.0 flag day below still describes the boundary that
matters.

## v0.5.0 — 2026-08-12

**Flag day. A node built from this release cannot exchange a frame with one
built from v0.4.2, in either direction, on any transport.** Two unnegotiated
wire changes force it and neither has a compatibility window. The OVL1 frame
header's version byte goes 1 → 2, because the AEAD now authenticates the whole
24-byte header instead of three bytes of it; the two associated-data
constructions are not interoperable, and the version byte exists so that the
refusal is legible — a peer from the other side is rejected at `decode_header`
with `UnsupportedVersion` rather than failing every AEAD open with an error
indistinguishable from corruption or an attack. Separately, the anonymous cell
grows 512 → 8192 bytes, which every relay and client on a network must agree on
by construction. **Roll clients, relays and seeds together.** A partial rollout
does not degrade gracefully; it partitions the network along the version line.
Within the roll, take relays before clients: `CircuitBuilt` ACKs grew 4 → 36
bytes with no negotiation of their own.

Two consequences of that boundary are worth stating plainly, because neither
looks like a version problem in a log. An old peer dialling an upgraded node is
refused before it can say who it is, and `UnsupportedVersion` is one of the
strings the scanner shield reads as pre-protocol garbage — so a v1 seed
retrying against a v2 node is classified as a port scanner and its address is
banned for 300 seconds after five attempts in a minute. And a cell-size
mismatch is recorded as a peer violation in both directions, so the two islands
actively accumulate ban strikes against each other rather than sitting idle.
Leaving a seed behind is worse than leaving it off. ⚠️ The `WIRE_PROTOCOL.md`
docs still describe version 1 and were not updated in this range.

**Every host that links `veilclient-ffi` must be rebuilt against this release.**
The C ABI broke in five places that kept their old symbol names, most sharply
`VeilRecvCb`, which gained a `provenance` byte in the MIDDLE of its argument
list — an old host's callback would read `reply_id` out of a register holding
one byte, which is memory corruption rather than a link error. The library
therefore now carries `veil_abi_contract_hash`, a SHA-256 over the generated C
header, and a caller holding a different one is refused at load rather than
called: the Dart side throws `VeilAbiContractMismatch` and no library handle
escapes. There is no shim and no fallback, by design — a mismatch is a rebuild,
not a downgrade path.

**What does not break.** No config key was removed or renamed, so a v0.4.2
`config.toml` still parses under the strict parser and every added key carries
a default. No state path moved. The mailbox database opens in place with
its record layout byte-identical, the ban file is unchanged, and the
update-manifest encoding has an empty diff — a v0.4.2 updater consumes this
release exactly as it consumed the last one. `ogate` and `oproxy` have no
commits in this range at all, so their flags and environment overrides are
untouched. Nothing under `ansible/`, `docker/` or `monitoring/` needs mirroring.

**What an operator with a running node has to do.** Stop it, replace the
binary, start it — plus the following, each of which applies only if it names
something you actually set. If `require_signed_config` is on, pin an issuer
before upgrading: enforcement without `VEIL_CONFIG_TRUSTED_ISSUER_PUBKEY` now
refuses to boot where it used to proceed, and self-certification no longer
counts. `chmod 600` the file named by `key_passphrase_file`; a group-readable
one is now refused rather than warned about. If you have a sovereign identity
and no `mlkem.key` file, decide whether you want the published mailbox key to
change — `mlkem_rotation_secs = 0` reproduces the v0.4.2 key exactly. If you
relied on DHT values surviving a restart without setting
`dht.values_persist_path`, set it: the implied path is gone, and the snapshot
format is v2 besides, so the old file is ignored once either way. Fix any script
calling `veil-cli config sign`, which now requires `--signer-key`, and drop
`--features tls-webpki-roots` from any build pipeline. Relay operators should
re-check mailbox quota sizing: quotas are charged in billable bytes now
(payload + 256 per record), so an unchanged number admits far fewer records.

### Breaking

- **The OVL1 frame header is authenticated whole, and `VERSION` goes 1 → 2**
  (external audit report4, V-01). The AEAD associated data was
  `[family, msg_type_hi, msg_type_lo]`; everything else in the 24-byte header —
  `flags`, `header_len`, `body_len`, `stream_id`, `request_id` — sat outside the
  Poly1305 tag. `tcp://`, `ws://` and `socks://` are registered transports and
  carry no outer authentication of their own, so on those an on-path attacker
  could take an AUTHENTIC frame and rewrite the parts that say where it goes:
  move a valid `AppData`/`AppClose` onto a different stream, change `request_id`
  so a DHT response is handed to the wrong waiter, or change `body_len` so the
  peer waits for bytes that never arrive, allocates for them, or tears the
  session down. The ciphertext was genuine in every case; only its placement was
  forged, and placement is where the meaning lives.

  The AAD is now the entire final wire header. It costs nothing to send — the
  AAD is never transmitted, it is the header the receiver already holds — and
  nothing to compute, because both sides already encode and decode those bytes.
  On the send path it must be built AFTER `body_len` becomes the ciphertext
  length; on the receive path it must be the header AS RECEIVED, never a
  rebuild, because a reconstructed header has `flags = 0` while a real control
  frame carries priority bits there. Both rules are in the codec doc-comment,
  and the test suite caught both while they were being got wrong.

  `HelloPayload.ovl1_major` has been on the wire since the first handshake and
  nothing ever read it. It is checked now, which turns the negotiation the
  payload always claimed to carry into one that happens, and puts a sentence an
  operator can act on into the handshake error. ⛔ The old
  `veil_crypto::session_cipher::frame_aad` is DELETED rather than deprecated: a
  caller still building the short AAD would compile and then fail every open at
  runtime,
  which is a far worse way to find out. The replacement lives in
  `veil_proto::codec`, where the header type is. The golden frame-header vector
  exists to make a wire-breaking change impossible to make by accident; it is
  updated, and the v1 vector is kept as a rejection case.

- **The published ML-KEM certificate goes V1 → V2, and version 1 is refused
  rather than tolerated.** A device published a key anyone could encapsulate to
  and nothing that could authenticate it. The certificate now carries a
  `ratchet_x25519_pubkey`, its signature context moves from
  `veil.mlkem_cert.v1` to `veil.mlkem_cert.v2` — the only domain-separation
  string that changes in this release — and the size cap goes 2048 → 2560. This
  is a DHT-published record, so it is a second versioned wire break independent
  of the frame header, and it is a hard refusal on the old version by design.

- **The route-request signature no longer covers `ttl`, and this one carries no
  marker at all.** The signature covered a field every hop rewrites, and nobody
  checked it — a hop could edit the TTL of a signed request and the signature
  still verified for the fields it did cover, which is the worst of both. The
  signed bytes are now `target || requester || req_id`, and TTL is bounded on
  ingress instead (`MAX_ROUTE_REQUEST_TTL = 8`). ⚠️ The 133-byte wire layout is
  unchanged and `ttl` still sits at the same offset, so an old and a new node
  exchange byte-identical packets whose signatures simply never verify against
  each other. There is no version byte and no error that names the cause. It is
  gated in practice only by the frame-header version above; do not rely on
  anything else catching it.

- **The second route-gossip plane is removed rather than have its defences
  rebuilt.** `RoutingMsg::RouteUpdate` (0x12) and `VersionVectorSync` (0x13) and
  the 138-byte `RouteUpdatePayload` are gone, and the message codes are
  tombstoned so they cannot be reused. An old node's 0x12/0x13 frames now decode
  to `UnknownMsgType`. DHT-routed forwarding was already carrying this traffic;
  the second plane existed to be hardened rather than to be needed.

- **The anonymous cell grows 512 → 8192 bytes.** The introduce path had two
  cells and only one of them ever grew. Sender → rendezvous rode a 512-byte
  anonymous cell; rendezvous → receiver rides a 16384-byte circuit-data cell,
  bumped 384 → 4096 → 16384 on 2026-07-02 for onion-stream throughput. Nothing
  tied them together, so the small one stayed the binding limit: 267 payload
  bytes at three hops, 135 after the introduce seal and fragment header.
  Anything longer fragmented, every fragment arrived in a whole 16 KiB cell, and
  three-or-more-fragment messages were sent three times over for bulk/reply
  redundancy. A ~6 KB mailbox FETCH reply was 46 fragments and up to 138 cells —
  2.2 MB of wire for 6 KB of mail. Measured on two live devices: 41 MB to
  deliver ten 7-byte chat messages.

  At 8192 the three-hop fragment budget is 7815 B, so a full 6144-byte
  `AuthDeliver` — the largest thing this path carries — is one fragment. The
  bulk redundancy never triggers, the all-or-nothing reassembly has nothing to
  lose, and the 16 KiB inbound cell stops being 99% padding. 8192 rather than
  matching the circuit cell at 16384 because the payload ceiling is what sets
  the useful size, and doubling past it would only double what a small send pads
  to on the way out. `MAX_INTRODUCE_CIPHERTEXT` stops being a hand-sized 320 and
  derives from the cell instead — the same defect in miniature, a number sized
  by hand against a cell and left behind when the cell moved.

- **The mailbox deposit chunk is sized for the cell it actually rides**:
  `MAILBOX_PUT_CHUNK_DATA_BYTES` 240 → 7680, `MAX_MAILBOX_PUT_CHUNKS` 256 → 8.
  A number hand-derived against the anonymous cell, in a crate that cannot see
  that cell, kept in step by a comment — and the comment was right when it was
  written. After the cell bump it was actively harmful: a chunk is ONE cell on
  the wire whatever it holds, so a ~1.5 KB deposit was seven chunks, seven whole
  8 KiB cells for 1.7 KB of content, worse than before the bump rather than
  better. What bounds relay memory is the product of the two numbers, not either
  factor, so the reassembly ceiling stays at the ~60 KB it was instead of
  quietly becoming 1.9 MB per in-flight deposit. Mirrored in xVeil as
  `kMailboxPutChunkDataBytes`.

- **`CircuitBuilt` ACKs now carry a terminus proof and grew from 4 to 36 bytes**
  (audit VL-01). The ACK's only field was a circuit id, and every hop knows the
  id of the link it sits on — including the first hop, which knows the very id
  the originator matches on. Any hop could therefore synthesise the ACK and
  have the originator mark a circuit CONFIRMED and freeze that path, without a
  byte having reached the terminus: a black hole that looks healthy.

  The originator already generates a fresh `circuit_key` per hop and delivers
  each one sealed to that hop's X25519 key inside the setup envelope, so the
  terminus key is known to exactly two parties and to nobody in between. The
  ACK now carries `blake3::derive_key(<context>, terminus_circuit_key)`, which
  proves both "this came from the terminus" and "this is that circuit" — the
  key is fresh per circuit — and the originator confirms only on a match,
  compared in constant time so a forwarding hop gets no prefix oracle.
  Intermediate hops re-tag the circuit id and pass the token through untouched.

  There is no version negotiation on relay-chain messages and the decode is
  exact-length, so **this is an unnegotiated wire break**: a node of the old
  shape drops these frames and confirms nothing. That is the pre-existing safe
  state — an unconfirmed circuit is re-selected by path maintenance rather than
  frozen — but it does mean circuits do not confirm across a version boundary.
  **Roll relays before clients.**

- **A rendezvous cookie is now derived from the registration key, so claiming
  one takes a preimage rather than merely being early** (audit VL-02).
  First-registration-wins only defends the cookie while the legitimate service
  holds the entry. It does not survive the service losing it — the rendezvous
  restarts, or the 600-second TTL reaps a subscription during an outage — and
  the cookie is public, because it rides in the DHT ad so senders can find the
  service. Whoever registered first after that moment owned it, and the real
  service was then rejected as the squatter on its own name. The relay cannot
  tell the two apart: it never learns the receiver's `node_id` (that is the
  property the design exists for) and it never sees the ad, so everything it
  knows is in the registration payload. The relay now recomputes the cookie
  from `reg_pk` and refuses any other pairing, which also lands against an
  EMPTY registry — precisely the window first-wins never covered. It costs
  nothing in key lifetime: a sovereign service already derived both its cookie
  and its `reg_pk` from `(identity_seed, period, slot)`, so they already
  rotated together. `register_onion_circuit` no longer TAKES a cookie; it
  returns the one it registered under, which makes the mispairing
  unrepresentable rather than merely wrong. **Breaking for anyone driving
  `register_onion_circuit` directly, and any cookie minted by an older node is
  unregisterable at an updated relay.**

- **The live path could not register the cookie it addressed, and the fix
  changes what a receiver publishes.** Every onion-stream circuit registration
  had been refused at every relay since the cookie was bound to the
  registration key: the stream path minted its cookie from the `node_id`
  instead, a value no key can claim. So the registration was refused, no
  `CircuitBuilt` ACK came back, and no cookie ever reached the splice table —
  in both directions, on every relay, for every peer. Field evidence across two
  devices and three production seeds: 2733 inbound circuit confirmations timed
  out, 4453 outbound opens failed, and not one route was ever found. Everything
  that arrived arrived through the mailbox, which is where the eight-second
  chat latency came from; a call invite, which has no mailbox to fall back to,
  went out eight times and arrived none. `open_stream_circuit` no longer takes
  a cookie either — it derives one from the key it is about to sign with — and
  the sender reads the cookie off the ad the receiver publishes once its
  receive circuit confirms. The old fallback to mailbox ads is gone with it:
  addressing a cell to a mailbox cookie cannot splice, because the relay holds
  that one in the session-keyed registry rather than the circuit one, so the
  fallback only spent circuits and ten-second timeouts on routes that could not
  carry a byte. **A receiver on this build publishes a different stream cookie,
  so its live path only meets senders on this build.** Mismatched pairs degrade
  to the mailbox, which is exactly where they already were.

- **The FFI surface carries an ABI contract hash, and five entry points changed
  shape without changing name.** The hand-written Dart bindings had no link to
  the native side at all, and the one number they restated had already drifted
  by 256 bytes. `veil_abi_contract_hash` is now a SHA-256 over the generated C
  header, derived by the same script that generates the header and the Dart
  constants, and gated in CI by regenerating all three and diffing. A caller
  carrying a different hash was built against a different ABI — same symbol
  names, possibly different signatures — so it is refused at load.

  The changes that make it necessary: `VeilRecvCb` gained a `provenance` byte
  between `src_app_id` and `reply_id`, i.e. in the middle of the argument list;
  `veil_stream_accept` gained an `out_provenance` out-parameter;
  `veil_media_open_channel`, `veil_media_open_direct_channel` and
  `veil_media_open_relay_channel` each gained `tx_key` and `rx_key`, because
  call media is now sealed on every transport rather than on one out of three;
  and `veil_media_channel_set_e2e_keys` is REMOVED, keys being mandatory at
  open. On the Dart side `configureRelayMediaCipher` is gone, `acceptStream`
  returns a third field, and the media-open calls take required key arguments.
  Additive alongside them: `veil_node_stop_timeout` and nine
  `veil_ratchet_*` entry points, so ratchet state — the one thing that cannot
  be rebuilt — has a way out of the process.

- **Two IPC payloads grew a provenance byte, and `IPC_PROTOCOL_VERSION` did not
  move.** `StreamOpenInboundPayload` goes 76 → 77 bytes and `AppDeliverPayload`
  gains a trailing byte, both carrying the sender-trust level the node had been
  computing and then dropping one frame short of the app. The node↔app IPC
  boundary is therefore byte-incompatible with a v0.4.2 build while still
  announcing version 1 on both sides. ⚠️ `ipc_wire_format_snapshot` pins nine
  payloads and neither of these two is among them, which is why the growth did
  not trip the gate that exists for exactly this — the gate's own doc-comment
  records the last time a version check passed `1 == 1` while the bytes had
  diverged. **The daemon and the app it talks to must be built from the same
  tree**; this is not a network boundary, so it is not covered by the frame
  header version. Widening that snapshot is left for its own change rather than
  folded into a release.

- **Onion call media is reframed: `MEDIA_BATCH_MAGIC` no longer exists as a
  top-level cell.** Call media was end-to-end sealed on one transport out of
  three and open on the other two; the magic byte moved inside the AEAD, so
  onion ingress accepts only `[MEDIA_MAGIC][sealed]` and the dispatch decision
  is made on decrypted plaintext rather than on bytes an attacker supplies.

- **`veil-cli config sign` requires `--signer-key`, and enforcement requires a
  pinned issuer.** A signed config authenticated whoever held the file: with
  `require_signed_config` on and no `VEIL_CONFIG_TRUSTED_ISSUER_PUBKEY`
  pinned, the node booted anyway, and a config signed with its own
  `[identity].private_key` satisfied the check. Both are refused now, for
  `node run` and for `admin apply-config` alike, and an empty environment value
  reads as unset rather than as a pin. `veil-cli config sign` therefore grew a
  required `--signer-key <PATH>` (mode 0600 or it aborts), a new
  `veil-cli config signer-key <PATH>` mints the offline keypair, and
  `save_config` refuses to rewrite a signed config under enforcement instead of
  silently stripping the signature header. Enforcement is opt-in and defaults
  to off, so a node that never turned it on is unaffected. ⚠️ The signing
  procedure in `docs/{en,ru}/OPERATIONS.md` still describes the old flow and
  was not updated here.

- **The DHT values snapshot is versioned, and a v0.4.2 file is ignored rather
  than guessed at.** A restart handed every restored value a clean sheet and a
  fresh hour, because the bare unversioned JSON array carried neither the
  origin of a value nor its age. The file is now `{ version: 2, entries }` with
  mandatory `origin` and `age_secs` per entry, and anything that is not
  version 2 is dropped. An operator with `dht.values_persist_path` configured
  loses their cached values once, on the first boot — one republish interval of
  a cache. Separately, both the periodic writer and the restore-on-start stop
  inventing `<config_dir>/dht_values.json` when no path is configured; DHT
  values were being written next to the config on nodes that never asked for
  it. A node that relied on that implied path must now set the key.

- **A broken identity document refuses to start instead of silently
  downgrading the node.** It used to warn and continue as an unrelated,
  legacy `node_id`-keyed node — the same install, a different identity, and
  nothing in the log an operator would read as that. A MISSING document is
  unchanged and still boots identity-less; only an unreadable one is fatal.
  `[global] allow_identity_fallback = true` restores the old behaviour, and it
  has to be edited into the file, because a programmatic save patches and will
  not add a key that is absent.

- **The `tls-webpki-roots` cargo feature is removed.** It had been a no-op —
  `tls_client.use_system_roots` works in every build — so a pipeline passing
  `--features tls-webpki-roots` now fails on an unknown feature rather than
  quietly getting what it already had.

### Security

An audit pass over the transport, session, routing, mailbox and identity layers
ran through this release. The wire items above are the sharpest of them; these
are the rest, each with a regression test verified against the broken code.

- **A solved discovery proof was a bearer token, so echoing one back cost its
  owner the work they had done.** The receiver now remembers spent stamps
  rather than treating a valid proof as reusable by whoever repeats it. Route
  lookups can also no longer be suppressed by squatting the first few request
  ids: request ids come from the system RNG, as the wire documentation always
  said they did, and the via-collapsing dedup layer no longer applies to
  requests. (The route-request signature change is under Breaking — it is
  wire-visible and carries no version signal.)
- **A message could name any sender, and the check ran on the wrong path.** The
  node also decided the sender's trust level and then dropped it one frame
  short of the app, so provenance never reached the surface that displays it —
  which is why the FFI callback grew a `provenance` byte.
- **One-to-one messaging had no key agreement, so nothing was forward-secret.**
  A ratchet now exists, with somewhere to keep a conversation; a stranger who
  opened the conversation first is no longer who our messages get sealed to; a
  conversation that stops opening the peer's frames is given up rather than
  retried forever; and anyone who could reach the node could previously make it
  hold ratchet state forever.
- **The mailbox ML-KEM key was permanent, so a leak of it was permanent too.**
  It rotates now. A node's receive keys no longer outlive the identity they
  belong to, a mined nonce no longer outlives the identity it was mined for,
  and the host ticket key rotates rather than one key opening every ticket.
- **Quota and capacity defects across the mailbox.** A byte quota charged the
  payload and not the record; the per-chunk cap was documentation rather than a
  check; a fetch batch was bounded by record count, so one batch could be the
  receiver's whole quota; every anonymous depositor on the network shared one
  bucket; a squatter could hold every deposit slot; and the leaf byte quota was
  built end to end and never attached.
- **A token could name a relay it was not bound to**, and a passphrase file was
  read whatever its mode. The Falcon and ML-KEM key material no longer passes
  through ordinary heap buffers that are freed rather than wiped, a handoff
  entry no longer prints or keeps its session key, and turning on a key
  passphrase can no longer leave the key in plaintext without saying so.
- **The IPC connection cap was spent before anyone was authenticated**, and the
  admin surface now holds slots for the command that fixes a wedged node. On
  Android the call notification's actions were a request anyone could make, and
  a one-shot capability could be consumed twice.
- **The installer skipped a pinned release key on macOS.** Both `install.sh`
  and `install.ps1` now fail closed on an unverifiable download, with
  `--skip-signature` / `-SkipSignature` as the explicit opt-out. A TCP read
  treated as a frame and two fail-open update gates are closed with it.

### Added

- **End-to-end sealing for messages to an online peer**, which previously left
  the node with none at all, and a device key that can be authenticated rather
  than merely encapsulated to.
- **Ratchet state export and import across the FFI**, plus a dirty-list so a
  host with a small buffer can page through the list rather than never reaching
  its end.
- **A bounded node stop that says which way it went**, and an apply-config that
  fails fast on a dead node instead of waiting 90 seconds and then blaming a
  missing file.
- **Per-message-type and per-frame-family byte metrics**, so relay-chain and
  inbound traffic can be attributed rather than totalled.
- **A fourth production seed**, so three hosts are not the whole network.
- **A Windows build of the call media engine that actually compiles.** The port
  shipped source-only and uncompiled in v0.4.2; the screen capturer, the
  response-file driven compile, the MSVC C++ runtime link and the voice-message
  path are fixed here.

### Changed

- **The node runtime is sized for a phone when it is running on one.** The
  anonymous reply path stops sending a one-fragment reply three times, the
  mailbox ACK stops building a reply circuit no one answers, and the ratchet's
  key agreement no longer runs under the lock every conversation shares.
- **Opening a session no longer clones the whole DHT store into RAM**, and the
  cold tier is no longer read off disk once a second to hand back its keys.
- **The lazy miner's PoW nonces move out of `config.toml`** into a disposable
  `<stem>.runtime-state.toml` beside it, applied as an overlay after signature
  verification so persisting a nonce cannot invalidate a signed config. The
  config directory must be writable; deleting the sidecar costs one re-mine.
- **Mailbox quotas are charged in billable bytes** (payload plus 256 per
  record) rather than payload alone, so the configured numbers now mean
  physical bytes. Existing values admit correspondingly fewer records.
- **The toolchain is pinned in `rust-toolchain.toml`**, because an unpinned one
  silently rewrote the tree: a rustfmt release, not a commit, turned
  `cargo fmt --all --check` red across 34 files on 2026-08-05.

### Fixed

- **A deferred-init boot no longer dials the builtin seeds before its host has
  said anything.** `--defer-init` / `veil_node_start_deferred` boot from
  `build_stub_config_with_ephemeral_identity`, and the host's real config
  arrives afterwards as `admin apply-config`. That stub was `Config::default()`,
  which is `builtin_seed_policy = "auto"` — and `auto`'s condition, "neither
  `peers` nor `[[bootstrap_peers]]` is set", is what the stub is by
  construction. So every deferred boot on every host logged
  `bootstrap.builtin dialing N entry point(s): 0 configured + N builtin
  seed(s)` and opened outbound connectors to the compiled-in seed hosts,
  seconds before the config that had something to say about it was applied.

  For an embedded host that offers its user a choice about those seeds, this
  silently defeated it: the refusal is expressed as `builtin_seed_policy =
  "never"` in the config the host COMPOSES, which is the second config the node
  reads. A user who declined still reached the operator's seed hosts once per
  start, and no test on the host's side could see it — every one of them
  inspects the composed config.

  The stub now sets `builtin_seed_policy = "never"`. Nothing is lost for a host
  that wants the seeds: apply-config is a full reload, so `spawn_all_services`
  re-runs the bootstrap task against the real config and splices them in there,
  over connectors that outlive the boot. The boot dial was never the one that
  bootstrapped the node — it also carried no `[transport]`, so on any
  deployment pinning an obfs4 PSK every one of those dials failed the handshake,
  and it presented a compiled-in constant identity shared by every install. A
  deferred node given no config now stays offline, which is what deferred-init
  means.

- **Inbound frame bodies now share a node-wide memory budget.** The 16 MiB
  per-frame cap and the 30-second slow-loris deadline are both *per frame, per
  session*; nothing summed them. Every authenticated session is an independent
  reader that announces a length, allocates a buffer that big, and waits for
  the bytes — so a node holding a thousand sessions, ordinary for a relay,
  admitted a thousand simultaneous reservations of up to 16 MiB each. The
  peers need not be malicious; a synchronised burst of large legitimate
  transfers has the same shape. What makes it cheap to provoke is that the
  body need never arrive: the header alone reserves the memory. A session now
  reserves against `rx_body_budget` (64 MiB default, `VEIL_RX_BODY_BUDGET`)
  before allocating and holds the reservation until the body is consumed, so
  in-flight body memory is bounded regardless of session count. Demand above
  the budget queues rather than allocating, and cannot deadlock because every
  holder is itself bounded by the body deadline. A configured budget below one
  whole frame is raised to it — otherwise a `MAX_FRAME_BODY` frame would wait
  forever on permits that cannot exist. Giving up on the wait sheds the
  session but deliberately does **not** record a violation: saturation is this
  node's condition, and banning peers for our own congestion would turn memory
  pressure into a mesh-wide disconnect storm.

- **The reply-circuit confirmation wait no longer freezes a current-thread
  runtime.** On a multi-thread runtime the wait runs under `block_in_place`,
  which hands the worker's queue to other threads so the `CircuitBuilt` ACK is
  processed during it. On a current-thread runtime the same wait slept on the
  only worker — parking the executor and with it the inbound dispatch that
  would deliver the very ACK being waited for. It could not succeed by
  construction, and cost a full second of frozen networking to fail. That
  flavour now returns immediately: nothing is lost, since the confirmation
  could not have arrived, and the executor stays live so the ACK lands as soon
  as it can. Off a runtime entirely (the FFI admin client) the sleep is
  harmless and unchanged. The unregistered-cookie race remains open on
  current-thread exactly as it already was — closing it there requires the
  wait to be awaited rather than blocked, i.e. an async caller path, which is
  not done here.

- **A late-exiting session runner tore down the state of the session that
  replaced it.** A session owns two kinds of state. Its registrations are
  keyed by `session_id`, so removing them is unambiguous. Everything else it
  installs is keyed by *peer*: the peer's ML-KEM key and per-session DK, its
  observed address and UDP reflectors, its relay tunnels, its rendezvous
  subscriptions, and the routes that run through it — one set per peer, no
  matter how many sessions have come and gone. The teardown removed the second
  kind unconditionally.

  That is fine until a peer reconnects. A NAT'd client re-dialing evicts the
  stale session's tx entry, installs its own, and repopulates the peer-wide
  state through `on_session_opened`. The *old* runner then notices its channel
  closed and exits — and deleted the live session's ML-KEM key, dropped its
  rendezvous subscriptions and reflectors, and broadcast
  `ROUTE_WITHDRAW`/`RouteUpdate(REMOVE)` to the whole mesh for a peer that was
  at that moment connected. The peer stayed reachable while looking
  unreachable, until something re-announced it.

  All three runner-exit paths (inbound, punched-outbound, outbound connector)
  now go through one `session_guard::release_session`, which runs the
  peer-wide half only after a compare-and-remove of the current owner. The
  predicate is "does anyone still hold this peer after we removed ourselves",
  not "did we remove anything" — the latter also reports true after
  `prune_closed` or `force_reconnect_all_peers` cleared the entry with no
  successor, which would strand exactly the state this is meant to reclaim.
  Two of those paths also notified the dispatcher *before* unregistering the
  tx channel, the ordering the inbound path fixed long ago; they now match.

- **The session-close generation bumps on every runner exit, as documented.**
  It is the signal a long-lived circuit handle samples at open time to notice
  its first-hop relay churned. Only the inbound path bumped it, so a circuit
  whose first hop was an outbound session never learned that session had
  ended and kept enqueueing onto a dead route. It now bumps on all three
  paths — and deliberately outside the owner check above: a replacement is
  precisely the churn the handle is asking about, since the old session's keys
  are gone even though the peer is reachable again through the new one.

- **A rejected peer no longer writes to, or evicts from, the per-peer caches.**
  Completing a handshake proves key ownership; it does not mean the session
  will be kept. The expected-peer check, the listener allowlist, the ban list,
  the concurrency cap, directional dedup and the over-cap re-check all run
  afterwards. The seven per-peer caches were written at handshake completion,
  before any of them — so a peer that every gate rejected still got its
  pubkey, roles, cap-flags, ML-KEM key, battery, Vivaldi coordinate, alt-URI
  and membership cert into node-wide state, and, because each cache is capped,
  evicted an entry belonging to a peer we did accept. An authenticated Sybil
  cannot forge another node's `node_id`, but it can handshake in a loop and
  churn the caches of the nodes we actually talk to. `cache_peer_handshake_state`
  is now split into a `prepare_peer_handshake_state` that mutates nothing and a
  `PendingPeerState::commit` that takes `self` by value — so a reject path
  cannot have committed, because committing consumes the value it drops — with
  the single call sitting past the last gate, beside the session-registry
  insert it already guarded.

### Release notes for whoever cuts this

Auto-update: **`min_compatible_version = 0.4.0`**. This is the first minor bump
since the workflow's fallback was written, and that fallback is the `.0` of the
release's own minor line — which for `v0.5.0` is `0.5.0`, a manifest no
installed node can satisfy. **Cut this release through a `workflow_dispatch`
with `min_compatible_version` set explicitly** rather than letting a bare tag
push take the default, or every 0.4.x install refuses the update it is being
offered. The gate compares against the binary crate's own `CARGO_PKG_VERSION`,
so `veil-cli` at 0.5.0 is what a node reports about itself.

⚠️ The shell installer now refuses a download it cannot verify, and a missing
`sha256-<triple>.txt.sig` is a hard error that `--skip-signature` does not
cover — while `release.yml` still treats `RELEASE_INSTALLER_ED25519_SK` as
optional and emits no `.sig` when it is unset. At v0.4.2 an unset secret was a
silent downgrade to sha256-only; here it makes `install.sh` unusable. Confirm
the secret is set before tagging.

`veilcore` and `veilclient` rejoin the shared version line at 0.5.0. They were
left behind at v0.4.2 — that release commit bumped the 51 crates under
`crates/`, and these two sit at the repository root, outside that glob — so
their stated version has understated the tree for a release.
`veil-onion-stream` remains on its independent 0.1.x line and
`veil-vpn-helper` on its 0.1.x line.

## v0.4.2 — 2026-07-29

No Rust code changed: `cargo` builds nothing new here. The work is in the
`veil_media` Flutter plugin, which each platform builds with its own script.

### Added

- **A Windows port of the call media engine** (`veil_media/windows/`), the one
  platform it never had — android, ios, linux and macos were all present, so a
  Windows build started, looked healthy and threw at the first voice message.
  Audio needed no new code: `create_audio_device` already falls through to
  WebRTC's Core Audio ADM, so voice messages and audio calls were one build
  away. What was missing is a camera (`veil_mf_camera.cc`, Media Foundation),
  a screen capturer (`veil_gdi_screen.cc`, deliberately GDI rather than DXGI —
  correctness first), a way to reach the two veilclient datagram symbols
  without linking a Rust artifact (`veil_win_datagram_thunk.cc`, GetProcAddress
  rather than an import), and the plugin plus build script to produce the DLL.

  ⚠️ **None of it has ever been compiled.** It was written on a host that
  cannot build it, and the first compile will be the `webrtc-windows` workflow.
  Expect to fix it before a DLL comes out; the file headers say so too. It
  ships in this tag because it is source-only and outside the cargo workspace —
  nothing in a veil build touches it — so a release carries it without carrying
  any risk to the binaries.

### Documentation

### Documentation

- **The deferred obfuscated-UDP transport is written down** (`TASKS.md`). It
  was parked by operator decision on 2026-07-05 and then disappeared: the
  design note lived in a session scratchpad, no backlog row was ever added, and
  the only trace left is the `veil-udp-obfs` crate — which looks like a
  finished feature because it is used, just for something far smaller than what
  was intended. The row states what the crate is (a per-datagram AEAD wrapper
  for mesh realm DATA), what it is not (no handshake, listener, stream or
  reliability layer), what completing it would cost, why it was parked (the
  failure that prompted it was a PMTU blackhole, not DPI), and what re-opens it.


## v0.4.1 — 2026-07-28

macOS call audio. No Rust code changed: the fix is in the `veil_media` Flutter
plugin, which is built by its own script rather than by cargo.

### Fixed

- **Calls on macOS had no audio in either direction.** The audio device module
  applies the app's stored microphone preference with `setDeviceID:` on the
  input node's `AUAudioUnit`. That property is only settable while the unit
  holds no render resources, and merely READING `engine_.inputNode` a few lines
  earlier already allocates them — so the setter returned -10851
  (`kAudioUnitErr_InvalidPropertyValue`) every single time. The failure was
  logged and ignored, but it left the input unit unable to initialise, and
  because the node stays in the graph the whole engine then failed to start
  with -10875 (`kAudioUnitErr_FailedInitialization`). Playout died with it,
  though playout does not depend on the input device at all, and every API
  still reported success: `mic permission=true`, `startAudio=true`.

  Measured on a Mac↔Android p2p call: 0.2 packets/s of 32-byte DTX comfort
  noise from the Mac against the 50 packets/s of real Opus the phone was
  sending, with the Mac's jitter buffer growing past four seconds. After the
  fix both directions carry 50.6 and 50.7 packets/s with buffers steady at
  53 ms and 49 ms.

  Three parts: deallocate the input unit's render resources before setting the
  device; on failure fall back to the system default rather than insisting on a
  device the unit refused; and if the engine still will not start, rebuild it
  once from scratch, because a poisoned input unit stays in the graph and
  restarting the same engine fails identically.

### Note for macOS builders

`libveil_media.dylib` is gitignored and bundled from
`flutter/veil_media/macos/Frameworks/`, so a checkout that never runs
`macos/build_veil_media_dylib.sh` keeps whatever binary is already sitting
there. The copy on the machine where this was found was four days older than
the sources, and nothing in the build output said so.

## v0.4.0 — 2026-07-28

Feature release with security fixes. Two API changes make this a minor bump on
the 0.x line rather than a patch.

### Security

An audit of the transport, session and mesh layers found six defects. All are
fixed here, each with a regression test verified against the broken code.

- **Media injected into an encrypted call.** `dispatch_inbound_auto` decided
  whether a leg was encrypted from the packet's own leading bytes: anything not
  carrying the seal took the legacy passthrough straight to the receive
  callback. The relay path deliberately does not re-wrap media in a fresh
  ML-KEM envelope, so on that leg the seal is the only thing authenticating the
  sender, and the sender id on the Forward frame is not authenticated — anyone
  on the call path could drop raw RTP into a live call, past both the AEAD and
  the replay window. The cipher is now resolved from the registry before the
  branch, so the decision comes from our own state. Channels with no keys keep
  the legacy ingress unchanged.
- **Unbounded broadcast dedup set.** `BROADCAST_SEEN_CAP` gated the TTL sweep
  but never the insert, so a peer minting distinct keys faster than the 10 s TTL
  expired them grew the map without limit — and the O(n) sweep then ran on every
  frame while holding the dispatcher's route-cache write lock. The cap now
  evicts, batched so the scan amortises to O(1) per frame.
- **Reassembly fairness quota defeated two ways.** The per-sender caps were
  checked only when a transfer was created, so a sender could open its full slot
  allowance with 1-byte chunks and then grow each transfer until it owned the
  whole 64 MiB budget; and the quota was keyed on `sender_node_id`, a cleartext
  field of a relayed envelope. Byte quotas now bind on every insertion, and a
  second, deliberately looser quota is keyed on the authenticated previous hop.
- **Signed beacons were replayable for the skew window.** Accepting a beacon
  ends in an unconditional re-register of the source's link at the datagram's
  source address, and the only guard was a per-source rate window. A
  byte-identical capture re-sent from another address repointed the victim's
  link at the replayer for up to 120 s. Signed beacons now carry their
  authenticated content in a replay set for exactly that window.
- **Beacon per-subnet slot cap could stay stuck.** It refused a new address
  without first sweeping expired slots, unlike the global cap beside it, so an
  attacker holding 64 addresses in one /24 locked out every new address from
  that subnet — on a LAN mesh, that is the legitimate neighbours.
- **FFI handle generation escaped its field.** The slot counter is a `u32` but
  the token carries only 16 generation bits on 32-bit hosts, so after 65535
  reuses of one slot every token that slot issued failed validation for good.

### Added

- Anonymous sends spread a fragmented by-identity transfer across a service's
  own provider slots, and `AuthAppDeliver` can carry several reply blocks so a
  fragmented reply can spread too. Together these lift the single-relay ceiling
  on shared-folder throughput.
- Managed packet tunnels for Android, Apple, Windows and Linux, per-application
  VPN routing on Android, and oproxy failover preserved through the Apple
  tunnel.
- Explicit call-path hole punching with typed outcomes, direct-session
  re-establishment on network change, and tolerance for coordinators that
  predate punch tokens.
- Signed public-space DHT records; macOS window sharing; mid-call video bitrate
  retuning with sender-leg metrics.

### Changed

- **Breaking:** `AuthAppDeliver.reply_block: Option<ReplyBlock>` is now
  `reply_blocks: Vec<ReplyBlock>`. The presence byte became a count, so the
  encodings for zero and one block are byte-identical to before; only a genuine
  multi-block envelope differs. Capped at decode.
- **Breaking:** `EnvelopeChunkReassembler::add` takes the authenticated peer id.
- Relay entry verification and anonymous-send resolution are cached, and a
  stored record's signature is no longer verified twice.
- The Linux VPN helper validates its config by open handle rather than by path,
  and `O_NOFOLLOW` refuses a symlink at that path. It runs as root under pkexec
  while the path lives in a directory the invoking user controls, so the
  previous stat-then-read let that user swap what the two calls saw.

### Fixed

- SOCKS dialing is bounded so a silent proxy cannot wedge peer dialing, and the
  RTT probe table is bounded against growth from inbound frames.
- The Falcon private key is kept out of logs and freed memory.
- A service no longer resolves its own registration when it is the host.
- Assorted media and mobile-lifecycle fixes: ADM capture start failures are
  surfaced on both paths, stale realtime stream fallback is bounded, older
  packet-sizing ABIs are tolerated, dynamic-lookup imports stay out of the macOS
  dylib exports, and the QR scanner moved to Apple Vision.

`veilclient-ffi` remains on its independent 0.4.x ABI line, `veil-onion-stream`
on its 0.1.x line and `veil-vpn-helper` on its 0.1.x line.

## v0.3.1 — 2026-07-16

Corrective release. The v0.3.0 tag accidentally omitted a signed feature tail
that xVeil already depended on; this release restores that history while
retaining the Rust 1.97, Windows, and poisoned-lock fixes shipped in v0.3.0.

- Restored direct-P2P/relay call routing, full-frame VP8 transport, latency and
  media diagnostics, voice messages, video notes, and group-media support.
- Restored the iOS media plugin integration and mobile lifecycle fixes.
- Restored sovereign recovery, headless Dart/FFI support, and authenticated
  real-time transport APIs.
- Restored onion-provider isolation, capability negotiation, delivery retries,
  and the associated runtime hardening.
- Regenerated the feature-gated C header and aligned the restored tail with the
  Rust 1.97 warning policy across the workspace, embedded FFI, and simulations.

`veilclient-ffi` remains on its independent 0.4.x ABI line and
`veil-onion-stream` remains on its independent 0.1.x line.

## v0.3.0 — 2026-07-15

Feature release covering the signed `main` history after v0.2.0.

- Added the embedded, diskless node lifecycle and mobile FFI configuration
  path used by Flutter on Android, iOS, macOS, and Linux.
- Added authenticated offline mailbox sealing, relay replication, fetch/ACK,
  recovery, and sender verification across the Rust, C, and Dart APIs.
- Added reliable anonymous streams, low-latency media channels, and direct-P2P
  media with policy-controlled relay/onion routing.
- Added sovereign identity operations and cumulative-PoW nickname claim and
  resolution APIs.
- Hardened relay discovery, rendezvous registration, circuit recovery, queue
  pressure, and cold-start behavior; leaf deployments are relay-capable by
  default, with operational playbooks for staged rollout.
- Updated `anyhow` to 1.0.103, `crossbeam-epoch` to 0.9.20, and
  `quinn-proto` to 0.11.15, and aligned Android builds on API 24.
- Restored the zero-warning Rust 1.97 gate and made the Unix-only TCP MSS
  clamp a safe no-op on Windows.

`veilclient-ffi` remains on its independent 0.4.x ABI line and the new
`veil-onion-stream` crate remains on its independent 0.1.x line.

## v0.2.0 — 2026-06-14

Minor release. Bundles everything on `main` since v0.1.1 (≈330 commits) plus the
2026-06-14 audit-remediation batch below. **Breaking** vs v0.1.1 (hence the
minor bump, pre-1.0 semver):

- **FFI ABI** — all caller-supplied text inputs migrated to the explicit
  `(ptr, len)` C ABI; the deprecated NUL-terminated phrase entry-points were
  removed. `veilclient-ffi` is at 0.4.0. Regenerate bindings against the shipped
  `veil_ffi.h`.
- **Config** — the dead `gateway_failover_delay_secs` knob was removed; configs
  that set it must drop the key (strict validation rejects unknown keys).
- **Flutter plugin** — `connect` / `restoreIdentity` / stream `read` now run on
  a worker isolate (ANR fix); Dart bindings moved to the explicit-length ABI.

Auto-update: `min_compatible_version = 0.1.1` (the updater swaps the binary;
any install ≥ 0.1.1 may apply this update).

### Audit-remediation batch 2026-06-14 (full-project audit + external report merge)

A full-project security/quality audit cross-validated against an external
report. Validated findings fixed brick-by-brick (clippy `-D warnings` + tests
each commit); already-handled items and false positives recorded, design-heavy
items deferred with a re-open trigger (see `TASKS.md`).

- **lazy-miner never terminates** (F-CRYPTO-1/2) — the background nonce miner
  ground a core indefinitely toward an unreachable difficulty cap (~40% idle
  CPU). Added a full-2³²-nonce-space exhaustion guard + single-sourced the cap
  default (was a hardcoded 64); testnet idle CPU dropped from ~40% to <1%.
- **DHT dead code + foot-gun** (DHT F1/F2/F3) — deleted three unused network
  methods (one returned an *unverified* value), an always-false replica-store
  disjunct, and corrected iterative-filter doc-drift.
- **introduce decode hardening** (Anon F3) — `IntroducePayload::decode` now
  requires exact length, rejecting smuggled trailing bytes.
- **precise rendezvous logging** (Anon F4) — a known-cookie replay/drop is no
  longer mislabelled `cookie_unknown`; the anti-probe signal fires only on a
  genuinely unrecognised cookie.
- **onion path diversity** (M-1) — onion middle-hops and the non-pinned
  rendezvous relay are now drawn at random (was deterministic, concentrating
  traffic and making paths predictable); operator-pinned relays stay ordered.
- **reload-zombie guard** (M-2) — config reload now dry-runs each listener's
  transport URI + context *before* tearing tasks down, closing an
  online-but-dead state on a malformed listen config.
- **interrupt-flag race** (F-CRYPTO-3) — the Ctrl-C PoW-interrupt flag and its
  handler are now installed atomically (single `get_or_init`), so a concurrent
  first-call can't decouple them.
- **obfs4 handshake over-read** (obfs4 F2) — documented the no-pipeline
  invariant + debug-assert it; the truncate path can no longer silently drop
  bytes if framing ever changes.
- **misc** — FFI test CString leak reclaimed; ticket fast-path
  `verified_membership_cert` comment corrected (IPC-status completeness, not a
  security gap).

## Audit batch 2026-06-02 (workspace security + code-quality)

Full-workspace audit of `veil-*` + `veilcore` + `veilclient`,
cross-referenced with a second independent audit report; the union of confirmed
findings was fixed. **Two wire-format changes this batch** (unlike K–P): the
obfs4 ntor handshake shrank by 8 bytes (C-01) and `DeliveryStatusPayload` grew
from 33 to 65 bytes (C-09) — see the per-finding notes.

- **C-01 obfs4 anti-DPI** (`04332d3`) — removed the plaintext 8-byte timestamp
  from the obfs4 ntor handshake (a static DPI distinguisher) and bound the
  epoch-hour into the handshake MAC instead; the receiver accepts a small window
  of candidate epochs for clock skew. `HANDSHAKE_MIN_BYTES` shrank by 8.
- **C-02 / dead code** (`c438de6`) — deleted unused `veil-obfs4::tls_prefix`
  (200 LOC, wired into no transport) and three doc-only `veilcore::node`
  modules (`e2e` / `util` / `battery`).
- **C-03 mesh beacon secure-by-default** (`c7fc064`) — `require_signed_beacons`
  now defaults **true** (unsigned beacons dropped, closing on-link
  gateway-injection / neighbor-redirect); role flags are no longer advertised
  unless the new `advertise_role_in_beacon` is set (default false), so a passive
  on-link observer can't fingerprint gateways/relays.
- **C-04 exit-proxy SSRF** (`fe462fa`) — `is_forbidden_destination` now also
  rejects IPv4-compatible `::x.x.x.x` and CGNAT `100.64.0.0/10` destinations
  (the `::x.x.x.x` form is non-routable on modern Linux; CGNAT was the routable
  residual).
- **C-06 FIND_VALUE node-ids-only** (`c438de6`) — the closest-nodes fallback no
  longer inlines transports; the requester re-resolves via `ResolveTransport`,
  closing the value-lookup routing-graph leak (matching FIND_NODE V2). Guarded by
  a 64-node linear-chain regression (`dc73958`) proving endpoint discovery still
  converges with node-id-only responses.
- **C-09 authenticated DELIVERED ACK** (`3723371`, `cf766af`) — the recipient
  now MACs the `content_id` under a per-message ACK key derived from the E2E
  ML-KEM shared secret (`veil_e2e::derive_ack_key`); the originator credits
  delivery reputation only when the MAC verifies, so an on-path relay can no
  longer forge ACKs to inflate a peer's reputation. `DeliveryStatusPayload`
  33 → 65 bytes (the 32-byte MAC; all-zero on non-E2E / legacy, which earns no
  reputation).
- **C-10 bootstrap dial cap** (`596eef8`) — `MAX_BOOTSTRAP_SEEDS_PER_SOURCE = 32`
  on both the HTTPS and DNS seed loops (startup-amplification / DoS bound).
- **C-12 secret redaction** (`596eef8`) — `IdentityConfig` / `MetricsConfig`
  `Debug` impls no longer print key material.
- **C-14 PSK at-rest** (`596eef8`) — PSK files written `0600` via atomic
  write-then-rename.
- **C-15 pairing document verification** (`3b30cf2`) — the pairing target now
  runs `verify_identity_document` on the received document (node_id↔master
  binding + the master-cert chain over the appended subkeys), not just a node_id
  match; `PairingTarget` carries `now_unix` for the validity-window check.
- **C-16 hybrid verify** (`fe462fa`) — Ed25519+Falcon hybrid verify arms delegate
  to `veil_crypto::verify_message` instead of an open-coded path.
- **U1 hybrid DELETE** (`fe462fa`) — DHT `handle_delete` accepts all wire algos
  (0–4) via `SignatureAlgorithm::from_wire_byte`; the DeletePayload pubkey cap is
  `MAX_SIGNATURE_PUBKEY_BYTES` (was the ML-KEM cap).
- **U2 durable-snapshot scope** (`59cec93`) — the DHT JSON value snapshot writes
  the hot tier only when the cold tier is durable (RocksDB), avoiding a redundant
  re-dump of already-persisted records; it still takes a full snapshot for the
  in-memory cold tier.
- **U3 IPC stream window** (`fe462fa`) — the initial stream window is clamped to
  `MAX_STREAM_INITIAL_WINDOW = 16 MiB` (peer-driven memory-DoS bound).
- **U4 config round-trip** (`fe462fa`) — fixed `SessionConfig::is_default` so
  non-default session knobs survive a serialize → deserialize cycle.

Docs synced in `ab8de0e` (config-reference, ARCHITECTURE_FULL, protocol-spec;
en + ru).

## Audit batch 2026-05-25 (Phases K — P)

Cross-audit follow-up: 26 findings closed, 10 verified false positives,
2 documented-design choices. No new wire-protocol bumps; all changes
are defensive hardening visible only on adversary-shaped input.

- **Phase K** (`a208737`) — gitignore stend secrets; clippy `await_holding_lock`
  attributes on phase650b serialization tests.
- **Phase L** (`3d698f9`) — DHT `find_value` filter consistency with `find_node`;
  Argon2 product cap `MAX_KDF_PRODUCT_KIB = 256 GiB·iter`; admin request
  DoS cap `MAX_ADMIN_REQUEST_BYTES = 64 KiB`; verified e2e ML-KEM HKDF
  binding already covers `dst_id` (audit FP).
- **Phase M** (`705a9ce`) — 8 medium/low findings: Falcon-512 pk size
  invariant via unconditional check; pair_transport frame-oversized
  runtime guard; cursor `read_array<N>` checked_add; obfs4 compile-time
  invariants + pad-len comment rewrite; lookup_cache TTL operator unify;
  identity/verify tautological magic check removed; AppHandle::into_split
  preserves inbound_streams_rx.
- **Phase N** (`c388b19`) — anycast per-record TTL enforcement on resolve:
  `TieredStore::get_with_meta` exposing inserted_at; `resolve_internal`
  filters expired records.
- **Phase O** (`0a8ff0c`) — signed anycast IPC advertise: daemon auto-signs
  anycast records via `SovereignIdentity::ed25519_signing_key()`.
- **Phase P** (`56a76b1`) — 4 defense-in-depth fixes:
  `MetricsConfig` deny_unknown_fields; bootstrap clock-broken fail-closed;
  FCM `expires_in` clamped to `[60, 7200] s`; update-manifest `issuer_pk`
  per-algorithm caps (Ed25519=128 / Falcon-512=1280 / Hybrid=1408 B).

## Wave 1: Scalable Routing (Epics 294-323)

- **294** DHT-routed forwarding: RecursiveRelay O(log N) hop delivery; gossip TTL reduced to 2
- **300** Adaptive routing parameters: K, TTL, fan-out, cache size derived from estimated network size N
- **301** Gossip suppression: proactive gossip replaced by reactive DHT forwarding
- **302** Session pooling: max_concurrent 65K; tx_queue_depth 1024; session hibernate + LRU eviction
- **303** Tiered DHT store: hot/cold HashMap tiers; configurable max_store_entries (1M default)
- **304** Adaptive PoW: epoch-based difficulty; VDF alternative; backward-compatible priority tiers
- **305** Protocol versioning: forward-compatible dispatch; TLV extension; MIN_CORE_ROUTER_MINOR
- **310** Core role with K=40, full routing table, sketch buckets for far keyspace
- **311** Proximity-aware routing: Vivaldi bias in iterative lookup; RTT-based forward scoring
- **312** Compact routing state: sketch buckets (1 contact) for far k-buckets; Core enables at threshold 128
- **313** Mailbox sharding: shard_key-based replica selection; global 100K message cap
- **320** DHT keyspace sharding: 256 shards, 16 per node; shard-aware STORE filtering; rebalancing on join/leave
- **321** Bandwidth-aware transit: congestion backpressure (>78% → drop); adaptive epidemic fan-out
- **322** Reputation system: uptime + relays + vouches; transit gate (200 points); DHT attestation wire format
- **323** Memory budget manager: 256MB default; priority-based component eviction

## Security Hardening (Epics 172-174)

- **172** Sybil/Eclipse/Flood/Replay/Spoofing mitigations
- **173** Mailbox quota fixes (store_forward bypass, quota release)
- **174** Peer nonce auto-update on re-mine

## Code Quality (Epic 306)

- **306** Full codebase audit: 2 CRITICAL (key leak in Debug output) fixed; 3 MEDIUM accepted
