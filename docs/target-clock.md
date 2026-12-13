# Time scoped to one target

## Ephemeral rendezvous

Call `NodeRuntime::request_rendezvous_endpoint_on_target_clock` when the
target supports the clock probe. The existing method retains its legacy
behavior. Relays forward both queries as RENDEZVOUS_REQUEST. An old target
can discard the short probe and the caller will see a timeout.

1. Send the exact bytes `veil-rendezvous-clock:v1` under a fresh random
   128-bit recursive query ID. Only a target with a rendezvous controller
   answers. Existing admission limits apply. No listener is allocated.
2. The response payload contains the same prefix followed by eight bytes of
   big-endian Unix seconds. The ordinary recursive signature covers query ID
   and payload. The pending request accepts only the exact target key hash.
3. Reject round trips over five seconds. Mine and sign the endpoint request
   using the reported seconds. Use a fresh query ID for the actual grant.
4. Verify the grant under the same target key and expected requester. Charge
   the whole elapsed interval since starting the probe, rounded up, including
   suspend, against the grant. Reject overflow and stale samples. The returned
   expiry belongs to the target. Dial immediately. The target enforces its
   own listener lifetime.

The sample lives in one async invocation. No node count, voting, persistent
offset, system clock adjustment or certificate authority is involved.
The target can misreport its clock or jump during the operation, causing
failure at that target. A signature authenticates the statement only.

## Identity document and delegated key storage

Each connected replica holder handles its own grant. One live holder
is sufficient. The publisher runs exchanges concurrently with a four
second deadline per holder. Ordinary STORE remains available for older
nodes. The holder does not require the publisher to adopt its clock.

1. The publisher sends a direct probe with the canonical key and document
   digest. The holder signs the query ID and its reply including a missing
   flag, both transport IDs, digest, random nonce and its own one-hour
   interval. Only one challenge fingerprint per connection is retained.
2. The publisher authenticates the exact holder, checks the document again
   and signs the challenge, signer index and hash of the length-prefixed
   ML-KEM and relay records under the v2 storage domain. Either record
   may be absent. A pending mailbox epoch cannot be published. If missing,
   include the document when it fits the query limit. Larger documents
   require ordinary STORE first.
3. The holder consumes the challenge within five seconds including suspend.
   It verifies the signature, document and device authority independently.
   First placement observes normal admission, identity and origin quotas,
   canonical key and revocation rules. If configured witnesses are offline,
   a holder may use its own date for storage in an empty slot only. This
   cannot displace another version or trigger an authorization update.
   Each child signature must belong to the same device as the grant.
   The instance ID must match that device. A child write compares the
   current parent under lock and cannot replace another key version.
   Renewal preserves the original byte charge. The signed acknowledgement
   names the fingerprint. Reconnect invalidates outstanding challenges.
4. Retention uses elapsed age, charging the challenge round trip. Forwarded
   copies carry their age. Re-reading or forwarding an identical document
   cannot restart the lease. Legacy replicas can lose the age on forwarding.

## Restart without a fresh witness sample

The mailbox seed is derived locally. A device can remember its last
confirmed rotation number in an authenticated checkpoint. This is separate
from the local-calendar checkpoint, with distinct filenames, storage keys
and MAC domains. Embedded nodes wait for a durable host acknowledgment
before using a new rotation. A missing sample can restore the confirmed
key, never an unacknowledged proposal or a provisional epoch. An older
sample cannot roll back a confirmed epoch for the same rotation period.

When the publisher lacks a fresh date, the independent lease can carry
keys restricted to the signed parent window. Only the issuer determines
that window. Verification still checks the effective intersection of
document, device and child validity. No holder-supplied calendar value
is written into a portable key or a local clock checkpoint.

## Authority boundary

A storage signature cannot issue or extend a portable device delegation.
The verifier still applies its own certificate policy, including configured
witness requirements. A cold verifier without trustworthy elapsed history
cannot establish absolute expiry from an arbitrary peer. Storage success
alone does not establish that peers will accept a device or its ML-KEM key.

## Reaching a single holder during an outage

When the configured time sources cannot agree, a direct transport key
whose hash matches the advertised node ID can still bootstrap a session.
Both endpoints must negotiate the fresh two-key challenge. Signatures and
the transcript are checked. The verifier lacking time returns no validated
sovereign identity, so the session cannot populate its delegated identity
cache. A transport claiming someone else's node ID still needs a currently
valid delegation. Legacy proofs still need time. A confirmed expiry never
activates the transport-only fallback.

New child signatures are capped at 30 days and at the parent expiry. If
the publisher lacks a date and has no reusable record, that window starts
at the later of the parent and device issuance dates. A holder cannot
select a future validity window for another verifier.

## Short interruptions during device operations

A configured node or host worker can leave one live authenticated time
sample for the next device operation in the same process. Provisioning,
renewal, linking, adoption and revocation require the exact same network
scope and ordered set of key and address pairs. Independent node admission
still starts with its own evidence. The shared slot holds no profile
material. A restored on-disk checkpoint cannot populate it.

Workers use the original elapsed observation. After 30 seconds the worker
tries to refresh. During an outage, the uncertainty grows and the sample
expires ten minutes after the exchange, including time spent suspended.
Repeated reads cannot move that deadline. Without usable evidence the
worker returns the publication time error before changing the document.

## Initial master signature with one reachable endpoint

Initial provisioning uses a fresh directory. It queries the configured
three pins in parallel. An agreeing pair supplies ordinary evidence.
If only one authenticated response arrives after all attempts settle,
the master can use it once to date a fresh device document. Two conflicting
readings without an agreeing pair fail. The original eight-second deadline
includes the final document check. The single reply never enters a clock
cache, a checkpoint, renewal, device enrollment or verification of a peer.

A dishonest sole responder can give the owner a date that other verifiers
reject. The owner still needs the master secret to sign. Each verifier
enforces its own validity checks. A successful local signature alone does
not promise network admission.

## Initial mailbox and first rotation

With one reply, provisioning also writes a device-authenticated marker
bound to the exact signed identity document. The runtime can derive an
initial mailbox seed in a separate KDF domain when there is no confirmed
checkpoint or pending proposal. An embedded runtime also needs a successful
empty read from the vault. A failed read cannot authorize this fallback.
The provisional key stays private.

The first acknowledged rotation records the initial predecessor under
the authenticated VMI1 header. During the remaining overlap, a restart
can still decrypt messages sealed to that first key. Subsequent rotations
use VME1 and restore the preceding numeric epoch. Neither record supplies
calendar evidence for peer authentication.

## Locating publication services without bundled endpoints

For direct, public production discovery, the host may configure each time
key with a Veil transport node ID instead of an address. The scope and the
three ordered pairs are local trust anchors. Discovery cannot add a key.
The host supplies the actual mined identity, transport PSK and explicit
source flags to `veil_discover_publication_routes` on a worker thread.

Only the permanent production label is read. No announcement is published.
The client samples at most eight distinct public candidates per source on
the advertised obfs4 port 5556. A successful outbound session handshake
and the transport public key hash select a single time key for port 17996
on the same IP. A relay returning unrelated announcements does not cancel
the independent Mainline lookup. No date is consumed during discovery.
The certificate worker still challenges each configured key separately.

With public discovery disabled the host retains the pins without addresses.
Unreachable pins stay in the set. One response can support initial signing,
but cannot authorize a peer, enlarge a lifetime or renew an existing
delegation. The per-holder grants above do not require multiple replicas.
