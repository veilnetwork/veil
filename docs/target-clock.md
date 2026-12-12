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

## Identity document storage

Each connected replica holder handles its own grant. One live holder
is sufficient. The publisher runs exchanges concurrently with a four
second deadline per holder. Ordinary STORE remains available for older
nodes. The holder does not require the publisher to adopt its clock.

1. The publisher sends a direct probe with the canonical key and document
   digest. The holder signs the query ID and its reply including a missing
   flag, both transport IDs, digest, random nonce and its own one-hour
   interval. Only one challenge fingerprint per connection is retained.
2. The publisher authenticates the exact holder, checks the document again
   and signs the challenge with the active device key under a separate
   domain. If missing, include the document when it fits the query limit.
   Larger documents require ordinary STORE first.
3. The holder consumes the challenge within five seconds including suspend.
   It verifies the signature, document and device authority independently.
   First placement observes normal admission, identity and origin quotas,
   canonical key and revocation rules. If configured witnesses are offline,
   a holder may use its own date for storage in an empty slot only. This
   cannot displace another version or trigger an authorization update.
   Renewal compares the exact bytes
   and preserves the original byte charge. The signed acknowledgement
   names the fingerprint. Reconnect invalidates outstanding challenges.
4. Retention uses elapsed age, charging the challenge round trip. Forwarded
   copies carry their age. Re-reading or forwarding an identical document
   cannot restart the lease. Legacy replicas can lose the age on forwarding.

## Authority boundary

A storage signature cannot issue or extend a portable device delegation.
The verifier still applies its own certificate policy, including configured
witness requirements. A cold verifier without trustworthy elapsed history
cannot establish absolute expiry from an arbitrary peer. Storage success
alone does not establish that peers will accept a device or its ML-KEM key.
