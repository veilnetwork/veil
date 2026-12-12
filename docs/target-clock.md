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

## Boundary for future publication work

A portable device delegation remains subject to its issuer's validity
policy. Never pass a storage peer's time to the delegation verifier.
For a storage lease, bind a separate signed receipt to the network, storage
key, record digest, version, fresh challenge and maximum duration. Track
elapsed time locally. Replication must preserve the remaining lifetime and
must never restart a full lease on read. Reject rollback of previously
observed versions even when a replica reports an earlier date.

A cold verifier with no trustworthy elapsed history cannot establish an
absolute expiry from an arbitrary peer. Requiring a fresh authorization
from the issuer in that case changes offline availability. This is a
separate protocol decision. The rendezvous probe does not implement leases
or alter publication or identity verification.
