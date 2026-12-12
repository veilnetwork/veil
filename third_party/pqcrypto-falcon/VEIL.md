# Falcon binding for Veil

Extracted from crates.io pqcrypto-falcon 0.4.1, SHA-256
`01a0e72acca23e8bc9886f26396adbc1a2c71fc0b841723415ee245cdc5b395c`.
Includes the Rust wrappers, build script, common headers and the four
Falcon implementations with their licenses. PQClean code is unchanged.
The bindings are used under Apache-2.0.

RUSTSEC-2026-0651 concerns the unchecked detached signature length
in the optional Serde decoder. Remove the Serde dependencies, features
and derives in all four variants. Received signatures must go through
the checked `DetachedSignature::from_bytes` constructor. Keep the existing
Falcon encoding for interoperability with previously issued identities.
