//! Veil network cryptographic primitives.
//!
//! extraction from `veilcore`. Pure crypto with no
//! cfg-layer or proto-layer dependencies — depends only on
//! veil-types, veil-util, veil-error.

pub mod identity;
pub mod identity_fingerprint;
pub mod kex;
pub mod key_blinding;
#[cfg(not(target_arch = "wasm32"))]
pub mod nickname;
pub mod pair_oob;
#[cfg(not(target_arch = "wasm32"))]
pub mod pow;
pub mod session_cipher;
pub mod session_kdf;
#[cfg(not(target_arch = "wasm32"))]
pub mod signature;
pub mod space_discovery;
#[cfg(not(target_arch = "wasm32"))]
pub mod types;
pub mod wake_hmac;
pub mod x3dh;

#[cfg(not(target_arch = "wasm32"))]
pub use pow::{
    DEFAULT_POW_DIFFICULTY, DEFAULT_POW_TIMEOUT_SECS, PowParams, PowProgress, PowResult, PowScore,
    PowStopReason, available_thread_count, default_nonce_base64, pow_score, reset_interrupt_flag,
    search_nonce,
};
#[cfg(not(target_arch = "wasm32"))]
pub use signature::{
    GeneratedKeyPair, ed25519_keypair_from_seed, generate_ed25519_signing_key, generate_keypair,
    sign_message, verify_message,
};
#[cfg(not(target_arch = "wasm32"))]
pub use types::{Base64Nonce, Base64PrivateKey, Base64PublicKey};
