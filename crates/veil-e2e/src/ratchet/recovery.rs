//! Live proof for authenticated restarts whose calendar order is ambiguous.
//! The challenge is authenticated by a subkey of a rejected frame's secret
//! ACK key. Only the sender still holding that pending initiation can bind
//! the nonce into the AEAD of a subsequent frame. Nothing here resets a root.
use super::*;
use crate::Instant;
use std::time::Duration;

pub(super) const CONFIRM: u8 = 2;
const TTL: Duration = Duration::from_secs(120);
const DOMAIN: &[u8] = b"veil/pqxdh/restart-confirm/v1";
const MAC_CONTEXT: &str = "Veil PQXDH restart challenge key v1";
const WINDOW: usize = 8;
const IDS: usize = 32;
const SIZE: usize = IDS + 16 + 32;

pub(super) fn bind(ad: &mut Vec<u8>, nonce: &[u8; 16]) {
    ad.extend_from_slice(DOMAIN);
    ad.extend_from_slice(nonce);
}

struct Offer {
    started: Instant,
    nonce: [u8; 16],
    prologue: blake3::Hash,
    packet: blake3::Hash,
    wire: Vec<u8>,
    tried: bool,
}

#[derive(Default)]
pub(super) struct Recovery {
    // Volatile, bounded and only allocated for active handshakes.
    recent: std::collections::VecDeque<(Instant, Zeroizing<[u8; 32]>)>,
    echo: Option<(Instant, [u8; 16])>,
    offer: Option<Box<Offer>>,
}

impl Recovery {
    pub(super) fn clear_offer(&mut self) {
        self.offer = None;
    }

    pub(super) fn remember(&mut self, plaintext: &[u8]) {
        if let Some(ack) = plaintext.get(..ACK_KEY_LEN) {
            if self.recent.len() == WINDOW {
                self.recent.pop_front();
            }
            self.recent.push_back((
                Instant::now(),
                Zeroizing::new(blake3::derive_key(MAC_CONTEXT, ack)),
            ));
        }
    }

    pub(super) fn echo(&self) -> Option<[u8; 16]> {
        self.echo
            .filter(|(at, _)| at.elapsed() < TTL / 2)
            .map(|(_, n)| n)
    }

    pub(super) fn issue(
        &mut self,
        key: ConversationKey,
        payload: &[u8],
        blob: &[u8],
        plaintext: &[u8],
    ) {
        let Some(ack) = plaintext.get(..ACK_KEY_LEN) else {
            return;
        };
        let prologue = blake3::hash(&blob[..PQXDH_PROLOGUE_LEN]);
        // A lost response must not invalidate another in-flight proof.
        let (started, nonce, tried) = self
            .offer
            .as_ref()
            .filter(|o| o.started.elapsed() < TTL && o.prologue == prologue)
            .map(|o| (o.started, o.nonce, o.tried))
            .unwrap_or_else(|| {
                let mut n = [0; 16];
                OsRatchetRng.fill_bytes(&mut n);
                (Instant::now(), n, false)
            });
        // Only the two instance IDs already present on the original packet.
        // Never expose the sovereign identity in the clear to the relay.
        let mut wire = Vec::with_capacity(SIZE);
        wire.extend_from_slice(&key.peer_instance_id);
        wire.extend_from_slice(&key.local_instance_id);
        wire.extend_from_slice(&nonce);
        let secret = Zeroizing::new(blake3::derive_key(MAC_CONTEXT, ack));
        wire.extend_from_slice(blake3::keyed_hash(&secret, &wire).as_bytes());
        self.offer = Some(Box::new(Offer {
            started,
            nonce,
            prologue,
            packet: blake3::hash(payload),
            wire,
            tried,
        }));
    }

    pub(super) fn matches(&self, nonce: Option<[u8; 16]>, blob: &[u8]) -> bool {
        self.offer.as_ref().is_some_and(|o| {
            Some(o.nonce) == nonce
                && o.started.elapsed() < TTL
                && o.prologue == blake3::hash(&blob[..PQXDH_PROLOGUE_LEN])
        })
    }

    pub(super) fn try_once(&mut self, nonce: Option<[u8; 16]>, blob: &[u8]) -> bool {
        if nonce.is_none() || !self.matches(nonce, blob) {
            return false;
        }
        self.offer
            .as_mut()
            .is_some_and(|o| !std::mem::replace(&mut o.tried, true))
    }
}

impl RatchetStore {
    /// Only a cryptographically opened, refused restart can produce feedback.
    pub fn restart_challenge(&self, peer: [u8; 32], payload: &[u8]) -> Option<Vec<u8>> {
        let (peer_instance_id, local_instance_id) = payload_instances(payload)?;
        let key = ConversationKey {
            peer_node_id: peer,
            peer_instance_id,
            local_instance_id,
        };
        let packet = blake3::hash(payload);
        let mut g = self.lock();
        let offer = g.entries.get_mut(&key)?.recovery.offer.as_mut()?;
        if offer.packet != packet || offer.started.elapsed() >= TTL || offer.wire.is_empty() {
            return None;
        }
        Some(std::mem::take(&mut offer.wire))
    }

    /// The addressing fields are only a lookup hint. Verify the per-frame MAC
    /// even for direct connections. A replay cannot delete a conversation.
    pub fn accept_restart_challenge(&self, wire: &[u8]) -> bool {
        if wire.len() != SIZE {
            return false;
        }
        let (msg, tag) = wire.split_at(SIZE - 32);
        let tag = blake3::Hash::from_bytes(tag.try_into().unwrap());
        // The store is bounded. An instance collision alone cannot select
        // a root: the ACK secret belongs to the exact sealed conversation.
        for (key, entry) in self.lock().entries.iter_mut() {
            if key.local_instance_id != msg[..16]
                || key.peer_instance_id != msg[16..IDS]
                || entry.pending_prologue.is_none()
            {
                continue;
            }
            let state = &mut entry.recovery;
            if state
                .recent
                .iter()
                .any(|(at, k)| at.elapsed() < TTL && blake3::keyed_hash(k, msg) == tag)
            {
                state.recent.clear();
                state.echo = Some((Instant::now(), msg[IDS..].try_into().unwrap()));
                return true;
            }
        }
        false
    }
}
