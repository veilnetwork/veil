//! Pace this node's own best-effort background records across all neighbors.
//! Independent of calls, remote priorities and forwarded traffic.
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::AbortHandle;
use tokio::time::Instant;
use veil_types::NodeIdBytes;

use crate::tx_registry::SessionTxRegistry;

const BYTES_PER_SECOND: usize = 8192;
const MAX_PENDING_BYTES: usize = 512 * 1024;
const MAX_PENDING_FRAMES: usize = 64;
const MAX_WAIT: Duration = Duration::from_secs(60);

/// Local progress only: never implies a wire or remote storage receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LocalReplicationStatus {
    Pending = 0,
    OutboxAdmitted = 1,
    Expired = 2,
    RegistrationEnded = 3,
    OutboxRefused = 4,
    Cancelled = 5,
}

#[derive(Clone, Debug)]
pub struct LocalReplicationReceipt(Arc<AtomicU8>);

impl LocalReplicationReceipt {
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicU8::new(
            LocalReplicationStatus::Pending as u8,
        )))
    }

    pub fn status(&self) -> LocalReplicationStatus {
        match self.0.load(Ordering::Acquire) {
            0 => LocalReplicationStatus::Pending,
            1 => LocalReplicationStatus::OutboxAdmitted,
            2 => LocalReplicationStatus::Expired,
            3 => LocalReplicationStatus::RegistrationEnded,
            4 => LocalReplicationStatus::OutboxRefused,
            _ => LocalReplicationStatus::Cancelled,
        }
    }

    pub(crate) fn guard(&self) -> ReplicationCompletion {
        ReplicationCompletion(self.clone())
    }
}

/// If the worker is aborted or the queue is dropped, no pending receipt
/// can live forever. Untracked/coalesced publication keeps its old behavior.
pub(crate) struct ReplicationCompletion(LocalReplicationReceipt);
impl ReplicationCompletion {
    fn finish(&self, status: LocalReplicationStatus) {
        let _ = self.0.0.compare_exchange(
            LocalReplicationStatus::Pending as u8,
            status as u8,
            Ordering::Release,
            Ordering::Relaxed,
        );
    }
}
impl Drop for ReplicationCompletion {
    fn drop(&mut self) {
        self.finish(LocalReplicationStatus::Cancelled);
    }
}

struct Record {
    peer: NodeIdBytes,
    payload: Mutex<Option<Payload>>,
}

struct Payload {
    registration: Option<u64>,
    generation: u64,
    bytes: Vec<u8>,
    queued_at: Instant,
    permit: OwnedSemaphorePermit,
    completion: Option<ReplicationCompletion>,
}

#[derive(Debug)]
struct Worker {
    sender: mpsc::Sender<Arc<Record>>,
    abort: AbortHandle,
    pending: HashMap<(NodeIdBytes, [u8; 32]), Weak<Record>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

#[derive(Debug)]
pub(crate) struct LocalReplication {
    runtime: Option<tokio::runtime::Handle>,
    worker: Mutex<Option<Worker>>,
    bytes: Arc<Semaphore>,
}

impl Default for LocalReplication {
    fn default() -> Self {
        Self {
            runtime: tokio::runtime::Handle::try_current().ok(),
            worker: Mutex::default(),
            bytes: Arc::new(Semaphore::new(MAX_PENDING_BYTES)),
        }
    }
}

impl LocalReplication {
    pub(crate) fn enqueue(
        &self,
        registry: Weak<RwLock<SessionTxRegistry>>,
        peer: NodeIdBytes,
        registration: Option<(u64, ReplicationCompletion)>,
        publication: Option<([u8; 32], u64)>,
        bytes: Vec<u8>,
        dropped: Arc<AtomicU64>,
    ) -> bool {
        let (registration, completion) = registration.unzip();
        let Ok(cost) = u32::try_from(bytes.len().max(1)) else {
            return false;
        };
        let mut worker = self.worker.lock().unwrap_or_else(|p| p.into_inner());
        if worker.as_ref().is_none_or(|w| w.sender.is_closed()) {
            // Synchronous maintenance/FFI callers can use the node's captured
            // runtime even when their thread is not inside a Tokio task.
            let Some(runtime) = tokio::runtime::Handle::try_current()
                .ok()
                .or_else(|| self.runtime.clone())
            else {
                return false;
            };
            let (sender, receiver) = mpsc::channel(MAX_PENDING_FRAMES);
            let task = runtime.spawn(drain(registry, receiver, dropped));
            *worker = Some(Worker {
                sender,
                abort: task.abort_handle(),
                pending: HashMap::new(),
            });
        }
        let worker = worker.as_mut().unwrap();
        debug_assert!(completion.is_none() || publication.is_none());
        let key = publication.map(|(key, _)| (peer, key));
        let generation = publication.map_or(0, |(_, generation)| generation);
        if let Some(key) = key {
            worker
                .pending
                .retain(|_, record| record.strong_count() != 0);
            if let Some(record) = worker.pending.get(&key).and_then(Weak::upgrade) {
                let mut pending = record.payload.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(payload) = pending.as_mut() {
                    if generation < payload.generation {
                        // A slower signer may finish after the newer batch.
                        return true;
                    }
                    // Update a queued slot in place. It keeps its position and
                    // can be replaced even if there are no free frame slots.
                    let reserved = payload.permit.num_permits();
                    let cost = cost as usize;
                    if cost > reserved {
                        let Ok(extra) = Arc::clone(&self.bytes)
                            .try_acquire_many_owned((cost - reserved) as u32)
                        else {
                            return false;
                        };
                        payload.permit.merge(extra);
                    } else if cost < reserved {
                        drop(payload.permit.split(reserved - cost));
                    }
                    payload.registration = registration;
                    payload.generation = generation;
                    payload.bytes = bytes;
                    payload.queued_at = Instant::now();
                    return true;
                }
            }
        }
        let Ok(permit) = Arc::clone(&self.bytes).try_acquire_many_owned(cost) else {
            return false;
        };
        let record = Arc::new(Record {
            peer,
            payload: Mutex::new(Some(Payload {
                registration,
                generation,
                bytes,
                queued_at: Instant::now(),
                permit,
                completion,
            })),
        });
        if worker.sender.try_send(record.clone()).is_err() {
            return false;
        }
        if let Some(key) = key {
            worker.pending.insert(key, Arc::downgrade(&record));
        }
        true
    }
}

async fn drain(
    registry: Weak<RwLock<SessionTxRegistry>>,
    mut records: mpsc::Receiver<Arc<Record>>,
    dropped: Arc<AtomicU64>,
) {
    let mut ready = Instant::now();
    while let Some(record) = records.recv().await {
        tokio::time::sleep_until(ready).await;
        let payload = record
            .payload
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .unwrap();
        let now = Instant::now();
        if now.saturating_duration_since(payload.queued_at) > MAX_WAIT {
            dropped.fetch_add(1, Ordering::Relaxed);
            if let Some(completion) = &payload.completion {
                completion.finish(LocalReplicationStatus::Expired);
            }
            continue;
        }
        let cost = payload.bytes.len().max(1);
        let result = {
            let Some(registry) = registry.upgrade() else {
                return;
            };
            let guard = registry.read().unwrap_or_else(|p| p.into_inner());
            if payload
                .registration
                .is_some_and(|expected| guard.live_registration(&record.peer) != Some(expected))
            {
                LocalReplicationStatus::RegistrationEnded
            } else if guard.send_to(
                &record.peer,
                veil_proto::priority::BACKGROUND,
                payload.bytes,
            ) {
                LocalReplicationStatus::OutboxAdmitted
            } else {
                LocalReplicationStatus::OutboxRefused
            }
        };
        if let Some(completion) = &payload.completion {
            completion.finish(result);
        }
        // Actual emission time, not planned deadlines: a stalled executor must
        // not release accumulated catch-up credit as another publication burst.
        if result == LocalReplicationStatus::OutboxAdmitted {
            ready = Instant::now() + Duration::from_secs_f64(cost as f64 / BYTES_PER_SECOND as f64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame_outbox::FrameOutbox;
    use veil_proto::priority::{BACKGROUND, INTERACTIVE};

    fn setup() -> (Arc<RwLock<SessionTxRegistry>>, FrameOutbox, FrameOutbox) {
        let mut registry = SessionTxRegistry::new();
        let a = registry.register([1; 32]);
        let b = registry.register([2; 32]);
        (Arc::new(RwLock::new(registry)), a, b)
    }

    #[tokio::test(start_paused = true)]
    async fn publications_share_one_rate_across_neighbors_without_touching_transit() {
        let (registry, mut a, mut b) = setup();
        assert!(SessionTxRegistry::send_local_replication(
            &registry,
            [1; 32],
            vec![1; 1024]
        ));
        assert!(SessionTxRegistry::send_local_replication(
            &registry,
            [2; 32],
            vec![2; 1024]
        ));
        let first = a.recv().await.unwrap();
        assert_eq!(first.0, BACKGROUND);
        assert_eq!(&first.1[..], &[1; 1024]);
        assert!(b.try_recv().is_err());
        assert!(
            registry
                .read()
                .unwrap()
                .send_to(&[2; 32], INTERACTIVE, vec![99])
        );
        assert_eq!(&b.recv().await.unwrap().1[..], &[99]);
        tokio::time::advance(Duration::from_millis(124)).await;
        tokio::task::yield_now().await;
        assert!(b.try_recv().is_err());
        tokio::time::advance(Duration::from_millis(2)).await;
        let second = b.recv().await.unwrap();
        assert_eq!(second.0, BACKGROUND);
        assert_eq!(&second.1[..], &[2; 1024]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_paced_record_sends_only_its_latest_value_for_each_peer_and_key() {
        let (registry, mut a, mut b) = setup();
        assert!(SessionTxRegistry::send_local_replication(
            &registry,
            [1; 32],
            vec![0; 1024]
        ));
        assert_eq!(a.recv().await.unwrap().1.len(), 1024);
        let key = [3; 32];
        assert!(SessionTxRegistry::send_latest_local_replication(
            &registry,
            [1; 32],
            key,
            1,
            vec![1; 1024]
        ));
        tokio::task::yield_now().await;
        assert!(SessionTxRegistry::send_latest_local_replication(
            &registry,
            [1; 32],
            key,
            2,
            vec![2; 128]
        ));
        assert!(SessionTxRegistry::send_latest_local_replication(
            &registry,
            [1; 32],
            key,
            1,
            vec![1; 64]
        ));
        assert!(SessionTxRegistry::send_latest_local_replication(
            &registry,
            [2; 32],
            key,
            1,
            vec![3; 128]
        ));
        assert!(SessionTxRegistry::send_latest_local_replication(
            &registry,
            [1; 32],
            [4; 32],
            1,
            vec![4; 128]
        ));
        assert_eq!(&a.recv().await.unwrap().1[..], &[2; 128]);
        assert_eq!(&b.recv().await.unwrap().1[..], &[3; 128]);
        assert_eq!(&a.recv().await.unwrap().1[..], &[4; 128]);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), a.recv())
                .await
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn replacement_reuses_a_full_queue_slot_and_rebalances_its_byte_permit() {
        let (registry, mut a, _) = setup();
        let key = [3; 32];
        assert!(SessionTxRegistry::send_latest_local_replication(
            &registry,
            [1; 32],
            key,
            1,
            vec![1; MAX_PENDING_BYTES]
        ));
        assert!(!SessionTxRegistry::send_local_replication(
            &registry,
            [1; 32],
            vec![1]
        ));
        assert!(SessionTxRegistry::send_latest_local_replication(
            &registry,
            [1; 32],
            key,
            2,
            vec![2]
        ));
        for _ in 1..MAX_PENDING_FRAMES {
            assert!(SessionTxRegistry::send_local_replication(
                &registry,
                [1; 32],
                vec![3]
            ));
        }
        assert!(!SessionTxRegistry::send_local_replication(
            &registry,
            [1; 32],
            vec![4]
        ));
        assert!(SessionTxRegistry::send_latest_local_replication(
            &registry,
            [1; 32],
            key,
            3,
            vec![5; 128]
        ));
        assert_eq!(&a.recv().await.unwrap().1[..], &[5; 128]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_executor_cannot_release_catch_up_credit() {
        let (registry, mut a, _) = setup();
        for index in 0..4 {
            assert!(SessionTxRegistry::send_local_replication(
                &registry,
                [1; 32],
                vec![index; 1024]
            ));
        }
        assert_eq!(a.recv().await.unwrap().1[0], 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(a.try_recv().unwrap().1[0], 1);
        assert!(
            a.try_recv().is_err(),
            "planned deadlines must not cause a burst"
        );
        tokio::time::advance(Duration::from_millis(126)).await;
        assert_eq!(a.recv().await.unwrap().1[0], 2);
    }

    #[tokio::test(start_paused = true)]
    async fn frame_and_byte_bounds_reject_without_growing_tasks() {
        let (registry, _a, _b) = setup();
        for _ in 0..MAX_PENDING_FRAMES {
            assert!(SessionTxRegistry::send_local_replication(
                &registry,
                [1; 32],
                vec![0; 1024]
            ));
        }
        assert!(!SessionTxRegistry::send_local_replication(
            &registry,
            [1; 32],
            vec![0; 1024]
        ));
        let (bytes_registry, _bytes_a, _bytes_b) = setup();
        assert!(SessionTxRegistry::send_local_replication(
            &bytes_registry,
            [1; 32],
            vec![0; MAX_PENDING_BYTES]
        ));
        assert!(!SessionTxRegistry::send_local_replication(
            &bytes_registry,
            [1; 32],
            vec![0]
        ));
        assert!(!SessionTxRegistry::send_local_replication(
            &bytes_registry,
            [3; 32],
            vec![0]
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn stale_copies_are_not_replayed_after_a_long_pause() {
        let (registry, mut a, _) = setup();
        for _ in 0..3 {
            assert!(SessionTxRegistry::send_local_replication(
                &registry,
                [1; 32],
                vec![0; 1024]
            ));
        }
        a.recv().await.unwrap();
        tokio::time::advance(MAX_WAIT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(a.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_disconnected_destination_cannot_spend_other_neighbors_budget() {
        let (registry, a, mut b) = setup();
        let began = Instant::now();
        assert!(SessionTxRegistry::send_local_replication(
            &registry,
            [1; 32],
            vec![0; 1024]
        ));
        assert!(SessionTxRegistry::send_local_replication(
            &registry,
            [2; 32],
            vec![1; 1024]
        ));
        drop(a);
        assert_eq!(b.recv().await.unwrap().1[0], 1);
        assert!(Instant::now() - began <= Duration::from_millis(2));
    }

    #[tokio::test(start_paused = true)]
    async fn worker_ends_with_its_registry_and_cannot_retain_the_node() {
        let (registry, mut a, _) = setup();
        let weak = Arc::downgrade(&registry);
        let baseline = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        assert!(SessionTxRegistry::send_local_replication(
            &registry,
            [1; 32],
            vec![1; 1024]
        ));
        a.recv().await.unwrap();
        assert_eq!(
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks(),
            baseline + 1
        );
        drop(registry);
        assert!(weak.upgrade().is_none());
        tokio::task::yield_now().await;
        assert_eq!(
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks(),
            baseline
        );
    }

    #[tokio::test(start_paused = true)]
    async fn plain_threads_can_publish_using_the_nodes_runtime() {
        let (registry, mut a, _) = setup();
        let from_thread = Arc::clone(&registry);
        assert!(
            std::thread::spawn(move || {
                SessionTxRegistry::send_local_replication(&from_thread, [1; 32], vec![7])
            })
            .join()
            .unwrap()
        );
        assert_eq!(&a.recv().await.unwrap().1[..], &[7]);
    }

    #[tokio::test(start_paused = true)]
    async fn admission_overflow_and_expiry_are_visible_in_existing_drop_metrics() {
        let dropped = Arc::new(AtomicU64::new(0));
        let mut inner = SessionTxRegistry::with_capacity_and_drop_counter(64, Arc::clone(&dropped));
        let mut a = inner.register([1; 32]);
        let registry = Arc::new(RwLock::new(inner));
        for _ in 0..MAX_PENDING_FRAMES {
            assert!(SessionTxRegistry::send_local_replication(
                &registry,
                [1; 32],
                vec![0; 1024]
            ));
        }
        assert!(!SessionTxRegistry::send_local_replication(
            &registry,
            [1; 32],
            vec![0]
        ));
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        a.recv().await.unwrap();
        tokio::time::advance(MAX_WAIT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(dropped.load(Ordering::Relaxed), MAX_PENDING_FRAMES as u64);
    }
}
