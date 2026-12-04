//! Confirmation scheduling needs no node, network, hooks or reduced PoW.
use super::{MAX_CONCURRENT_INBOUND_CONFIRMATIONS, confirm_inbound_candidates};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

/// A confirmed later registration must publish while an earlier one is still
/// waiting, not only after that unrelated candidate's timeout. Polling once
/// against a held gate makes the old serial ordering fail without a clock.
#[tokio::test]
async fn slow_confirmation_does_not_delay_other_inbound_publications() {
    use std::{future::Future, task::Poll};
    let (release, wait) = tokio::sync::oneshot::channel();
    let wait = Mutex::new(Some(wait));
    let published = Arc::new(Mutex::new(Vec::new()));
    let mut activation = Box::pin(confirm_inbound_candidates(
        futures::stream::iter(vec![1, 2]),
        |candidate| async move { candidate },
        |candidate| {
            let held = (candidate == 1).then(|| wait.lock().unwrap().take().unwrap());
            let published = Arc::clone(&published);
            async move {
                if let Some(held) = held {
                    held.await.unwrap();
                }
                published.lock().unwrap().push(candidate);
                candidate
            }
        },
    ));
    std::future::poll_fn(|cx| {
        assert!(activation.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(
        *published.lock().unwrap(),
        vec![2],
        "a ready registration's publication waited for an unrelated confirmation"
    );
    release.send(()).unwrap();
    assert_eq!(
        activation.await,
        vec![1, 2],
        "keep input order in the batch result"
    );
    assert_eq!(*published.lock().unwrap(), vec![2, 1]);
}

#[tokio::test]
async fn cancelling_inbound_confirmation_batch_leaves_no_confirmation_tail() {
    use std::{future::Future, task::Poll};
    struct Pending(Arc<AtomicU64>);
    impl Drop for Pending {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let active = Arc::new(AtomicU64::new(0));
    let mut activation = Box::pin(confirm_inbound_candidates(
        futures::stream::iter(0..MAX_CONCURRENT_INBOUND_CONFIRMATIONS + 3),
        |candidate| async move { candidate },
        |_| {
            let active = Arc::clone(&active);
            async move {
                active.fetch_add(1, Ordering::Relaxed);
                let _pending = Pending(active);
                std::future::pending::<()>().await;
            }
        },
    ));
    std::future::poll_fn(|cx| {
        assert!(activation.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(
        active.load(Ordering::Relaxed),
        MAX_CONCURRENT_INBOUND_CONFIRMATIONS as u64,
        "oversized pinned sets must not create unbounded confirmation probes"
    );
    drop(activation);
    assert_eq!(active.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn cold_directory_does_not_delay_a_ready_candidate() {
    use std::{future::Future, task::Poll};
    let (release, cold) = tokio::sync::oneshot::channel();
    let mut cold = Some(cold);
    let published = Mutex::new(Vec::new());
    let mut batch = Box::pin(confirm_inbound_candidates(
        futures::stream::iter(vec![1, 2]),
        |candidate| {
            let cold = (candidate == 1).then(|| cold.take().unwrap());
            async move {
                if let Some(cold) = cold {
                    cold.await.unwrap();
                }
                candidate
            }
        },
        |candidate| {
            published.lock().unwrap().push(candidate);
            async move { candidate }
        },
    ));
    std::future::poll_fn(|cx| {
        assert!(batch.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(*published.lock().unwrap(), [2]);
    release.send(()).unwrap();
    assert_eq!(batch.await, [1, 2]);
}

#[tokio::test]
async fn known_receive_route_can_publish_before_own_address_discovery() {
    let (release, lookup) = tokio::sync::oneshot::channel();
    let (published, ready) = tokio::sync::oneshot::channel();
    let published = std::sync::Mutex::new(Some(published));
    let mut batch = Box::pin(confirm_inbound_candidates(
        super::with_discovered_relays(vec![1], async { lookup.await.unwrap() }),
        |candidate| async move { candidate },
        |candidate| {
            if candidate == 1 {
                published.lock().unwrap().take().unwrap().send(()).unwrap();
            }
            async move { candidate }
        },
    ));
    tokio::select! {
        _ = &mut batch => panic!("discovery has not finished"),
        value = ready => value.unwrap(),
        _ = tokio::time::sleep(std::time::Duration::from_secs(1)) =>
            panic!("known route waited for discovery"),
    }
    release.send(vec![2]).unwrap();
    assert_eq!(batch.await, [1, 2]);
}
