//! Independent local session ingress queues. A full ordinary outbox must not
//! prevent a local latency-sensitive producer from reaching the scheduler.
//! These lanes are process-local; they add no field to an OVL1 wire frame.
//! Relayed user data always uses the ordinary lane, regardless of wire hints.

use std::{
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::sync::mpsc;

use crate::{PriorityFrame, opaque_forward_trace::QueueRegistration};

pub const RESERVED_QUEUE_DEPTH: usize = 64;
/// Keep only a small lookahead of already sealed local DATA. At the pressure
/// rate, 64 packet-sized frames can wait about 14 seconds here, on top of the
/// producer's admission wait. That exhausted ordinary Forward's 30-second
/// lifetime before a relay could forward the last fragments. Backpressure
/// belongs before publishing, not in a large buffer of aging wire envelopes.
/// This does not change the independent primary or ordinary transit budgets.
pub const RELIABLE_SOURCE_QUEUE_DEPTH: usize = 4;

/// Queue admission and synchronous frame construction have different failures.
#[derive(Debug, PartialEq, Eq)]
pub enum BuildSendError<E> {
    Queue(crate::SendToError),
    Build(E),
    LengthMismatch,
}
// One packet-sized frame uses one credit. Compatibility frames use several,
// and an oversized frame owns the whole lookahead rather than sitting behind
// three other huge envelopes. Capping its cost permits eventual admission.
const RELIABLE_SOURCE_CREDIT_BYTES: usize = 1536;
fn reliable_source_cost(bytes: usize) -> u32 {
    bytes
        .div_ceil(RELIABLE_SOURCE_CREDIT_BYTES)
        .clamp(1, RELIABLE_SOURCE_QUEUE_DEPTH) as u32
}
const MAX_RESERVED_BURST: usize = 8;
const MAX_CONTROL_BURST: usize = 4;
pub(crate) const NETWORK_CONTROL_QUEUE_DEPTH: usize = 64;

/// Local transport metadata follows a frame through the ordinary queue.
#[derive(Debug)]
pub struct FrameEnvelope {
    pub(crate) local_work: Option<veil_types::local_lossy_work::LocalLossyCell>,
    pub frame: PriorityFrame,
    pub carrier: Option<veil_anonymity::circuit_carrier::Carrier>,
    /// Process-local admission time. Loss tolerance is classified by the
    /// runner, but residence in this upstream queue must count toward its age.
    /// Never serialized, and never derived from a peer's clock or wire hint.
    pub(crate) queued_at: Instant,
    /// Process-local producer or relay deadline. Only the remaining budget
    /// of an eligible Forward can be serialized.
    pub(crate) expires_at: Option<Instant>,
    /// Endpoint-only reliable admission. Held through the scheduler, never
    /// serialized or inferred from a remote frame's priority or contents.
    pub(crate) reliable_credit: Option<tokio::sync::OwnedSemaphorePermit>,
    pub(crate) signaling_pending: Option<crate::local_source_activity::PendingSignaling>,
}

impl From<PriorityFrame> for FrameEnvelope {
    fn from(mut frame: PriorityFrame) -> Self {
        let queued_at = Instant::now();
        let lifetime = veil_proto::delivery::ForwardPayload::frame_lifetime(&frame.1)
            .filter(|lifetime| lifetime.ordered || lifetime.realtime);
        let expires_at = lifetime.and_then(|lifetime| {
            let remaining = lifetime.remaining.or_else(|| {
                lifetime
                    .source
                    .then(|| std::time::Duration::from_secs(u64::from(lifetime.ttl_secs)))
            })?;
            queued_at.checked_add(remaining)
        });
        if let (Some(deadline), Some(lifetime)) = (expires_at, lifetime)
            && lifetime.ordered
            && lifetime.remaining.is_none()
        {
            let mut encoded = frame.1.to_vec();
            if veil_proto::delivery::ForwardPayload::set_ordered_lifetime(
                &mut encoded,
                deadline.saturating_duration_since(queued_at),
            ) {
                frame.1 = veil_bufpool::pooled_shared_from_vec(encoded);
            }
        }
        Self {
            frame,
            carrier: None,
            queued_at,
            expires_at,
            reliable_credit: None,
            signaling_pending: None,
            local_work: None,
        }
    }
}

impl FrameEnvelope {
    fn cap_expiry(&mut self, deadline: Option<Instant>) {
        if let Some(deadline) = deadline {
            self.expires_at = Some(self.expires_at.map_or(deadline, |old| old.min(deadline)));
        }
    }

    /// Stamp the remaining budget after ordered admission, just before
    /// committing the carrier or advancing the canonical session cipher.
    pub(crate) fn prepare_ordered_forward(&mut self, now: Instant) -> bool {
        self.prepare_forward(now, None)
    }

    /// Keep a realtime relative lifetime only when the receiving decoder
    /// advertised support. The local deadline is retained either way.
    pub(crate) fn prepare_forward_for_peer(&mut self, now: Instant, supported: bool) -> bool {
        self.prepare_forward(now, Some(supported))
    }

    fn prepare_forward(&mut self, now: Instant, peer_realtime_lifetime: Option<bool>) -> bool {
        use veil_proto::delivery::ForwardPayload;
        let Some(deadline) = self.expires_at else {
            return true;
        };
        let Some(lifetime) = ForwardPayload::frame_lifetime(&self.frame.1) else {
            return true;
        };
        if !lifetime.realtime && lifetime.remaining.is_none() {
            return true;
        }
        let remaining = deadline.saturating_duration_since(now);
        if remaining < Duration::from_millis(1) {
            return false;
        }
        let strip = lifetime.realtime && peer_realtime_lifetime == Some(false);
        if lifetime.remaining.is_none() && peer_realtime_lifetime != Some(true)
            || !strip
                && lifetime
                    .remaining
                    .is_some_and(|previous| remaining.as_millis() >= previous.as_millis())
        {
            return true;
        }
        let mut frame = self.frame.1.to_vec();
        let prepared = if strip {
            ForwardPayload::strip_realtime_lifetime(&mut frame)
        } else {
            ForwardPayload::set_forward_lifetime(&mut frame, remaining)
        };
        if !prepared {
            return false;
        }
        self.frame.1 = veil_bufpool::pooled_shared_from_vec(frame);
        true
    }
}

#[derive(Debug)]
enum EnvelopeReceiver {
    Live(mpsc::Receiver<FrameEnvelope>),
    Legacy(mpsc::Receiver<PriorityFrame>),
}

impl EnvelopeReceiver {
    fn len(&self) -> usize {
        match self {
            Self::Live(rx) => rx.len(),
            Self::Legacy(rx) => rx.len(),
        }
    }
    fn is_closed(&self) -> bool {
        match self {
            Self::Live(rx) => rx.is_closed(),
            Self::Legacy(rx) => rx.is_closed(),
        }
    }
    fn close(&mut self) {
        match self {
            Self::Live(rx) => rx.close(),
            Self::Legacy(rx) => rx.close(),
        }
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<FrameEnvelope>> {
        match self {
            Self::Live(rx) => rx.poll_recv(cx),
            Self::Legacy(rx) => rx.poll_recv(cx).map(|frame| frame.map(FrameEnvelope::from)),
        }
    }
    fn try_recv(&mut self) -> Result<FrameEnvelope, mpsc::error::TryRecvError> {
        match self {
            Self::Live(rx) => rx.try_recv(),
            Self::Legacy(rx) => rx.try_recv().map(FrameEnvelope::from),
        }
    }
}

#[derive(Clone, Debug)]
pub struct FrameSender {
    source_activity: std::sync::Arc<crate::local_source_activity::LocalSourceActivity>,
    ordinary: mpsc::Sender<FrameEnvelope>,
    network_control: mpsc::Sender<FrameEnvelope>,
    control_credits: std::sync::Arc<tokio::sync::Semaphore>,
    status: std::sync::Arc<crate::local_datagram_status::LocalDatagramStatus>,
    reserved: mpsc::Sender<FrameEnvelope>,
    reliable_credits: std::sync::Arc<tokio::sync::Semaphore>,
}

impl FrameSender {
    /// Reserve the same ordinary queue and byte credits as recoverable
    /// `try_send`, before calling a builder that may allocate a crypto nonce.
    /// Dropping either reservation on a build failure restores admission;
    /// accepted frames keep their credit through the scheduler as usual.
    pub fn try_send_recoverable_with<E>(
        &self,
        expected_len: usize,
        build: impl FnOnce() -> Result<veil_bufpool::PooledShared, E>,
    ) -> Result<(), BuildSendError<E>> {
        use crate::SendToError;
        if self.ordinary.is_closed() {
            return Err(BuildSendError::Queue(SendToError::Closed));
        }
        let credit = self
            .reliable_credits
            .clone()
            .try_acquire_many_owned(reliable_source_cost(expected_len))
            .map_err(|_| BuildSendError::Queue(SendToError::Full))?;
        let permit = self.ordinary.try_reserve().map_err(|error| {
            BuildSendError::Queue(match error {
                mpsc::error::TrySendError::Full(()) => SendToError::Full,
                mpsc::error::TrySendError::Closed(()) => SendToError::Closed,
            })
        })?;
        let frame = build().map_err(BuildSendError::Build)?;
        if frame.len() != expected_len {
            return Err(BuildSendError::LengthMismatch);
        }
        if self.ordinary.is_closed() {
            return Err(BuildSendError::Queue(SendToError::Closed));
        }
        let mut envelope =
            FrameEnvelope::from((veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE, frame));
        envelope.reliable_credit = Some(credit);
        permit.send(envelope);
        Ok(())
    }

    /// Generic transport readiness only; does not alter relay scheduling.
    pub fn has_datagram_transport(&self) -> bool {
        self.status.has_datagram_transport()
    }

    pub fn has_neutral_forward_datagram_transport(&self) -> bool {
        self.status.has_neutral_forward_datagram_transport()
    }

    pub fn request_local_datagram_channel(
        &self,
        local_lane: u8,
    ) -> crate::LocalDatagramChannelState {
        self.status.request(local_lane)
    }

    pub fn local_datagram_channel_state(&self, local_lane: u8) -> crate::LocalDatagramChannelState {
        self.status.state(local_lane)
    }

    pub fn local_packet_framing(&self, local_lane: u8) -> Option<crate::LocalPacketFraming> {
        self.status.framing(local_lane)
    }

    pub fn refresh_local_datagram_channel(
        &self,
        local_lane: u8,
    ) -> crate::LocalDatagramChannelState {
        self.status.request_fresh(local_lane)
    }

    fn lane(&self, frame: &PriorityFrame) -> &mpsc::Sender<FrameEnvelope> {
        if frame.0 == veil_proto::priority::REALTIME {
            &self.reserved
        } else {
            &self.ordinary
        }
    }

    pub(crate) fn try_send_local_work(
        &self,
        frame: PriorityFrame,
        cell: veil_types::local_lossy_work::LocalLossyCell,
    ) -> bool {
        if !matches!(
            frame.0,
            veil_proto::priority::BULK | veil_proto::priority::BACKGROUND
        ) {
            return false;
        }
        let mut envelope = FrameEnvelope::from(frame);
        envelope.cap_expiry(cell.expires_at());
        if envelope
            .expires_at
            .is_some_and(|until| Instant::now() >= until)
        {
            cell.reject();
            return false;
        }
        envelope.local_work = Some(cell);
        self.ordinary.try_send(envelope).is_ok()
    }

    pub fn try_send_before(&self, frame: PriorityFrame, expires_at: Instant) -> bool {
        if Instant::now() >= expires_at {
            return false;
        }
        let lane = self.lane(&frame);
        let mut envelope = FrameEnvelope::from(frame);
        envelope.cap_expiry(Some(expires_at));
        if envelope.frame.0 == crate::LOCAL_SIGNALING_LANE {
            envelope.signaling_pending = Some(
                self.source_activity
                    .pending_signal_before(envelope.queued_at, expires_at),
            );
        }
        lane.try_send(envelope).is_ok()
    }

    pub fn try_send(
        &self,
        frame: PriorityFrame,
    ) -> Result<(), mpsc::error::TrySendError<PriorityFrame>> {
        let control = frame.0 == crate::LOCAL_NETWORK_CONTROL_LANE;
        let lane = if control {
            &self.network_control
        } else {
            self.lane(&frame)
        };
        let recoverable = frame.0 == veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE;
        let mut envelope = FrameEnvelope::from(frame);
        let credit = if control || recoverable {
            if lane.is_closed() {
                return Err(mpsc::error::TrySendError::Closed(envelope.frame));
            }
            let (credits, cost) = if recoverable {
                (
                    self.reliable_credits.clone(),
                    reliable_source_cost(envelope.frame.1.len()),
                )
            } else {
                (self.control_credits.clone(), 1)
            };
            match credits.try_acquire_many_owned(cost) {
                Ok(credit) => Some(credit),
                Err(_) => return Err(mpsc::error::TrySendError::Full(envelope.frame)),
            }
        } else {
            None
        };
        if envelope.frame.0 == crate::LOCAL_SIGNALING_LANE {
            envelope.signaling_pending =
                Some(self.source_activity.pending_signal(envelope.queued_at));
        }
        envelope.reliable_credit = credit;
        lane.try_send(envelope).map_err(|error| match error {
            mpsc::error::TrySendError::Full(envelope) => {
                crate::local_lossy_trace::cell("ingress_full", envelope.frame.0, &envelope.frame.1);
                mpsc::error::TrySendError::Full(envelope.frame)
            }
            mpsc::error::TrySendError::Closed(envelope) => {
                mpsc::error::TrySendError::Closed(envelope.frame)
            }
        })
    }

    pub async fn send(
        &self,
        frame: PriorityFrame,
    ) -> Result<(), mpsc::error::SendError<PriorityFrame>> {
        // This is the attempt before an awaited ingress admission, not receipt.
        // Ordinary forwarding never selects this private local producer lane.
        if frame.0 == crate::LOCAL_SIGNALING_LANE {
            crate::frame_diag::note_chunk_frame("source_ingress_attempt", &frame.1);
        }
        let control = frame.0 == crate::LOCAL_NETWORK_CONTROL_LANE;
        let lane = if control {
            &self.network_control
        } else {
            self.lane(&frame)
        };
        let recoverable = frame.0 == veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE;
        let mut envelope = FrameEnvelope::from(frame);
        let credit = if control || recoverable {
            let (credits, cost) = if recoverable {
                (
                    self.reliable_credits.clone(),
                    reliable_source_cost(envelope.frame.1.len()),
                )
            } else {
                (self.control_credits.clone(), 1)
            };
            tokio::select! {
                biased;
                _ = lane.closed() => return Err(mpsc::error::SendError(envelope.frame)),
                permit = credits.acquire_many_owned(cost) => match permit {
                    Ok(credit) => Some(credit),
                    Err(_) => return Err(mpsc::error::SendError(envelope.frame)),
                },
            }
        } else {
            None
        };
        if envelope.frame.0 == crate::LOCAL_SIGNALING_LANE {
            envelope.signaling_pending =
                Some(self.source_activity.pending_signal(envelope.queued_at));
        }
        envelope.reliable_credit = credit;
        lane.send(envelope)
            .await
            .map_err(|error| mpsc::error::SendError(error.0.frame))
    }

    /// A bounded reliable source keeps its admission credit while waiting in
    /// ingress AND the scheduler, so draining ingress cannot erase pressure.
    pub(crate) async fn send_reliable(&self, bytes: veil_bufpool::PooledShared) -> bool {
        self.send_reliable_with_deadline(bytes, None).await
    }

    pub(crate) async fn send_reliable_until(
        &self,
        bytes: veil_bufpool::PooledShared,
        deadline: Instant,
    ) -> bool {
        tokio::time::timeout_at(
            deadline.into(),
            self.send_reliable_with_deadline(bytes, Some(deadline)),
        )
        .await
        .unwrap_or(false)
    }

    async fn send_reliable_with_deadline(
        &self,
        bytes: veil_bufpool::PooledShared,
        deadline: Option<Instant>,
    ) -> bool {
        let mut envelope = FrameEnvelope::from((veil_proto::priority::BACKGROUND, bytes));
        envelope.cap_expiry(deadline);
        let cost = reliable_source_cost(envelope.frame.1.len());
        let credit = tokio::select! {
            biased;
            // Already admitted records can outlive this receiver in a child
            // actor/scheduler. Their credit must remain charged, but a closed
            // ingress must not wait for it before reporting the route gone.
            _ = self.ordinary.closed() => {
                if crate::rt_trace::rt_trace_enabled() {
                    let at_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis();
                    log::info!(
                        "session.rt_trace.reliable_source_closed at_ms={at_ms} bytes={} credits={}",
                        envelope.frame.1.len(), self.reliable_credits.available_permits(),
                    );
                }
                return false;
            },
            credit = self.reliable_credits.clone().acquire_many_owned(cost) => match credit {
                Ok(credit) => credit,
                Err(_) => return false,
            },
        };
        crate::frame_diag::note_chunk_frame("source_enqueue", &envelope.frame.1);
        if envelope
            .expires_at
            .is_some_and(|until| Instant::now() >= until)
        {
            return false;
        }
        envelope.reliable_credit = Some(credit);
        self.ordinary.send(envelope).await.is_ok()
    }

    /// A return carrier always uses the ordinary neutral FIFO; callers cannot
    /// promote a routed cell by tagging its wire header or source queue.
    pub(crate) fn try_send_on_carrier(
        &self,
        bytes: veil_bufpool::PooledShared,
        carrier: veil_anonymity::circuit_carrier::Carrier,
    ) -> Result<(), mpsc::error::TrySendError<FrameEnvelope>> {
        let mut envelope = FrameEnvelope::from((veil_proto::priority::INTERACTIVE, bytes));
        envelope.carrier = Some(carrier);
        self.ordinary.try_send(envelope)
    }

    pub fn is_closed(&self) -> bool {
        self.ordinary.is_closed() && self.reserved.is_closed() && self.network_control.is_closed()
    }

    pub(crate) fn ordinary_queue_occupancy(&self) -> Option<(usize, usize)> {
        let queue = &self.ordinary;
        (!queue.is_closed()).then(|| {
            let capacity = queue.max_capacity();
            (capacity.saturating_sub(queue.capacity()), capacity)
        })
    }

    pub(crate) fn ordered_writer_pressured(&self) -> bool {
        self.status.ordered_writer_pressured()
    }

    pub fn capacity(&self) -> usize {
        self.ordinary.capacity() + self.reserved.capacity() + self.network_control.capacity()
    }

    pub fn max_capacity(&self) -> usize {
        self.ordinary.max_capacity()
            + self.reserved.max_capacity()
            + self.network_control.max_capacity()
    }

    pub fn queued(&self) -> usize {
        self.max_capacity().saturating_sub(self.capacity())
    }
}

#[derive(Debug)]
pub struct FrameOutbox {
    // The registry can explicitly retire this queue even while a producer
    // retains a sender. Normal replacement still permits a pinned old send.
    registration_retirement: Option<mpsc::Receiver<()>>,
    diagnostic_registration: Option<QueueRegistration>,
    explicitly_retired: bool,
    source_activity: std::sync::Arc<crate::local_source_activity::LocalSourceActivity>,
    ordinary: EnvelopeReceiver,
    network_control: Option<EnvelopeReceiver>,
    control_burst: usize,
    status: Option<std::sync::Arc<crate::local_datagram_status::LocalDatagramStatus>>,
    reserved: Option<EnvelopeReceiver>,
    reserved_burst: usize,
}

/// Keep the existing ordinary budget; add a small independent reserve.
pub fn frame_channel(capacity: usize) -> (FrameSender, FrameOutbox) {
    frame_channel_with_source_activity(capacity, std::sync::Arc::default())
}

pub(crate) fn frame_channel_with_source_activity(
    capacity: usize,
    source_activity: std::sync::Arc<crate::local_source_activity::LocalSourceActivity>,
) -> (FrameSender, FrameOutbox) {
    let status = std::sync::Arc::default();
    let (ordinary_tx, ordinary) = mpsc::channel(capacity);
    let (control_tx, control) = mpsc::channel(capacity.min(NETWORK_CONTROL_QUEUE_DEPTH));
    let (reserved_tx, reserved) = mpsc::channel(capacity.min(RESERVED_QUEUE_DEPTH));
    (
        FrameSender {
            source_activity: std::sync::Arc::clone(&source_activity),
            ordinary: ordinary_tx,
            network_control: control_tx,
            control_credits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                NETWORK_CONTROL_QUEUE_DEPTH,
            )),
            status: std::sync::Arc::clone(&status),
            reserved: reserved_tx,
            reliable_credits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                RELIABLE_SOURCE_QUEUE_DEPTH,
            )),
        },
        FrameOutbox {
            registration_retirement: None,
            diagnostic_registration: None,
            explicitly_retired: false,
            source_activity,
            ordinary: EnvelopeReceiver::Live(ordinary),
            network_control: Some(EnvelopeReceiver::Live(control)),
            control_burst: 0,
            status: Some(status),
            reserved: Some(EnvelopeReceiver::Live(reserved)),
            reserved_burst: 0,
        },
    )
}

/// Synthetic callers may still supply one FIFO, without reserving a lane.
impl From<mpsc::Receiver<PriorityFrame>> for FrameOutbox {
    fn from(ordinary: mpsc::Receiver<PriorityFrame>) -> Self {
        Self {
            registration_retirement: None,
            diagnostic_registration: None,
            explicitly_retired: false,
            source_activity: std::sync::Arc::default(),
            ordinary: EnvelopeReceiver::Legacy(ordinary),
            network_control: None,
            control_burst: 0,
            status: None,
            reserved: None,
            reserved_burst: 0,
        }
    }
}

impl FrameOutbox {
    /// An explicit administrative close, separate from ordinary sender lifetime.
    /// Dropping the registry entry alone must not cancel a pinned in-flight send.
    pub(crate) fn bind_registration_retirement(
        &mut self,
        peer: [u8; 32],
        generation: u64,
    ) -> mpsc::Sender<()> {
        assert!(self.registration_retirement.is_none());
        let (owner, retirement) = mpsc::channel(1);
        self.registration_retirement = Some(retirement);
        let [a, b, c, d, ..] = peer;
        self.diagnostic_registration =
            crate::opaque_forward_trace::enabled().then_some(QueueRegistration {
                peer_prefix: [a, b, c, d],
                generation,
            });
        owner
    }

    pub(crate) fn source_activity(&self) -> &crate::local_source_activity::LocalSourceActivity {
        &self.source_activity
    }

    pub(crate) fn shared_source_activity(
        &self,
    ) -> std::sync::Arc<crate::local_source_activity::LocalSourceActivity> {
        std::sync::Arc::clone(&self.source_activity)
    }

    /// The runner owns this lease only while its datagram sender is usable.
    pub fn activate_datagram_transport(&self) -> Option<crate::DatagramTransportLease> {
        self.activate_datagram_transport_with_neutral_forwards(false)
    }

    pub(crate) fn activate_datagram_transport_with_neutral_forwards(
        &self,
        negotiated: bool,
    ) -> Option<crate::DatagramTransportLease> {
        self.status
            .as_ref()
            .map(|status| status.activate_transport(negotiated))
    }

    pub(crate) fn local_datagram_status(
        &self,
    ) -> Option<std::sync::Arc<crate::local_datagram_status::LocalDatagramStatus>> {
        self.status.clone()
    }

    pub async fn recv(&mut self) -> Option<PriorityFrame> {
        self.recv_envelope().await.map(|envelope| envelope.frame)
    }

    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<PriorityFrame>> {
        self.poll_recv_envelope(cx)
            .map(|frame| frame.map(|envelope| envelope.frame))
    }

    pub(crate) async fn recv_envelope(&mut self) -> Option<FrameEnvelope> {
        std::future::poll_fn(|cx| self.poll_recv_envelope(cx)).await
    }

    fn receive_order(&self) -> [usize; 3] {
        let lower = if self.control_burst >= MAX_CONTROL_BURST {
            [2, 1]
        } else {
            [1, 2]
        };
        if self.reserved_burst >= MAX_RESERVED_BURST {
            [lower[0], lower[1], 0]
        } else {
            [0, lower[0], lower[1]]
        }
    }

    fn received_from(&mut self, lane: usize, envelope: &FrameEnvelope) {
        if lane == 0 {
            self.reserved_burst = self.reserved_burst.saturating_add(1);
        } else {
            self.reserved_burst = 0;
            self.control_burst = if lane == 1 {
                self.control_burst.saturating_add(1)
            } else {
                0
            };
        }
        if let Some(registration) = &self.diagnostic_registration {
            registration.dequeued(&envelope.frame.1);
        }
    }

    pub(crate) fn poll_recv_envelope(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<FrameEnvelope>> {
        let retired =
            self.registration_retirement
                .as_mut()
                .and_then(|owner| match owner.poll_recv(cx) {
                    Poll::Ready(message) => Some(message.is_none()),
                    Poll::Pending => None,
                });
        if let Some(owner_gone) = retired {
            // Preserve the existing queued-frame/EOF order, but forbid any
            // further admission. Replacement drops the registration's owner;
            // borrowed producers must not keep that old queue alive.
            self.close_registration(owner_gone);
        }
        let mut pending = false;
        for lane in self.receive_order() {
            let receiver = match lane {
                0 => self.reserved.as_mut(),
                1 => self.network_control.as_mut(),
                _ => Some(&mut self.ordinary),
            };
            let Some(receiver) = receiver else { continue };
            match receiver.poll_recv(cx) {
                Poll::Ready(Some(frame)) => {
                    self.received_from(lane, &frame);
                    return Poll::Ready(Some(frame));
                }
                Poll::Pending => pending = true,
                Poll::Ready(None) => {}
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(None)
        }
    }

    pub fn try_recv(&mut self) -> Result<PriorityFrame, mpsc::error::TryRecvError> {
        self.try_recv_envelope().map(|envelope| envelope.frame)
    }

    pub(crate) fn try_recv_envelope(&mut self) -> Result<FrameEnvelope, mpsc::error::TryRecvError> {
        let retired =
            self.registration_retirement
                .as_mut()
                .and_then(|owner| match owner.try_recv() {
                    Ok(()) => Some(false),
                    Err(mpsc::error::TryRecvError::Disconnected) => Some(true),
                    Err(mpsc::error::TryRecvError::Empty) => None,
                });
        if let Some(owner_gone) = retired {
            self.close_registration(owner_gone);
        }
        let mut empty = false;
        for lane in self.receive_order() {
            let receiver = match lane {
                0 => self.reserved.as_mut(),
                1 => self.network_control.as_mut(),
                _ => Some(&mut self.ordinary),
            };
            let Some(receiver) = receiver else { continue };
            match receiver.try_recv() {
                Ok(frame) => {
                    self.received_from(lane, &frame);
                    return Ok(frame);
                }
                Err(mpsc::error::TryRecvError::Empty) => empty = true,
                Err(mpsc::error::TryRecvError::Disconnected) => {}
            }
        }
        Err(if empty {
            mpsc::error::TryRecvError::Empty
        } else {
            mpsc::error::TryRecvError::Disconnected
        })
    }

    pub fn len(&self) -> usize {
        self.ordinary.len()
            + self.reserved.as_ref().map_or(0, EnvelopeReceiver::len)
            + self
                .network_control
                .as_ref()
                .map_or(0, EnvelopeReceiver::len)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_closed(&self) -> bool {
        self.ordinary.is_closed()
            && self
                .network_control
                .as_ref()
                .is_none_or(EnvelopeReceiver::is_closed)
            && self
                .reserved
                .as_ref()
                .is_none_or(EnvelopeReceiver::is_closed)
    }

    fn close_registration(&mut self, owner_gone: bool) {
        // Terminal once, whether explicitly retired or released by its owner.
        self.explicitly_retired = !owner_gone;
        self.registration_retirement = None;
        self.close();
        if let Some(registration) = &self.diagnostic_registration {
            let state = if owner_gone {
                "owner_released"
            } else {
                "explicitly_retired"
            };
            registration.state(state, self.len());
        }
        if crate::rt_trace::rt_trace_enabled() {
            let at_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            log::info!(
                "session.rt_trace.registration_retired at_ms={at_ms} owner_gone={owner_gone}"
            );
        }
    }

    /// Administrative disconnect cancels wire work as well as admission.
    /// Ordinary replacement/sender EOF still permits the writer to drain.
    pub(crate) fn explicitly_retired(&self) -> bool {
        self.explicitly_retired
    }

    pub fn close(&mut self) {
        self.ordinary.close();
        if let Some(control) = &mut self.network_control {
            control.close();
        }
        if let Some(reserved) = &mut self.reserved {
            reserved.close();
        }
    }
}

impl Drop for FrameOutbox {
    fn drop(&mut self) {
        if let Some(registration) = &self.diagnostic_registration {
            registration.state("receiver_dropped", self.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veil_proto::priority::{INTERACTIVE, REALTIME};

    #[test]
    fn ordered_forward_reduces_the_wire_budget_after_queueing() {
        use std::time::Duration;
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        let source = ForwardPayload {
            next_hop_node_id: [2; 32],
            envelope: DeliveryEnvelope {
                recipient: veil_proto::recipient::Recipient::any([3; 32]),
                sender_node_id: [1; 32],
                src_app_id: [4; 32],
                app_id: [5; 32],
                endpoint_id: 7,
                content_id: [6; 32],
                created_at: 300,
                ttl_secs: 30,
                payload: vec![0x11],
                trace_id: 0,
                require_ack: true,
            },
            relay_hops: 0,
            delivery_attempt: Some(1),
            traffic_class: None,
        };
        let mut header =
            veil_proto::FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
        let body = source.encode();
        header.body_len = body.len() as u32;
        let frame = veil_proto::codec::encode_frame(&header, &body);
        let mut envelope = FrameEnvelope::from((
            veil_proto::priority::INTERACTIVE,
            veil_bufpool::pooled_shared_from_vec(frame),
        ));
        let admitted = envelope.queued_at;
        let queued_len = envelope.frame.1.len();
        assert!(envelope.prepare_ordered_forward(admitted + Duration::from_secs(6)));
        assert_eq!(envelope.frame.1.len(), queued_len);
        let lifetime = ForwardPayload::frame_lifetime(&envelope.frame.1).unwrap();
        assert_eq!(lifetime.remaining, Some(Duration::from_secs(24)));
        assert_eq!(lifetime.created_at, 300);
        assert!(!envelope.prepare_ordered_forward(admitted + Duration::from_secs(30)));
    }

    #[tokio::test]
    async fn interactive_control_does_not_spend_a_recoverable_cell_credit() {
        let (tx, mut rx) = frame_channel(8);
        let mut header = veil_proto::FrameHeader::new(
            veil_proto::family::FrameFamily::RelayChain as u8,
            veil_proto::family::RelayChainMsg::Hop as u16,
        );
        header.set_priority(INTERACTIVE);
        header.body_len = 16_384;
        let mut cell = veil_proto::codec::encode_header(&header).to_vec();
        cell.resize(cell.len() + 16_384, 0x53);
        let frame = veil_bufpool::pooled_shared_from_vec(cell);
        tx.try_send((veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE, frame.clone()))
            .unwrap();
        let held = rx.recv_envelope().await.unwrap();
        assert_eq!(tx.reliable_credits.available_permits(), 0);
        assert!(
            tx.try_send((veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE, frame.clone()))
                .is_err()
        );
        tx.try_send((INTERACTIVE, frame.clone())).unwrap();
        let control = rx.recv_envelope().await.unwrap();
        assert_eq!(
            control.frame.1, held.frame.1,
            "source choice must not change any wire byte"
        );
        assert!(control.reliable_credit.is_none());
        assert_eq!(
            tx.reliable_credits.available_permits(),
            0,
            "control cannot consume DATA credit"
        );
        drop(held);
        assert_eq!(
            tx.reliable_credits.available_permits(),
            RELIABLE_SOURCE_QUEUE_DEPTH
        );
    }

    #[tokio::test]
    async fn recoverable_builder_reserves_credit_through_scheduler_restore() {
        let (tx, mut rx) = frame_channel(8);
        let calls = std::cell::Cell::new(0);
        let build = || {
            calls.set(calls.get() + 1);
            Ok::<_, &'static str>(veil_bufpool::pooled_shared_from_vec(vec![42; 2048]))
        };
        tx.try_send_recoverable_with(2048, build).unwrap();
        tx.try_send_recoverable_with(2048, build).unwrap();
        let mut pq = crate::PriorityQueue::with_default_weights();
        pq.push_envelope(rx.recv_envelope().await.unwrap(), true);
        assert!(matches!(
            tx.try_send_recoverable_with(2048, build),
            Err(BuildSendError::Queue(crate::SendToError::Full))
        ));
        let frame = pq.pop_datagram_envelope_if(|_| true).unwrap();
        assert!(frame.reliable_credit.is_some());
        pq.restore_lossy_envelope(frame);
        assert!(matches!(
            tx.try_send_recoverable_with(2048, build),
            Err(BuildSendError::Queue(crate::SendToError::Full))
        ));
        assert_eq!(calls.get(), 2, "rejected builder consumed a nonce/work");
        drop(pq);
        tx.try_send_recoverable_with(2048, build).unwrap();
        assert_eq!(calls.get(), 3);
        assert_eq!(
            rx.recv().await.unwrap().0,
            veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE
        );
    }

    #[test]
    fn recoverable_builder_does_not_run_on_full_or_closed_ingress() {
        let (tx, mut rx) = frame_channel(1);
        tx.try_send((INTERACTIVE, veil_bufpool::pooled_shared_from_vec(vec![1])))
            .unwrap();
        let calls = std::cell::Cell::new(0);
        let build = || {
            calls.set(calls.get() + 1);
            Ok::<_, &'static str>(veil_bufpool::pooled_shared_from_vec(vec![42; 2048]))
        };
        assert!(matches!(
            tx.try_send_recoverable_with(2048, build),
            Err(BuildSendError::Queue(crate::SendToError::Full))
        ));
        assert_eq!(
            tx.reliable_credits.available_permits(),
            RELIABLE_SOURCE_QUEUE_DEPTH
        );
        rx.close();
        assert!(matches!(
            tx.try_send_recoverable_with(2048, build),
            Err(BuildSendError::Queue(crate::SendToError::Closed))
        ));
        assert_eq!(calls.get(), 0);
    }

    #[tokio::test]
    async fn recoverable_builder_failure_releases_reserved_slot_and_credit() {
        let (tx, mut rx) = frame_channel(1);
        assert!(matches!(
            tx.try_send_recoverable_with(2048, || Err::<veil_bufpool::PooledShared, _>(
                "build failed"
            )),
            Err(BuildSendError::Build("build failed"))
        ));
        assert_eq!(tx.ordinary.capacity(), 1);
        assert_eq!(
            tx.reliable_credits.available_permits(),
            RELIABLE_SOURCE_QUEUE_DEPTH
        );
        assert!(matches!(
            tx.try_send_recoverable_with(2048, || Ok::<_, &'static str>(
                veil_bufpool::pooled_shared_from_vec(vec![1; 2047])
            )),
            Err(BuildSendError::LengthMismatch)
        ));
        assert_eq!(tx.ordinary.capacity(), 1);
        assert_eq!(
            tx.reliable_credits.available_permits(),
            RELIABLE_SOURCE_QUEUE_DEPTH
        );
        tx.try_send_recoverable_with(2048, || {
            Ok::<_, &'static str>(veil_bufpool::pooled_shared_from_vec(vec![1; 2048]))
        })
        .unwrap();
        assert_eq!(rx.recv().await.unwrap().1.len(), 2048);
    }

    #[tokio::test]
    async fn recoverable_data_credit_survives_scheduler_and_datagram_restore() {
        let lane = veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE;
        let (tx, mut rx) = frame_channel(64);
        let packet = || (lane, veil_bufpool::pooled_shared_from_vec(vec![42; 2048]));
        tx.try_send(packet()).unwrap();
        tx.try_send(packet()).unwrap();
        assert!(matches!(
            tx.try_send(packet()),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        let admitted = rx.recv_envelope().await.unwrap();
        let original_time = admitted.queued_at;
        let mut pq = crate::priority_queue::PriorityQueue::with_default_weights();
        pq.push_envelope(admitted, true);
        // Moving a frame out of ingress does not manufacture source capacity.
        assert!(matches!(
            tx.try_send(packet()),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        let queued = pq.pop_datagram_envelope_if(|_| true).unwrap();
        assert!(queued.reliable_credit.is_some());
        pq.restore_lossy_envelope(queued);
        assert!(matches!(
            tx.try_send(packet()),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        let queued = pq.pop_datagram_envelope_if(|_| true).unwrap();
        assert_eq!(queued.queued_at, original_time);
        assert!(queued.reliable_credit.is_some());
        drop(queued);
        tx.try_send(packet()).unwrap();
        // Primary media owns its independent ingress budget.
        tx.try_send((
            veil_proto::priority::REALTIME,
            veil_bufpool::pooled_shared_from_vec(vec![1]),
        ))
        .unwrap();
        assert_eq!(pq.drops_total(), 0);
    }

    #[tokio::test]
    async fn recoverable_credit_wait_is_released_by_admission_and_wakes_on_shutdown() {
        let lane = veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE;
        let (tx, mut rx) = frame_channel(64);
        let packet = || (lane, veil_bufpool::pooled_shared_from_vec(vec![42; 2048]));
        tx.try_send(packet()).unwrap();
        tx.try_send(packet()).unwrap();
        let mut pq = crate::priority_queue::PriorityQueue::with_default_weights();
        pq.push_envelope(rx.recv_envelope().await.unwrap(), true);
        let sender = tx.clone();
        let waiting = sender.send(packet());
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), &mut waiting)
                .await
                .is_err()
        );
        drop(pq.pop_datagram_envelope_if(|_| true));
        tokio::time::timeout(std::time::Duration::from_secs(1), &mut waiting)
            .await
            .unwrap()
            .unwrap();
        let sender = tx.clone();
        let waiting = sender.send(packet());
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), &mut waiting)
                .await
                .is_err()
        );
        drop(rx);
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn signaling_ownership_survives_ingress_scheduler_and_restore() {
        let activity =
            std::sync::Arc::new(crate::local_source_activity::LocalSourceActivity::default());
        let (sender, mut outbox) = frame_channel_with_source_activity(4, activity.clone());
        let now = Instant::now();
        activity.note(now);
        sender
            .try_send((
                crate::LOCAL_SIGNALING_LANE,
                veil_bufpool::pooled_shared_from_vec(b"control".to_vec()),
            ))
            .unwrap();
        let mut pq = crate::PriorityQueue::with_default_weights();
        pq.push_envelope(outbox.recv_envelope().await.unwrap(), true);
        assert_eq!(activity.admit_signaling(1024, now), Ok(()));
        let ready = now + std::time::Duration::from_millis(50);
        let selected = pq.pop_local_datagram_envelope_if(|_| true).unwrap();
        assert!(activity.admit_reliable_secondary(1024, ready).is_err());
        pq.restore_lossy_envelope(selected);
        assert!(activity.admit_reliable_secondary(1024, ready).is_err());
        drop(pq);
        assert_eq!(activity.admit_reliable_secondary(1024, ready), Ok(()));
    }

    #[tokio::test]
    async fn failed_and_canceled_signaling_admission_releases_data() {
        let activity =
            std::sync::Arc::new(crate::local_source_activity::LocalSourceActivity::default());
        let (sender, _outbox) = frame_channel_with_source_activity(1, activity.clone());
        let frame = |p| (p, veil_bufpool::pooled_shared_from_vec(b"frame".to_vec()));
        let now = Instant::now();
        activity.note(now);
        sender.try_send(frame(INTERACTIVE)).unwrap();
        assert!(sender.try_send(frame(crate::LOCAL_SIGNALING_LANE)).is_err());
        assert_eq!(activity.admit_reliable_secondary(1, now), Ok(()));
        let ready = now + std::time::Duration::from_millis(1);
        let mut pending = Box::pin(sender.send(frame(crate::LOCAL_SIGNALING_LANE)));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(5), &mut pending)
                .await
                .is_err()
        );
        assert!(activity.admit_reliable_secondary(1, ready).is_err());
        drop(pending);
        assert_eq!(activity.admit_reliable_secondary(1, ready), Ok(()));
    }

    #[tokio::test]
    async fn shedding_or_expiring_signaling_releases_data() {
        let activity =
            std::sync::Arc::new(crate::local_source_activity::LocalSourceActivity::default());
        let (sender, mut outbox) = frame_channel_with_source_activity(4, activity.clone());
        let now = Instant::now();
        activity.note(now);
        let frame = |p| (p, veil_bufpool::pooled_shared_from_vec(b"frame".to_vec()));
        sender
            .send(frame(crate::LOCAL_SIGNALING_LANE))
            .await
            .unwrap();
        let mut pq = crate::PriorityQueue::with_capacity(crate::DEFAULT_WEIGHTS, 1);
        pq.push_envelope(outbox.recv_envelope().await.unwrap(), true);
        assert!(activity.admit_reliable_secondary(1, now).is_err());
        pq.push(REALTIME, frame(REALTIME).1);
        assert_eq!(activity.admit_reliable_secondary(1, now), Ok(()));
        sender
            .send(frame(crate::LOCAL_SIGNALING_LANE))
            .await
            .unwrap();
        let mut expired = outbox.recv_envelope().await.unwrap();
        expired.queued_at = now - std::time::Duration::from_secs(6);
        pq.push_envelope(expired, true);
        assert_eq!(
            activity.admit_reliable_secondary(1, now + std::time::Duration::from_millis(1)),
            Ok(())
        );
    }

    #[tokio::test]
    async fn own_control_has_reserved_ingress_and_keeps_credit_through_scheduler() {
        use crate::{LOCAL_NETWORK_CONTROL_LANE as CONTROL, PriorityQueue};
        let (tx, mut rx) = frame_channel(1);
        tx.try_send(frame(INTERACTIVE, 200)).unwrap();
        let mut pq = PriorityQueue::with_capacity([8, 4, 2, 1], 1);
        for byte in 0..NETWORK_CONTROL_QUEUE_DEPTH as u8 {
            tx.try_send(frame(CONTROL, byte)).unwrap();
            if byte == 0 {
                tx.try_send(frame(REALTIME, 250)).unwrap();
                assert_eq!(rx.recv().await.unwrap().1[0], 250);
            }
            // Account for the bounded ordinary interleave.
            let mut envelope = rx.recv_envelope().await.unwrap();
            if envelope.frame.0 == INTERACTIVE {
                assert_eq!(envelope.frame.1[0], 200);
                envelope = rx.recv_envelope().await.unwrap();
            }
            assert_eq!(envelope.frame.0, CONTROL);
            pq.push_envelope(envelope, false);
        }
        assert!(matches!(
            tx.try_send(frame(CONTROL, 64)),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        for byte in 100..200 {
            pq.push(INTERACTIVE, frame(INTERACTIVE, byte).1);
        }
        assert_eq!(pq.len(), NETWORK_CONTROL_QUEUE_DEPTH + 1);
        assert_eq!(&*pq.pop().unwrap(), &[199]);
        let head = pq.pop_envelope_if(|_, _| true).unwrap();
        assert_eq!(head.frame.1[0], 0);
        assert!(matches!(
            tx.try_send(frame(CONTROL, 64)),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        drop(head);
        tx.try_send(frame(CONTROL, 64)).unwrap();
        pq.push_envelope(rx.recv_envelope().await.unwrap(), false);
        for byte in 1..NETWORK_CONTROL_QUEUE_DEPTH as u8 {
            assert_eq!(&*pq.pop().unwrap(), &[byte]);
        }
        assert_eq!(&*pq.pop().unwrap(), &[64]);
    }

    #[tokio::test]
    async fn closing_control_wakes_waiter_even_with_all_credits_held_by_scheduler() {
        use crate::{LOCAL_NETWORK_CONTROL_LANE as CONTROL, PriorityQueue};
        let (tx, mut rx) = frame_channel(1);
        let mut pq = PriorityQueue::with_default_weights();
        for byte in 0..NETWORK_CONTROL_QUEUE_DEPTH as u8 {
            tx.send(frame(CONTROL, byte)).await.unwrap();
            pq.push_envelope(rx.recv_envelope().await.unwrap(), false);
        }
        let waiting = tokio::spawn(async move { tx.send(frame(CONTROL, 64)).await });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        rx.close();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert_eq!(pq.len(), NETWORK_CONTROL_QUEUE_DEPTH);
    }

    #[tokio::test]
    async fn neutral_transit_is_not_starved_by_continuous_control_and_primary() {
        use crate::LOCAL_NETWORK_CONTROL_LANE as CONTROL;
        let (tx, mut rx) = frame_channel(64);
        tx.try_send(frame(INTERACTIVE, 99)).unwrap();
        for _ in 0..64 {
            tx.try_send(frame(REALTIME, 1)).unwrap();
            tx.try_send(frame(CONTROL, 2)).unwrap();
        }
        for control in 0..=MAX_CONTROL_BURST {
            for n in 0..MAX_RESERVED_BURST {
                let got = if n % 2 == 0 {
                    rx.recv().await.unwrap()
                } else {
                    rx.try_recv().unwrap()
                };
                assert_eq!(got.0, REALTIME);
            }
            let got = rx.recv().await.unwrap();
            if control == MAX_CONTROL_BURST {
                assert_eq!(got.1[0], 99);
            } else {
                assert_eq!(got.0, CONTROL);
            }
        }
    }

    #[tokio::test]
    async fn reliable_credit_survives_ingress_drain_and_scheduler_overflow() {
        use crate::priority_queue::PriorityQueue;
        use std::future::Future;
        let (tx, mut rx) = frame_channel(1);
        let mut pq = PriorityQueue::with_capacity([8, 4, 2, 1], 1);
        for byte in 0..RELIABLE_SOURCE_QUEUE_DEPTH as u8 {
            assert!(tx.send_reliable(frame(3, byte).1).await);
            pq.push_envelope(rx.recv_envelope().await.unwrap(), false);
        }
        let mut waiting = Box::pin(tx.send_reliable(frame(3, 64).1));
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        // Ordinary overflow retains its own bounded budget and cannot evict
        // an already admitted byte-stream frame, regardless of priority.
        for byte in 100..200 {
            pq.push(INTERACTIVE, frame(INTERACTIVE, byte).1);
        }
        assert_eq!(pq.len(), RELIABLE_SOURCE_QUEUE_DEPTH + 1);
        assert_eq!(pq.drops_total(), 99);
        // A stalled reliable source still cannot exhaust primary ingress.
        tx.try_send(frame(REALTIME, 250)).unwrap();
        assert_eq!(rx.recv().await.unwrap().0, REALTIME);
        assert_eq!(&*pq.pop().unwrap(), &[199]);
        let first = pq.pop_envelope_if(|_, _| true).unwrap();
        assert_eq!(&*first.frame.1, &[0]);
        std::future::poll_fn(|cx| {
            assert!(
                waiting.as_mut().poll(cx).is_pending(),
                "pop lost its credit before consumption"
            );
            Poll::Ready(())
        })
        .await;
        drop(first);
        assert!(waiting.await);
        pq.push_envelope(rx.recv_envelope().await.unwrap(), false);
        for byte in 1..RELIABLE_SOURCE_QUEUE_DEPTH as u8 {
            assert_eq!(&*pq.pop().unwrap(), &[byte]);
        }
        assert_eq!(&*pq.pop().unwrap(), &[64]);
        assert!(pq.is_empty());
    }

    #[tokio::test]
    async fn an_oversized_source_frame_owns_lookahead_without_blocking_primary() {
        use std::future::Future;
        let (tx, mut rx) = frame_channel(8);
        let big = veil_bufpool::pooled_shared_from_vec(vec![7; 60 * 1024]);
        assert!(tx.send_reliable(big).await);
        let held = rx.recv_envelope().await.unwrap();
        let mut waiting = Box::pin(tx.send_reliable(frame(3, 9).1));
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        tx.try_send(frame(REALTIME, 250)).unwrap();
        assert_eq!(rx.recv().await.unwrap().0, REALTIME);
        // Draining ingress does not erase the large frame's debt/credit.
        drop(held);
        assert!(waiting.await);
        assert_eq!(&*rx.recv().await.unwrap().1, &[9]);
    }

    #[tokio::test]
    async fn closed_reliable_ingress_wakes_all_credit_waiters_before_scheduler_release() {
        use std::future::Future;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::task::{Wake, Waker};
        struct Flag(AtomicBool);
        impl Wake for Flag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        for drop_receiver in [false, true] {
            let (tx, mut rx) = frame_channel(8);
            assert!(
                tx.send_reliable(veil_bufpool::pooled_shared_from_vec(vec![7; 60 * 1024]))
                    .await
            );
            // A scheduler/child actor may retain this already admitted frame
            // beyond the session receiver's lifetime. Its debt stays real.
            let held = rx.recv_envelope().await.unwrap();
            assert_eq!(tx.reliable_credits.available_permits(), 0);
            let mut waiters = Vec::new();
            for byte in 0..4 {
                let flag = Arc::new(Flag(AtomicBool::new(false)));
                let waker = Waker::from(flag.clone());
                let mut waiting = Box::pin(tx.send_reliable(frame(3, byte).1));
                assert!(
                    waiting
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                flag.0.store(false, Ordering::SeqCst);
                waiters.push((waiting, flag, waker));
            }
            if drop_receiver {
                drop(rx);
            } else {
                rx.close();
            }
            for (mut waiting, flag, waker) in waiters {
                assert!(
                    flag.0.load(Ordering::SeqCst),
                    "closed ingress did not wake a reliable producer"
                );
                assert_eq!(
                    waiting.as_mut().poll(&mut Context::from_waker(&waker)),
                    Poll::Ready(false)
                );
            }
            assert_eq!(
                tx.reliable_credits.available_permits(),
                0,
                "closing must not forgive the scheduler's retained debt"
            );
            drop(held);
            assert_eq!(
                tx.reliable_credits.available_permits(),
                RELIABLE_SOURCE_QUEUE_DEPTH
            );
        }
    }

    #[tokio::test]
    async fn replacement_owner_end_closes_try_recv_after_queued_prefix() {
        let peer = [0x35; 32];
        let mut registry = crate::SessionTxRegistry::with_capacity(8);
        let mut old = registry.register_owned(peer, [1; 32]);
        let sender = registry.get_sender(&peer).unwrap().clone();
        sender.try_send(frame(3, 21)).unwrap();
        let mut replacement = registry.register_owned(peer, [2; 32]);
        assert_eq!(&*old.try_recv().unwrap().1, &[21]);
        assert!(
            matches!(old.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)),
            "try_recv ignored owner end while a borrowed sender kept ingress open"
        );
        assert!(matches!(
            sender.try_send(frame(3, 22)),
            Err(mpsc::error::TrySendError::Closed(_))
        ));
        assert!(matches!(
            replacement.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(registry.send_to(&peer, INTERACTIVE, vec![23]));
        assert_eq!(&*replacement.try_recv().unwrap().1, &[23]);
    }

    #[tokio::test]
    async fn closing_a_stalled_reliable_source_releases_waiters() {
        use crate::priority_queue::PriorityQueue;
        let (tx, mut rx) = frame_channel(1);
        let mut pq = PriorityQueue::with_default_weights();
        for byte in 0..RELIABLE_SOURCE_QUEUE_DEPTH as u8 {
            assert!(tx.send_reliable(frame(3, byte).1).await);
            pq.push_envelope(rx.recv_envelope().await.unwrap(), false);
        }
        let waiting = tokio::spawn(async move { tx.send_reliable(frame(3, 64).1).await });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        drop(rx);
        drop(pq);
        assert!(
            !tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
                .await
                .unwrap()
                .unwrap()
        );
    }

    #[tokio::test]
    async fn waiting_for_ingress_capacity_counts_toward_lossy_age() {
        use crate::priority_queue::{LOCAL_PRIMARY_MAX_AGE, PriorityQueue};
        use std::{future::Future, time::Duration};
        let (tx, mut rx) = frame_channel(1);
        tx.try_send(frame(REALTIME, 1)).unwrap();
        let mut waiting = Box::pin(tx.send(frame(REALTIME, 2)));
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        tokio::time::sleep(LOCAL_PRIMARY_MAX_AGE + Duration::from_millis(60)).await;
        rx.recv_envelope().await.unwrap();
        waiting.await.unwrap();
        let mut pq = PriorityQueue::with_default_weights();
        pq.push_envelope(rx.recv_envelope().await.unwrap(), true);
        assert!(pq.pop().is_none(), "blocked send renewed old media age");
        assert_eq!(pq.drops_total(), 1);
        tx.try_send(frame(REALTIME, 3)).unwrap();
        pq.push_envelope(rx.recv_envelope().await.unwrap(), true);
        assert_eq!(&*pq.pop().unwrap(), &[3]);
    }

    fn frame(priority: u8, byte: u8) -> PriorityFrame {
        (priority, veil_bufpool::pooled_shared_from_vec(vec![byte]))
    }

    struct NoDirectSend;
    impl veil_anonymity::circuit_carrier::DatagramCarrier for NoDirectSend {
        fn try_send(
            &self,
            _: &[u8; 32],
            _: &[u8],
            _: &mut dyn FnMut(usize) -> bool,
        ) -> veil_anonymity::circuit_carrier::CarrierSend {
            panic!("queue admission must never transmit directly")
        }
    }

    #[tokio::test]
    async fn carrier_uses_ordinary_capacity_and_cannot_overtake_reliable_data() {
        let carrier: std::sync::Arc<dyn veil_anonymity::circuit_carrier::DatagramCarrier> =
            std::sync::Arc::new(NoDirectSend);
        let weak = std::sync::Arc::downgrade(&carrier);
        let (tx, mut rx) = frame_channel(1);
        tx.try_send(frame(INTERACTIVE, 1)).unwrap();
        assert!(matches!(
            tx.try_send_on_carrier(frame(REALTIME, 2).1, weak.clone()),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        // The reserved capacity still exists; a carrier cannot spend it.
        assert_eq!(tx.capacity(), 2);
        let mut pq = crate::priority_queue::PriorityQueue::with_default_weights();
        pq.push_envelope(rx.recv_envelope().await.unwrap(), false);
        tx.try_send_on_carrier(frame(REALTIME, 2).1, weak.clone())
            .unwrap();
        let routed = rx.recv_envelope().await.unwrap();
        assert_eq!(routed.frame.0, INTERACTIVE);
        assert!(std::sync::Weak::ptr_eq(
            routed.carrier.as_ref().unwrap(),
            &weak
        ));
        pq.push_envelope(routed, true);
        assert!(pq.pop_datagram_envelope_if(|bytes| bytes == [2]).is_none());
        assert_eq!(&*pq.pop().unwrap(), &[1]);
        let routed = pq.pop_datagram_envelope_if(|bytes| bytes == [2]).unwrap();
        let admitted = routed.queued_at;
        pq.restore_lossy_envelope(routed);
        let routed = pq.pop_datagram_envelope_if(|bytes| bytes == [2]).unwrap();
        assert_eq!(routed.queued_at, admitted);
        assert_eq!(routed.frame.0, INTERACTIVE);
        assert_eq!(&*routed.frame.1, &[2]);
        assert!(std::sync::Weak::ptr_eq(
            routed.carrier.as_ref().unwrap(),
            &weak
        ));
        drop(carrier);
        assert!(
            routed.carrier.unwrap().upgrade().is_none(),
            "queued routes must not retain transports"
        );
    }

    #[tokio::test]
    async fn full_ordinary_lane_does_not_block_reserved_ingress() {
        let (tx, mut rx) = frame_channel(2);
        tx.try_send(frame(INTERACTIVE, 1)).unwrap();
        tx.try_send(frame(INTERACTIVE, 2)).unwrap();
        assert!(matches!(
            tx.try_send(frame(INTERACTIVE, 3)),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        tx.try_send(frame(REALTIME, 4)).unwrap();
        assert_eq!(rx.recv().await.unwrap().1[0], 4);
        assert_eq!(rx.recv().await.unwrap().1[0], 1);
        assert_eq!(rx.recv().await.unwrap().1[0], 2);
    }

    #[tokio::test]
    async fn ordinary_lane_is_not_starved_by_a_continuous_reserved_producer() {
        let (tx, mut rx) = frame_channel(16);
        tx.try_send(frame(INTERACTIVE, 99)).unwrap();
        for _ in 0..16 {
            tx.try_send(frame(REALTIME, 1)).unwrap();
        }
        for _ in 0..MAX_RESERVED_BURST / 2 {
            assert_eq!(rx.recv().await.unwrap().1[0], 1);
        }
        for _ in 0..MAX_RESERVED_BURST / 2 {
            assert_eq!(rx.try_recv().unwrap().1[0], 1);
        }
        assert_eq!(rx.try_recv().unwrap().1[0], 99);
    }

    #[tokio::test]
    async fn closing_drains_both_lanes_and_wakes_a_waiting_receiver() {
        let (tx, mut rx) = frame_channel(2);
        tx.try_send(frame(INTERACTIVE, 1)).unwrap();
        tx.try_send(frame(REALTIME, 2)).unwrap();
        drop(tx);
        assert!(rx.recv().await.is_some());
        assert!(rx.recv().await.is_some());
        assert!(rx.recv().await.is_none());
        let (tx, mut rx) = frame_channel(2);
        let waiter = tokio::spawn(async move { rx.recv().await });
        tokio::task::yield_now().await;
        drop(tx);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), waiter)
                .await
                .unwrap()
                .unwrap()
                .is_none()
        );
    }
}
