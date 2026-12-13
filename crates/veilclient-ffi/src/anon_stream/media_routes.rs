//! Private per-call receive addresses. Every control byte below travels inside
//! the call's existing directional AEAD; none is a relay scheduling instruction.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) const CONTROL_MAGIC: &[u8; 4] = b"VMR1";
const ROUTE_BYTES: usize = 81;
const REFRESH_AFTER: Duration = Duration::from_secs(240);
// Retain the replaced address for four advertisement ticks. Holding it
// for 30s across repeated repairs can occupy two extra slots per plane.
const PRIVATE_RETIRE_GRACE: Duration = Duration::from_secs(8);
const PROBE_STALE_AFTER: Duration = Duration::from_secs(12);
const PROBE_IDLE_AFTER: Duration = Duration::from_secs(2);
const PROBE_RETRY_AFTER: Duration = Duration::from_secs(6);
const DATAGRAM_WARM_TIMEOUT: Duration = Duration::from_secs(3);
const BOOTSTRAP_RETRY_AFTER: Duration = Duration::from_secs(12);
pub(crate) const BOOTSTRAP_MAX_BYTES: usize =
    1 + crate::media::MEDIA_SEAL_OVERHEAD + 21 + ROUTE_BYTES * 4;

// Only a fresh camera cell already on an established private route may
// cross two 200 ms budget boundaries. In a room the previous window can
// already be full when three listeners need both fragments of a keyframe.
// Keep the original deadline as the anchor. No extra bytes or retry credit.
fn private_queue_deadline(
    plane: LocalMediaPlane,
    deadline: std::time::Instant,
    now: std::time::Instant,
) -> std::time::Instant {
    if matches!(plane, LocalMediaPlane::Secondary) && now < deadline {
        deadline + Duration::from_millis(250)
    } else {
        deadline
    }
}

#[derive(Default)]
struct BootstrapBudget {
    revision: u64,
    sent: u8,
    retry_at: Option<tokio::time::Instant>,
}

impl BootstrapBudget {
    fn admit(
        &mut self,
        revision: u64,
        now: tokio::time::Instant,
        peer_reached_primary: bool,
    ) -> bool {
        if self.revision != revision {
            self.revision = revision;
            self.sent = 0;
            self.retry_at = None;
        }
        // An authenticated packet on this receive circuit proves that the
        // peer learned our address. The in-call control lane still advertises
        // every tick. Bootstrap each new revision once, even after delivery.
        if self.sent > 0 && peer_reached_primary {
            return false;
        }
        if self.retry_at.is_some_and(|retry_at| now < retry_at) {
            return false;
        }
        if self.sent < 4 {
            self.sent += 1;
        }
        if self.sent == 4 {
            self.retry_at = Some(now + BOOTSTRAP_RETRY_AFTER);
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReceiveAddress {
    pub(super) plane: u8,
    pub(super) relay: [u8; 32],
    pub(super) cookie: [u8; 16],
    pub(super) intro_key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Offer {
    channel: u64,
    revision: u64,
    routes: Vec<ReceiveAddress>,
}

impl Offer {
    fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(21 + ROUTE_BYTES * self.routes.len());
        body.extend_from_slice(CONTROL_MAGIC);
        body.extend_from_slice(&self.channel.to_be_bytes());
        body.extend_from_slice(&self.revision.to_be_bytes());
        body.push(self.routes.len() as u8);
        for route in &self.routes {
            body.push(route.plane);
            body.extend_from_slice(&route.relay);
            body.extend_from_slice(&route.cookie);
            body.extend_from_slice(&route.intro_key);
        }
        body
    }

    fn separate_auxiliary(&self) -> bool {
        self.routes.iter().any(|route| route.plane >= 2)
    }

    fn legacy(&self) -> Self {
        Self {
            channel: self.channel,
            revision: self.revision,
            routes: self
                .routes
                .iter()
                .filter(|r| r.plane < 2)
                .cloned()
                .collect(),
        }
    }

    fn receive_address(&self, source: usize) -> Option<&ReceiveAddress> {
        let index = if self.separate_auxiliary() {
            source
        } else {
            receive_plane_index(source)
        };
        self.routes.iter().find(|r| r.plane as usize == index)
    }

    fn decode(body: &[u8]) -> Option<Self> {
        if body.len() < 21 || !body.starts_with(CONTROL_MAGIC) {
            return None;
        }
        let count = body[20] as usize;
        if !(1..=4).contains(&count) || body.len() != 21 + ROUTE_BYTES * count {
            return None;
        }
        let channel = u64::from_be_bytes(body[4..12].try_into().ok()?);
        let revision = u64::from_be_bytes(body[12..20].try_into().ok()?);
        if channel == 0 || revision == 0 {
            return None;
        }
        let mut routes = Vec::with_capacity(count);
        let mut seen = 0u8;
        for entry in body[21..].chunks_exact(ROUTE_BYTES) {
            let plane = entry[0];
            if plane > 3 || seen & (1 << plane) != 0 {
                return None;
            }
            seen |= 1 << plane;
            let relay = entry[1..33].try_into().ok()?;
            let cookie = entry[33..49].try_into().ok()?;
            let intro_key = entry[49..81].try_into().ok()?;
            if relay == [0; 32] || cookie == [0; 16] || intro_key == [0; 32] {
                return None;
            }
            routes.push(ReceiveAddress {
                plane,
                relay,
                cookie,
                intro_key,
            });
        }
        // An offer always includes its primary receive path. Video may follow
        // later without delaying audio while its circuit is being constructed.
        routes.sort_unstable_by_key(|route| route.plane);
        (seen & 1 != 0).then_some(Self {
            channel,
            revision,
            routes,
        })
    }
}

#[derive(Default)]
struct OfferInbox {
    highest: Option<Offer>,
}

impl OfferInbox {
    fn accept(&mut self, offer: Offer) {
        if let Some(highest) = &self.highest {
            let generation = (offer.channel, offer.revision);
            let current = (highest.channel, highest.revision);
            if generation < current {
                return;
            }
            // Once this channel proves the extended decoder, its compatibility
            // copy must not collapse auxiliary receive paths, even if reordered
            // from a newer publication. A new channel may be a legacy peer.
            if offer.channel == highest.channel
                && highest.separate_auxiliary()
                && !offer.separate_auxiliary()
            {
                return;
            }
            if generation == current && offer != *highest {
                // A lost full offer can arrive after its compatibility copy.
                // Only adding addresses is allowed at the same generation;
                // changing any already accepted address still requires a revision.
                let extension = offer.routes.len() > highest.routes.len()
                    && highest.routes.iter().all(|old| offer.routes.contains(old));
                if !extension {
                    return;
                }
            }
        }
        // Identical offers retry a failed/expired route. A conflicting address
        // must use a new revision; it cannot reuse the current generation.
        self.highest = Some(offer.clone());
    }

    #[cfg(test)]
    fn is_current(&self, offer: &Offer) -> bool {
        self.highest.as_ref() == Some(offer)
    }

    fn destination(&self, plane: usize) -> Option<(u64, &ReceiveAddress)> {
        let offer = self.highest.as_ref()?;
        Some((offer.channel, offer.receive_address(plane)?))
    }
}

struct PinnedRoute {
    services: veil_node_runtime::NodeServices,
    circuit: Arc<veil_node_runtime::DataCircuit>,
    feed: tokio::task::JoinHandle<()>,
    cookie: [u8; 16],
    relay: [u8; 32],
    created: Instant,
    // Diagnostic snapshot only: superseded runners can exit after a new
    // route is built. The circuit's exact TX registration owns its lifetime.
    close_generation: u64,
    last_activity: Mutex<(u64, Instant)>,
    last_probe: Mutex<Option<Instant>>,
    receive_activity: Arc<AtomicU64>,
    peer_delivered: Arc<AtomicBool>,
    probe_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    local_datagram_lane: u8,
}

impl PinnedRoute {
    fn is_live(&self) -> bool {
        let mut last_activity = self.last_activity.lock().unwrap_or_else(|p| p.into_inner());
        let generation = self.receive_activity.load(Ordering::Acquire);
        if generation != last_activity.0 {
            *last_activity = (generation, Instant::now());
        }
        self.created.elapsed() < REFRESH_AFTER
            && last_activity.1.elapsed() < PROBE_STALE_AFTER
            && self.services.data_circuit_session_current(&self.circuit)
    }

    async fn prepare_datagram(&self) {
        let deadline = tokio::time::Instant::now() + DATAGRAM_WARM_TIMEOUT;
        while self
            .services
            .request_local_circuit_datagram(&self.circuit, self.local_datagram_lane)
            == veil_session::LocalDatagramChannelState::Warming
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Teach old relays the exact return child once, before publication.
        // Wait for its echo (with bounded retry) so immediate media does not
        // collide with these padded bootstrap cells in the short source queue.
        let baseline = self.receive_activity.load(Ordering::Acquire);
        self.probe_datagram();
        let mut next_probe = tokio::time::Instant::now() + Duration::from_millis(250);
        while self.receive_activity.load(Ordering::Acquire) == baseline
            && tokio::time::Instant::now() < deadline
        {
            if tokio::time::Instant::now() >= next_probe {
                self.probe_datagram();
                next_probe += Duration::from_millis(250);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn probe(&self) {
        // Each private circuit uses its producer's bounded endpoint queue.
        // Do not enqueue another padded check while the previous echo is
        // fresh, or duplicate an admitted probe before its next retry turn.
        if self
            .last_activity
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .1
            .elapsed()
            < PROBE_IDLE_AFTER
        {
            return;
        }
        let mut last_probe = self.last_probe.lock().unwrap_or_else(|p| p.into_inner());
        if last_probe.is_some_and(|sent| sent.elapsed() < PROBE_RETRY_AFTER) {
            return;
        }
        // Check the same loss-tolerant child used by this route. Progress on
        // the independent reliable recovery queue says nothing about this
        // carrier, and recovery backlog must not expire a healthy media path.
        // The cookie/probe body, cadence, stale gate and relay-neutral headers
        // stay unchanged; loss on this child still expires the route normally.
        let baseline = self.receive_activity.load(Ordering::Acquire);
        if !self.probe_datagram() {
            return;
        }
        *last_probe = Some(Instant::now());
        let services = self.services.clone();
        let circuit = Arc::clone(&self.circuit);
        let cookie = self.cookie;
        let lane = self.local_datagram_lane;
        let activity = Arc::clone(&self.receive_activity);
        let deadline = tokio::time::Instant::now() + DATAGRAM_WARM_TIMEOUT;
        let mut pending = self.probe_task.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(old) = pending.take() {
            old.abort();
        }
        // The carrier is loss-tolerant: queue admission is not an echo. A
        // synchronized set of padded checks can exceed the unchanged shared
        // source window. Retry at most twice in the existing 3-s confirmation
        // window, off the media worker/route lock, and only without new receipt.
        *pending = Some(tokio::spawn(async move {
            for _ in 0..2 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if tokio::time::Instant::now() >= deadline
                    || activity.load(Ordering::Acquire) != baseline
                    || !services.data_circuit_session_current(&circuit)
                {
                    break;
                }
                Self::send_probe_datagram(&services, &circuit, &cookie, lane);
            }
        }));
    }

    fn probe_datagram(&self) -> bool {
        Self::send_probe_datagram(
            &self.services,
            &self.circuit,
            &self.cookie,
            self.local_datagram_lane,
        )
    }

    fn send_probe_datagram(
        services: &veil_node_runtime::NodeServices,
        circuit: &veil_node_runtime::DataCircuit,
        cookie: &[u8; 16],
        lane: u8,
    ) -> bool {
        let _ = services.request_local_circuit_datagram(circuit, lane);
        let mut body = cookie.to_vec();
        body.extend_from_slice(veil_anonymity::circuit_data::CIRCUIT_PROBE_MAGIC);
        services
            .send_circuit_datagram_on_local_lane_detailed(circuit, &body, lane)
            .is_ok()
    }
}

impl Drop for PinnedRoute {
    fn drop(&mut self) {
        self.feed.abort();
        if let Some(task) = self
            .probe_task
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            task.abort();
        }
        self.services.retire_data_circuit(&self.circuit);
    }
}

/// A circuit becomes owned before its first confirmation await. Cancellation
/// during a probe closes the receive sink and feed instead of orphaning them.
async fn begin_private_route(
    core: &CircuitCells,
    relay: [u8; 32],
    owner: &MediaRoutes,
    pending: Option<[u8; 32]>,
) -> Option<PinnedRoute> {
    let registration = outbound_registration(&core.reg_kp, &core.epoch, true).ok()?;
    let (circuit, rx) = match pending {
        Some(first) => core.services.open_alternate_stream_circuit(
            relay,
            &registration.keypair,
            &registration.epoch,
            CIRCUIT_HOPS,
            &core.path_group,
            first,
        ),
        None => {
            core.services
                .open_stream_circuit_to_rendezvous_relay_in_group(
                    relay,
                    &registration.keypair,
                    &registration.epoch,
                    CIRCUIT_HOPS,
                    Some(&core.path_group),
                )
                .await
        }
    }
    .ok()?;
    let circuit = Arc::new(circuit);
    let receive_activity = Arc::new(AtomicU64::new(0));
    let peer_delivered = Arc::new(AtomicBool::new(false));
    let feed = tokio::spawn(run_circuit_feed(
        core.services.clone(),
        rx,
        core.in_tx.clone(),
        None,
        None,
        Arc::clone(&core.peer_tags),
        Some(circuit.confirmed_flag()),
        CircuitFeedMode::Media {
            peer: owner.peer,
            channel: owner.channel,
            cipher: Arc::clone(&owner.cipher),
            receive_activity: Arc::clone(&receive_activity),
            peer_delivered: Arc::clone(&peer_delivered),
            #[cfg(test)]
            received_cells: Some(Arc::clone(
                &owner.received_cells[owner
                    .cores
                    .iter()
                    .position(|owned| std::ptr::eq(owned, core))
                    .unwrap()],
            )),
        },
    ));
    let close_generation = circuit.first_hop_close_generation();
    let owned = PinnedRoute {
        services: core.services.clone(),
        circuit,
        feed,
        cookie: registration.cookie,
        relay,
        created: Instant::now(),
        close_generation,
        last_activity: Mutex::new((0, Instant::now())),
        last_probe: Mutex::new(None),
        receive_activity,
        peer_delivered,
        probe_task: Mutex::new(None),
        local_datagram_lane: core.local_datagram_lane,
    };
    Some(owned)
}

async fn confirm_private_route(core: &CircuitCells, owned: PinnedRoute) -> Option<PinnedRoute> {
    if !confirm_circuit_with_probe(&core.services, &owned.circuit, &owned.cookie).await {
        return None;
    }
    owned.is_live().then_some(owned)
}

async fn finish_private_route(core: &CircuitCells, owned: PinnedRoute) -> Option<PinnedRoute> {
    let owned = confirm_private_route(core, owned).await?;
    owned.prepare_datagram().await;
    owned.is_live().then_some(owned)
}

async fn open_private_route(
    core: &CircuitCells,
    relay: [u8; 32],
    owner: &MediaRoutes,
) -> Option<PinnedRoute> {
    let owned = begin_private_route(core, relay, owner, None).await?;
    finish_private_route(core, owned).await
}

async fn open_video_sender(
    core: &CircuitCells,
    relay: [u8; 32],
    owner: &MediaRoutes,
) -> Option<PinnedRoute> {
    let owned = begin_private_route(core, relay, owner, None).await?;
    let first = owned.circuit.first_hop();
    // The receiver fixes the terminus. Retrying via the same congested
    // link cannot help. Keep one pending path and at most one alternative.
    let primary = finish_private_route(core, owned);
    tokio::pin!(primary);
    tokio::select! {
        result = &mut primary => return result,
        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
    }
    let Some(other) = begin_private_route(core, relay, owner, Some(first)).await else {
        return primary.await;
    };
    let backup = finish_private_route(core, other);
    tokio::pin!(backup);
    tokio::select! {
        result = &mut primary => match result {Some(route) => Some(route), None => backup.await},
        result = &mut backup => match result {Some(route) => Some(route), None => primary.await},
    }
}

/// Give the preferred relay a short head start, then open alternatives while
/// it confirms. Losing candidates drop their owned receive routes.
async fn first_ready_private_route<C, R, F>(
    candidates: impl IntoIterator<Item = C>,
    mut open: impl FnMut(C) -> F,
) -> Option<R>
where
    F: std::future::Future<Output = Option<R>>,
{
    use futures::StreamExt;
    const CONCURRENT_ATTEMPTS: usize = 3;
    const STAGGER: Duration = Duration::from_millis(250);
    let attempts = futures::stream::iter(candidates.into_iter().enumerate())
        .map(|(index, candidate)| {
            let opening = open(candidate);
            async move {
                if index != 0 {
                    tokio::time::sleep(STAGGER * index.min(CONCURRENT_ATTEMPTS - 1) as u32).await;
                }
                opening.await
            }
        })
        .buffer_unordered(CONCURRENT_ATTEMPTS);
    futures::pin_mut!(attempts);
    while let Some(route) = attempts.next().await {
        if route.is_some() {
            return route;
        }
    }
    None
}

async fn open_until_receive_repair<T>(
    repairs: &mut tokio::sync::watch::Receiver<()>,
    opening: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = repairs.changed() => None,
        route = opening => Some(route),
    }
}

/// The fallback pools are used only while a peer is older or a private route
/// is not yet ready. Dedicated send/receive handles belong to this call.
pub(crate) struct MediaRoutes {
    peer: [u8; 32],
    channel: u64,
    relay_offset: usize,
    cores: [CircuitCells; 4],
    cipher: Arc<crate::media::MediaCipher>,
    bootstrap_sender: Option<Arc<AppSender>>,
    private_start: std::sync::OnceLock<tokio::time::Instant>,
    fallback_enabled: [AtomicBool; 4],
    outgoing: [tokio::sync::Mutex<Option<(ReceiveAddress, PinnedRoute, u64)>>; 4],
    repair_generation: [AtomicU64; 4],
    outgoing_changes: [tokio::sync::watch::Sender<()>; 4],
    incoming_repairs: tokio::sync::watch::Sender<()>,
    offers: Mutex<OfferInbox>,
    closed: AtomicBool,
    secondary_active: AtomicBool,
    screen_active: AtomicBool,
    screen_requested: tokio::sync::Notify,
    control_active: AtomicBool,
    incoming: Mutex<IncomingRoutes>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    #[cfg(test)]
    legacy_peer: AtomicBool,
    #[cfg(test)]
    received_cells: [Arc<AtomicU64>; 4],
    #[cfg(test)]
    private_sent: [AtomicU64; 4],
    #[cfg(test)]
    fallback_attempts: [AtomicU64; 4],
}

#[derive(Default)]
struct IncomingRoutes {
    addresses: [Option<ReceiveAddress>; 4],
    revision: u64,
    primary_delivered: Option<Arc<AtomicBool>>,
}

impl MediaRoutes {
    pub(super) fn new(
        peer: [u8; 32],
        channel: u64,
        cores: [CircuitCells; 4],
        cipher: Arc<crate::media::MediaCipher>,
        bootstrap_sender: Option<Arc<AppSender>>,
    ) -> Arc<Self> {
        use std::hash::BuildHasher;
        // A local scheduling offset, never published or used for authentication.
        let relay_offset =
            std::collections::hash_map::RandomState::new().hash_one(channel) as usize;
        Arc::new(Self {
            relay_offset,
            peer,
            channel,
            cores,
            cipher,
            bootstrap_sender,
            private_start: Default::default(),
            fallback_enabled: std::array::from_fn(|_| AtomicBool::new(false)),
            outgoing: std::array::from_fn(|_| tokio::sync::Mutex::new(None)),
            repair_generation: std::array::from_fn(|_| AtomicU64::new(0)),
            outgoing_changes: std::array::from_fn(|_| tokio::sync::watch::channel(()).0),
            incoming_repairs: tokio::sync::watch::channel(()).0,
            offers: Mutex::new(OfferInbox::default()),
            closed: AtomicBool::new(false),
            secondary_active: AtomicBool::new(false),
            screen_active: AtomicBool::new(false),
            screen_requested: tokio::sync::Notify::new(),
            control_active: AtomicBool::new(false),
            incoming: Mutex::new(IncomingRoutes::default()),
            tasks: Mutex::new(Vec::new()),
            #[cfg(test)]
            legacy_peer: AtomicBool::new(false),
            #[cfg(test)]
            received_cells: std::array::from_fn(|_| Arc::new(AtomicU64::new(0))),
            #[cfg(test)]
            private_sent: std::array::from_fn(|_| AtomicU64::new(0)),
            #[cfg(test)]
            fallback_attempts: std::array::from_fn(|_| AtomicU64::new(0)),
        })
    }

    pub(crate) fn start(self: &Arc<Self>, runtime: &tokio::runtime::Handle) {
        let mut tasks = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        if !tasks.is_empty() || self.closed.load(Ordering::Acquire) {
            return;
        }
        if self.bootstrap_sender.is_some() {
            self.private_start.get_or_init(tokio::time::Instant::now);
        }
        let receive_planes = self.receive_plane_count();
        for plane in 0..receive_planes {
            let routes = Arc::clone(self);
            // Each receiver races up to three circuit registrations. Starting
            // all planes at once for every participant can crowd the primary
            // audio path out of the first hop. Stagger only initial setup,
            // while keeping the legacy two-plane offer compatible.
            tasks.push(runtime.spawn(async move {
                // Publish a screen address when either side needs one.
                // A local producer wakes its receiver, whose authenticated
                // offer wakes the peer receiver. Notify retains an early
                // request even if it arrives before this task is polled.
                if plane == 2 {
                    routes.screen_requested.notified().await;
                }
                let delay_ms = match plane {
                    0 | 2 => 0,
                    1 => 500,
                    3 => 1000,
                    _ => 1500,
                };
                if delay_ms != 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                routes.run_receiver(plane).await;
            }));
        }
        for plane in 0..4 {
            let routes = Arc::clone(self);
            tasks.push(runtime.spawn(routes.run_sender(plane)));
        }
        let routes = Arc::clone(self);
        tasks.push(runtime.spawn(routes.advertise()));
    }

    fn receive_plane_count(&self) -> usize {
        #[cfg(test)]
        if self.legacy_peer.load(Ordering::Acquire) {
            return 2;
        }
        4
    }

    fn outgoing_active(&self, i: usize) -> bool {
        match i {
            0 => true,
            1 => self.secondary_active.load(Ordering::Acquire),
            2 => self.screen_active.load(Ordering::Acquire),
            3 => self.control_active.load(Ordering::Acquire),
            _ => unreachable!("unknown local producer"),
        }
    }

    fn advertisement_offers(&self, offer: Offer) -> Vec<Offer> {
        if self.receive_plane_count() == 2 {
            return vec![offer.legacy()];
        }
        let peer_extended = self
            .offers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .highest
            .as_ref()
            .is_some_and(Offer::separate_auxiliary);
        if offer.separate_auxiliary() && !peer_extended {
            // Existing peers reject extra route IDs but swallow VMR1 control
            // before media decoding. The companion has their exact old shape.
            let legacy = offer.legacy();
            vec![offer, legacy]
        } else {
            vec![offer]
        }
    }

    pub(crate) fn accept_control(&self, body: &[u8]) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let Some(offer) = Offer::decode(body) else {
            return;
        };
        #[cfg(test)]
        if self.legacy_peer.load(Ordering::Acquire) && offer.separate_auxiliary() {
            return;
        }
        let mut offers = self.offers.lock().unwrap_or_else(|p| p.into_inner());
        if !self.closed.load(Ordering::Acquire) {
            let previous = OfferInbox {
                highest: offers.highest.clone(),
            };
            offers.accept(offer);
            if offers
                .highest
                .as_ref()
                .is_some_and(|o| o.routes.iter().any(|r| r.plane == 2))
            {
                self.screen_requested.notify_one();
            }
            for (i, changes) in self.outgoing_changes.iter().enumerate() {
                if previous.destination(i) != offers.destination(i) {
                    changes.send_modify(|_| {});
                }
            }
        }
    }

    pub(crate) fn stop(&self) {
        self.closed.store(true, Ordering::Release);
        for core in &self.cores {
            if let Some(owner) = &core.producer_owner {
                owner.close();
            }
        }
        for task in self
            .tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
        {
            task.abort();
        }
        for route in &self.outgoing {
            if let Ok(mut route) = route.try_lock() {
                route.take();
            }
        }
    }

    // An authenticated offer has its own delivery path. Do not race it with
    // a second full set of pools during room setup. Stagger the safety
    // net across legs. Failed offers, repairs and previously working paths
    // retain immediate fallback. No packet waits in memory for negotiation.
    fn awaiting_private_route(&self, i: usize) -> bool {
        self.awaiting_private_route_at(i, tokio::time::Instant::now())
    }

    fn awaiting_private_route_at(&self, i: usize, now: tokio::time::Instant) -> bool {
        // Allow two offer intervals for control and four for media.
        let grace_ms = if i == 3 { 4000 } else { 8000 };
        !self.fallback_enabled[i].load(Ordering::Acquire)
            && self.repair_generation[i].load(Ordering::Acquire) == 0
            && self.private_start.get().is_some_and(|start| {
                now.saturating_duration_since(*start)
                    < Duration::from_millis(grace_ms + (self.relay_offset % 1000) as u64)
            })
    }

    pub(crate) async fn warm(&self, plane: LocalMediaPlane) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let i = plane_index(plane);
        if i == 1 {
            // Incoming video addresses remain published even when our camera
            // is off. Only the first outgoing video packet needs a send route.
            if !self.secondary_active.swap(true, Ordering::AcqRel) {
                self.outgoing_changes[i].send_modify(|_| {});
            }
        } else if i == 2 {
            self.screen_active.store(true, Ordering::Release);
            self.screen_requested.notify_one();
        } else if i == 3 {
            self.control_active.store(true, Ordering::Release);
        }
        if self.awaiting_private_route(i) {
            return;
        }
        if self.outgoing[i].try_lock().is_ok_and(|route| {
            route.as_ref().is_some_and(|(_, path, generation)| {
                *generation == self.repair_generation[i].load(Ordering::Acquire) && path.is_live()
            })
        }) {
            return;
        }
        self.cores[i]
            .ensure_outbound_opening(self.peer, RouteClass::Bulk)
            .await;
    }

    pub(crate) fn repair(&self) {
        for i in 0..self.cores.len() {
            self.repair_generation[i].fetch_add(1, Ordering::AcqRel);
            if let Ok(mut route) = self.outgoing[i].try_lock() {
                route.take();
            }
            self.outgoing_changes[i].send_modify(|_| {});
        }
        self.incoming_repairs.send_modify(|_| {});
    }

    pub(crate) async fn send(&self, plane: LocalMediaPlane, sealed: &SealedMediaCell) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let i = plane_index(plane);
        let core = &self.cores[i];
        let Some(mut outgoing) = sealed.lock_while_fresh(&self.outgoing[i]).await else {
            // Expiry at the endpoint must not look like a route failure.
            return true;
        };
        if outgoing.as_ref().is_some_and(|(_, route, generation)| {
            !route.is_live() || *generation != self.repair_generation[i].load(Ordering::Acquire)
        }) {
            if veil_session::rt_trace::rt_trace_enabled()
                && let Some((address, route, generation)) = outgoing.as_ref()
            {
                log::info!(
                    "media.private_route.retired at_ms={} peer={} plane={i} relay={} age_ms={} echo_age_ms={} repair_generation={generation}/{}",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis(),
                    veil_util::hex_short(&self.peer),
                    veil_util::hex_short(&address.relay),
                    route.created.elapsed().as_millis(),
                    route
                        .last_activity
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .1
                        .elapsed()
                        .as_millis(),
                    self.repair_generation[i].load(Ordering::Acquire),
                );
            }
            outgoing.take();
        }
        if let Some((address, owned, _)) = outgoing.as_ref() {
            let route = CircuitRoute {
                circuit: Arc::clone(&owned.circuit),
                _lifetime: None,
                rendezvous_node: Some(address.relay),
                first_hop_close_generation: owned.close_generation,
                peer_cookie: address.cookie,
                envelope: CircuitEnvelope::ProtectedIntro {
                    peer_tag: outbound_peer_tag(&core.outbound_peer_tags, self.peer),
                    receiver_x25519_pk: address.intro_key,
                },
                stats: None,
            };
            let mut cell = vec![crate::media::MEDIA_MAGIC];
            cell.extend_from_slice(sealed.as_bytes());
            let Ok(env) = core.stream_envelope(&route, &cell, true) else {
                return false;
            };
            let result = match sealed.local_deadline() {
                Some(deadline) => core.services.send_circuit_datagram_on_local_lane_before(
                    &route.circuit,
                    &env,
                    core.local_datagram_lane,
                    private_queue_deadline(plane, deadline.into_std(), std::time::Instant::now()),
                ),
                None => core.services.send_circuit_datagram_on_local_lane_detailed(
                    &route.circuit,
                    &env,
                    core.local_datagram_lane,
                ),
            };
            crate::media::trace_sealed_cell(
                match &result {
                    Ok(()) => "onion_private_local_ok",
                    Err(veil_node_runtime::DataCircuitSendError::QueueFull) => "onion_private_full",
                    Err(veil_node_runtime::DataCircuitSendError::PayloadTooLarge) => {
                        "onion_private_oversize"
                    }
                    Err(veil_node_runtime::DataCircuitSendError::NoRelays) => {
                        "onion_private_no_route"
                    }
                },
                &self.peer,
                sealed.as_bytes(),
            );
            match result {
                Ok(()) => {
                    #[cfg(test)]
                    self.private_sent[i].fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                Err(
                    veil_node_runtime::DataCircuitSendError::QueueFull
                    | veil_node_runtime::DataCircuitSendError::PayloadTooLarge,
                ) => {
                    // Local congestion drops this lossy cell, not the circuit.
                    // Retrying via another pool would amplify the same backlog.
                    return false;
                }
                Err(veil_node_runtime::DataCircuitSendError::NoRelays) => {}
            }
            // The next repeated authenticated offer retries construction.
            outgoing.take();
        }
        drop(outgoing);
        if self.awaiting_private_route(i) {
            return false;
        }
        self.send_fallback(plane, sealed).await
    }

    async fn send_fallback(&self, plane: LocalMediaPlane, sealed: &SealedMediaCell) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let i = plane_index(plane);
        #[cfg(test)]
        self.fallback_attempts[i].fetch_add(1, Ordering::Relaxed);
        crate::media::trace_sealed_cell("onion_fallback_begin", &self.peer, sealed.as_bytes());
        let receiver = self
            .offers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .highest
            .as_ref()
            .and_then(|offer| offer.receive_address(i))
            .cloned();
        self.cores[i]
            .send_datagram_to_receiver(self.peer, sealed, receiver.as_ref())
            .await
    }

    // A confirmed private sender supersedes its isolated bootstrap pool.
    // In-flight selections retain their own guard. A racing late publication
    // or a busy pool is handled on the next maintenance tick. On path loss,
    // send_fallback starts a fresh open without waiting for maintenance.
    fn release_bootstrap_pool(&self, i: usize) {
        let core = &self.cores[i];
        if core.producer_owner.is_some()
            && let Ok(mut pool) = core.outbound_circuits.try_lock()
        {
            let retired = pool.remove(&self.peer);
            drop(pool);
            drop(retired);
        }
    }

    async fn refresh_outgoing(self: &Arc<Self>, i: usize) {
        let core = &self.cores[i];
        let offer = self
            .offers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .highest
            .clone();
        if let Some(offer) = offer
            && let Some(address) = offer.receive_address(i)
        {
            let repair_generation = self.repair_generation[i].load(Ordering::Acquire);
            let ready =
                self.outgoing[i]
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(|(old, route, generation)| {
                        old == address && route.is_live() && *generation == repair_generation
                    });
            if ready && let Some((_, route, _)) = self.outgoing[i].lock().await.as_ref() {
                route.probe();
                self.release_bootstrap_pool(i);
            }
            if ready {
                return;
            }
            let opened = if i == 1 || i == 2 {
                open_video_sender(core, address.relay, self).await
            } else {
                open_private_route(core, address.relay, self).await
            };
            if let Some(route) = opened {
                let mut outgoing = self.outgoing[i].lock().await;
                let offers = self.offers.lock().unwrap_or_else(|p| p.into_inner());
                if offers.destination(i) == Some((offer.channel, address))
                    && !self.closed.load(Ordering::Acquire)
                    && self.repair_generation[i].load(Ordering::Acquire) == repair_generation
                {
                    if veil_session::rt_trace::rt_trace_enabled() {
                        log::info!(
                            "media.private_route.ready at_ms={} peer={} plane={i} relay={} revision={} repair_generation={repair_generation}",
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis(),
                            veil_util::hex_short(&self.peer),
                            veil_util::hex_short(&address.relay),
                            offer.revision,
                        );
                    }
                    *outgoing = Some((address.clone(), route, repair_generation));
                    self.fallback_enabled[i].store(true, Ordering::Release);
                    drop(offers);
                    self.release_bootstrap_pool(i);
                }
            }
        }
    }

    async fn run_sender(self: Arc<Self>, i: usize) {
        self.run_sender_with(i, || self.refresh_outgoing(i)).await;
    }

    async fn run_sender_with<F: std::future::Future<Output = ()>>(
        &self,
        i: usize,
        mut refresh: impl FnMut() -> F,
    ) {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut changes = self.outgoing_changes[i].subscribe();
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = changes.changed() => {}
            }
            if self.closed.load(Ordering::Acquire) {
                break;
            }
            while self.outgoing_active(i) {
                // The in-progress route owns its cleanup. Drop it as soon as
                // this plane gets a different address or a repair generation.
                tokio::select! {
                    biased;
                    _ = changes.changed() => {}
                    _ = refresh() => break,
                }
            }
        }
    }

    /// Receive publication and repair must progress while an unrelated outgoing
    /// circuit waits for confirmation. Each direction has one bounded worker.
    async fn run_receiver(self: Arc<Self>, i: usize) {
        let core = &self.cores[i];
        let Some(intro_key) = core.services.stream_peer_intro_public_key() else {
            return;
        };
        let mut incoming: Option<PinnedRoute> = None;
        let mut incoming_generation = 0;
        let mut last_repair = 0;
        let mut failed_relays = std::collections::VecDeque::new();
        let mut retired = Vec::<(Instant, PinnedRoute)>::new();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut repairs = self.incoming_repairs.subscribe();
        let mut repair_now = false;
        loop {
            if !repair_now {
                tokio::select! {
                    biased;
                    _ = repairs.changed() => {}
                    _ = tick.tick() => {}
                }
            }
            repair_now = false;
            if self.closed.load(Ordering::Acquire) {
                break;
            }
            retired.retain(|(since, _)| since.elapsed() < PRIVATE_RETIRE_GRACE);
            let generation = self.repair_generation[i].load(Ordering::Acquire);
            let repairing = generation != incoming_generation;
            if repairing || !incoming.as_ref().is_some_and(PinnedRoute::is_live) {
                let mut relays = core.services.local_published_rendezvous_relays();
                retain_stream_circuit_relays(&core.services, &mut relays);
                spread_receive_relays(&mut relays, self.relay_offset, i);
                if repairing {
                    if generation != last_repair
                        && let Some(old) = &incoming
                    {
                        failed_relays.retain(|relay| *relay != old.relay);
                        if failed_relays.len() == MAX_CIRCUIT_OUTBOUND_POOL {
                            failed_relays.pop_front();
                        }
                        failed_relays.push_back(old.relay);
                        last_repair = generation;
                    }
                    // Visit every available terminus before reusing one. A
                    // local probe does not show whether the peer can reach it.
                    relays.sort_by_key(|relay| failed_relays.iter().position(|old| old == relay));
                }
                let (untried, tried): (Vec<_>, Vec<_>) = relays
                    .into_iter()
                    .partition(|relay| !repairing || !failed_relays.contains(relay));
                // Race registrations only. Warming the datagram carrier can
                // outlast the stagger even for a confirmed circuit. Drop the
                // other reservations before warming the chosen receiver.
                let owner = &self;
                let opener = |relay| async move {
                    let route = begin_private_route(core, relay, owner, None).await?;
                    confirm_private_route(core, route).await
                };
                let opening = async {
                    let route = match first_ready_private_route(untried, opener).await {
                        Some(route) => route,
                        None => first_ready_private_route(tried, opener).await?,
                    };
                    route.prepare_datagram().await;
                    route.is_live().then_some(route)
                };
                let Some(route) = open_until_receive_repair(&mut repairs, opening).await else {
                    repair_now = true;
                    continue;
                };
                if let Some(route) = route {
                    if self.closed.load(Ordering::Acquire)
                        || self.repair_generation[i].load(Ordering::Acquire) != generation
                    {
                        repair_now = true;
                        continue;
                    }
                    let address = ReceiveAddress {
                        plane: i as u8,
                        relay: route.relay,
                        cookie: route.cookie,
                        intro_key,
                    };
                    let peer_delivered = Arc::clone(&route.peer_delivered);
                    if let Some(old) = incoming.replace(route) {
                        // A bounded grace period admits packets still travelling
                        // through the old address. Drop retires the receive sink.
                        if retired.len() == 2 {
                            retired.remove(0);
                        }
                        retired.push((Instant::now(), old));
                    }
                    incoming_generation = generation;
                    let mut published = self.incoming.lock().unwrap_or_else(|p| p.into_inner());
                    published.addresses[i] = Some(address);
                    if i == 0 {
                        published.primary_delivered = Some(peer_delivered);
                    }
                    published.revision += 1;
                }
            }
            if let Some(route) = &incoming {
                route.probe();
            }
        }
    }

    /// Address control is sealed by this call's cipher, with no new public wire
    /// marker, media role or relay privilege. Repetition also reaches old routes
    /// during migration and retries a lost offer without using a mailbox.
    async fn advertise(self: Arc<Self>) {
        // An authenticated bootstrap can carry the initial offer without
        // allocating an extra sender circuit on every leg of the group.
        // Keep advertising even after local handoff. The bounded startup
        // grace expires if the peer never receives the authenticated offer.
        let mut first_offer = self.bootstrap_sender.is_some();
        if first_offer {
            self.control_active.store(true, Ordering::Release);
            self.outgoing_changes[3].send_modify(|_| {});
        } else {
            self.warm(LocalMediaPlane::Control).await;
        }
        let mut bootstrap = BootstrapBudget::default();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if self.closed.load(Ordering::Acquire) {
                break;
            }
            let (offer, peer_reached_primary) = {
                let published = self.incoming.lock().unwrap_or_else(|p| p.into_inner());
                if published.addresses[0].is_none() {
                    continue;
                }
                (
                    Offer {
                        channel: self.channel,
                        revision: published.revision,
                        routes: published.addresses.iter().flatten().cloned().collect(),
                    },
                    published
                        .primary_delivered
                        .as_ref()
                        .is_some_and(|received| received.load(Ordering::Acquire)),
                )
            };
            // A family identity's public stream cookie may still belong to a
            // sibling which did not answer. Bootstrap only the opaque per-call
            // receive offer through authenticated family delivery as well.
            // It discloses no physical device id and changes no relay header.
            let initial = std::mem::take(&mut first_offer);
            if let Some(sender) = &self.bootstrap_sender
                && bootstrap.admit(
                    offer.revision,
                    tokio::time::Instant::now(),
                    peer_reached_primary,
                )
                && let Some(sealed) = self.cipher.seal_call_control(&offer.encode())
            {
                let mut body = vec![crate::media::MEDIA_MAGIC];
                body.extend_from_slice(sealed.as_bytes());
                let app = veil_app::address::app_id(&self.peer, STREAM_NAMESPACE, STREAM_NAME);
                let handoff = tokio::time::timeout(
                    Duration::from_millis(500),
                    sender.send_on_local_lane(
                        veil_proto::priority::INTERACTIVE,
                        self.peer,
                        app,
                        STREAM_ENDPOINT_ID,
                        &body,
                        true,
                    ),
                )
                .await;
                if matches!(handoff, Ok(Ok(()))) {
                    if initial {
                        continue;
                    }
                } else {
                    self.fallback_enabled[3].store(true, Ordering::Release);
                }
            }
            for offer in self.advertisement_offers(offer) {
                if let Some(sealed) = self
                    .cipher
                    .seal_on_plane(LocalMediaPlane::Control, &offer.encode())
                {
                    let sealed = sealed.with_local_deadline(
                        tokio::time::Instant::now() + veil_proto::ipc::LOCAL_SHORT_DATAGRAM_MAX_AGE,
                    );
                    let _ = self.send(LocalMediaPlane::Control, &sealed).await;
                }
            }
        }
    }
}

// Published relays are sorted by ID. Starting at the same relay for every
// participant and every plane exhausts the last hop's per-link circuit cap.
// Vary the starting point per call leg and spread adjacent planes. Keep the
// complete set and let the existing repair history take precedence.
fn spread_receive_relays(relays: &mut [[u8; 32]], offset: usize, plane: usize) {
    if relays.len() > 1 {
        let start = (offset % relays.len() + plane) % relays.len();
        relays.rotate_left(start);
    }
}

fn plane_index(plane: LocalMediaPlane) -> usize {
    match plane {
        LocalMediaPlane::Primary => 0,
        LocalMediaPlane::Secondary => 1,
        LocalMediaPlane::Screen => 2,
        LocalMediaPlane::Control => 3,
    }
}

// Compatibility with peers publishing only the original two opaque receive
// addresses. Upgraded peers use the exact source's private address instead.
// Every address/plane remains inside the call AEAD, never a public role marker.
fn receive_plane_index(source: usize) -> usize {
    match source {
        0 | 3 => 0,
        1 | 2 => 1,
        _ => unreachable!("unknown local producer"),
    }
}

#[cfg(test)]
pub(crate) async fn fixture(
    peer: [u8; 32],
    channel: u64,
    cipher: Arc<crate::media::MediaCipher>,
) -> (
    tempfile::TempDir,
    veil_node_runtime::NodeRuntime,
    Arc<MediaRoutes>,
) {
    let (dir, runtime, services) = super::tests::offline_feed_fixture().await;
    let (tx, _rx) = mpsc::channel(1);
    let core = super::try_open_circuit(
        services.local_node_id(),
        tx,
        CircuitMode::PublishedRendezvous,
    )
    .unwrap();
    let routes = MediaRoutes::new(
        peer,
        channel,
        [
            core.isolated_producer(LocalMediaPlane::Primary),
            core.isolated_producer(LocalMediaPlane::Secondary),
            core.isolated_producer(LocalMediaPlane::Screen),
            core.isolated_producer(LocalMediaPlane::Control),
        ],
        cipher,
        None,
    );
    (dir, runtime, routes)
}

#[cfg(test)]
impl MediaRoutes {
    #[cfg(feature = "test-low-difficulty")]
    pub(crate) async fn send_fallback_for_test(
        &self,
        plane: LocalMediaPlane,
        sealed: &SealedMediaCell,
    ) -> bool {
        self.send_fallback(plane, sealed).await
    }

    #[cfg(feature = "test-low-difficulty")]
    pub(crate) async fn fallback_cookies_for_test(&self, plane: LocalMediaPlane) -> Vec<[u8; 16]> {
        self.cores[plane_index(plane)]
            .outbound_circuits
            .lock()
            .await
            .get(&self.peer)
            .into_iter()
            .flatten()
            .map(|entry| entry.peer_cookie)
            .collect()
    }

    #[cfg(feature = "test-low-difficulty")]
    pub(crate) async fn fallback_origins_for_test(
        &self,
        plane: LocalMediaPlane,
    ) -> Vec<([u8; 32], u32)> {
        self.cores[plane_index(plane)]
            .outbound_circuits
            .lock()
            .await
            .values()
            .flatten()
            .map(|entry| (entry.circuit.first_hop(), entry.circuit.origin_circuit_id()))
            .collect()
    }

    pub(crate) fn fallback_tasks_for_test(&self) -> Vec<tokio::task::AbortHandle> {
        self.cores
            .iter()
            .filter_map(|core| core.producer_owner.as_ref())
            .flat_map(|owner| owner.tasks_for_test())
            .collect()
    }

    pub(crate) fn received_offer_for_test(&self) -> Option<Vec<u8>> {
        self.offers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .highest
            .as_ref()
            .map(Offer::encode)
    }
}

#[cfg(all(test, feature = "test-low-difficulty"))]
pub(crate) struct RouteSnapshot {
    pub plane: u8,
    pub origin: u32,
    pub first_hop: [u8; 32],
    pub destination_cookie: [u8; 16],
    pub return_cookie: [u8; 16],
}

#[cfg(all(test, feature = "test-low-difficulty"))]
impl MediaRoutes {
    pub(crate) fn emulate_legacy_peer_for_test(&self) {
        assert!(
            self.tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
        );
        self.legacy_peer.store(true, Ordering::Release);
    }

    pub(crate) fn on_node_for_test(
        me: [u8; 32],
        peer: [u8; 32],
        channel: u64,
        cipher: Arc<crate::media::MediaCipher>,
    ) -> (Arc<Self>, super::CircuitStreamMuxForTest) {
        let (tx, rx) = mpsc::channel(256);
        let core = super::try_open_circuit(me, tx, CircuitMode::PublishedRendezvous).unwrap();
        let cores = [
            core.isolated_producer(LocalMediaPlane::Primary),
            core.isolated_producer(LocalMediaPlane::Secondary),
            core.isolated_producer(LocalMediaPlane::Screen),
            core.isolated_producer(LocalMediaPlane::Control),
        ];
        // Match AnonStreamHub: one base registration/feed owns file streams;
        // its isolated producers own this call's media circuits. A second base
        // core would race this one for the node's published receive cookie.
        let aliases = Arc::clone(&core.peer_aliases);
        let cells = HubCells::Circuit(Box::new(core));
        let mss = circuit_mss_for(veil_anonymity::circuit_origin::choose_cell_bytes());
        let cfg = stream_config(me, &cells, mss);
        let mux = super::CircuitStreamMuxForTest(StreamMux::new_with_aliases(
            me,
            Arc::new(cells),
            rx,
            cfg,
            aliases,
        ));
        (Self::new(peer, channel, cores, cipher, None), mux)
    }

    pub(crate) fn receive_addresses_for_test(&self) -> Vec<(u8, [u8; 16])> {
        self.incoming
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .addresses
            .iter()
            .flatten()
            .map(|r| (r.plane, r.cookie))
            .collect()
    }

    pub(crate) fn received_media_cells_for_test(&self) -> [u64; 4] {
        std::array::from_fn(|i| self.received_cells[i].load(Ordering::Relaxed))
    }

    pub(crate) fn send_paths_for_test(&self) -> ([u64; 4], [u64; 4]) {
        (
            std::array::from_fn(|i| self.private_sent[i].load(Ordering::Relaxed)),
            std::array::from_fn(|i| self.fallback_attempts[i].load(Ordering::Relaxed)),
        )
    }

    pub(crate) async fn check_alternate_video_hop(&self) {
        let (relay, pending) = {
            let video = self.outgoing[1].lock().await;
            let (address, route, _) = video.as_ref().unwrap();
            (address.relay, route.circuit.first_hop())
        };
        let core = &self.cores[1];
        let backup = begin_private_route(core, relay, self, Some(pending))
            .await
            .expect("another live first hop");
        assert_ne!(backup.circuit.first_hop(), pending);
        assert!(finish_private_route(core, backup).await.is_some());
    }

    pub(crate) async fn outgoing_for_test(&self) -> Vec<RouteSnapshot> {
        let mut routes = Vec::new();
        for i in 0..self.cores.len() {
            if let Some((address, route, _)) = self.outgoing[i].lock().await.as_ref() {
                routes.push(RouteSnapshot {
                    plane: i as u8,
                    origin: route.circuit.origin_circuit_id(),
                    first_hop: route.circuit.first_hop(),
                    destination_cookie: address.cookie,
                    return_cookie: route.cookie,
                });
            }
        }
        routes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_queue_grace_only_for_fresh_camera_cells() {
        use LocalMediaPlane::*;
        let start = std::time::Instant::now();
        let deadline = start + Duration::from_millis(200);
        for plane in [Primary, Screen, Control] {
            assert_eq!(private_queue_deadline(plane, deadline, start), deadline);
        }
        let limit = start + Duration::from_millis(450);
        assert_eq!(private_queue_deadline(Secondary, deadline, start), limit);
        assert_eq!(
            private_queue_deadline(Secondary, deadline, deadline - Duration::from_millis(1)),
            limit
        );
        assert_eq!(
            private_queue_deadline(Secondary, deadline, deadline),
            deadline
        );
        assert_eq!(private_queue_deadline(Secondary, deadline, limit), deadline);
    }

    #[tokio::test]
    async fn private_route_lifetime_follows_its_exact_tx_registration() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use veil_anonymity::directory::{relay_directory_dht_key, sign_entry};

        let (_dir, mut runtime, services) =
            super::super::tests::offline_feed_fixture_with_receive(true).await;
        let key = veil_crypto::generate_keypair(veil_types::SignatureAlgorithm::Ed25519);
        let hop = *blake3::hash(&STANDARD.decode(&key.public_key).unwrap()).as_bytes();
        services.dht.store_local(
            relay_directory_dht_key(&hop),
            sign_entry(
                hop,
                [3; 32],
                1_000_000,
                1,
                &key.public_key,
                &key.private_key,
                veil_types::SignatureAlgorithm::Ed25519,
            )
            .unwrap(),
        );
        let pin = |circuit| PinnedRoute {
            services: services.clone(),
            circuit: Arc::new(circuit),
            feed: tokio::spawn(std::future::pending()),
            cookie: [4; 16],
            relay: hop,
            created: Instant::now(),
            close_generation: services.session_close_generation(&hop),
            last_activity: Mutex::new((0, Instant::now())),
            last_probe: Mutex::new(None),
            receive_activity: Arc::new(AtomicU64::new(0)),
            peer_delivered: Arc::default(),
            probe_task: Mutex::new(None),
            local_datagram_lane: veil_proto::priority::REALTIME,
        };
        let old_tx = services
            .session_tx_registry
            .write()
            .unwrap()
            .register_owned(hop, [1; 32]);
        let (old, _old_rx) = services.open_data_circuit(&[hop], b"old owner").unwrap();
        let old = pin(old);
        assert!(old.is_live());
        let close_generation = services.session_close_generation(&hop);
        let fresh_tx = services
            .session_tx_registry
            .write()
            .unwrap()
            .register_owned(hop, [2; 32]);
        assert_eq!(services.session_close_generation(&hop), close_generation);
        assert!(!services.data_circuit_session_current(&old.circuit));
        let old_still_live = old.is_live();
        let (fresh, _fresh_rx) = services.open_data_circuit(&[hop], b"fresh owner").unwrap();
        let mut fresh = pin(fresh);
        let fresh_live = fresh.is_live();
        // A diagnostic snapshot differing from the current exit counter must
        // not invalidate a circuit whose actual TX registration is unchanged.
        fresh.close_generation = close_generation.wrapping_add(1);
        let diagnostic_independent = fresh.is_live();
        drop(fresh_tx);
        let closed_still_live = fresh.is_live();
        drop((old_tx, old, fresh));
        runtime.stop().await.unwrap();
        assert!(
            !old_still_live,
            "replacement must invalidate the old private route before runner exit"
        );
        assert!(fresh_live);
        assert!(
            diagnostic_independent,
            "the diagnostic close counter is not a lifetime witness"
        );
        assert!(!closed_still_live);
    }

    #[test]
    fn bootstrap_retries_until_peer_reaches_receive_route() {
        let mut budget = BootstrapBudget::default();
        let start = tokio::time::Instant::now();
        for _ in 0..4 {
            assert!(budget.admit(1, start, false));
        }
        let retry = start + BOOTSTRAP_RETRY_AFTER;
        assert!(!budget.admit(1, retry - Duration::from_secs(1), false));
        assert!(budget.admit(1, retry, false));
        assert!(!budget.admit(1, retry, false));
        assert!(!budget.admit(1, retry + BOOTSTRAP_RETRY_AFTER, true));
        assert!(budget.admit(2, retry, true), "announce a new publication");
        assert!(!budget.admit(2, retry, true));
        assert!(budget.admit(3, retry, false));
        assert!(!budget.admit(3, retry, true));
        assert_eq!(BOOTSTRAP_MAX_BYTES, 382);
    }

    #[tokio::test]
    async fn private_bootstrap_grace_is_bounded_and_plane_local() {
        let cipher =
            Arc::new(crate::media::cipher_for_test(&[0xc1; 32], &[1; 32], &[2; 32]).unwrap());
        let (_dir, mut runtime, routes) = fixture([0xc1; 32], 1, cipher).await;
        let now = tokio::time::Instant::now();
        assert!(!routes.awaiting_private_route_at(0, now));
        routes.private_start.set(now).unwrap();
        assert!(routes.awaiting_private_route_at(3, now));
        let later = now + Duration::from_secs(5);
        assert!(!routes.awaiting_private_route_at(3, later));
        assert!(routes.awaiting_private_route_at(1, later));
        assert!(!routes.awaiting_private_route_at(1, now + Duration::from_secs(9)));
        routes.fallback_enabled[1].store(true, Ordering::Release);
        assert!(!routes.awaiting_private_route_at(1, now));
        assert!(routes.awaiting_private_route_at(0, now));
        routes.repair();
        assert!(!routes.awaiting_private_route_at(0, now));
        routes.stop();
        runtime.stop().await.unwrap();
    }

    #[tokio::test]
    async fn blocked_control_route_cannot_hold_audio_or_retarget_its_receive_address() {
        let cipher =
            Arc::new(crate::media::cipher_for_test(&[0xc1; 32], &[1; 32], &[2; 32]).unwrap());
        let (_dir, mut runtime, routes) = fixture([0xc1; 32], 1, Arc::clone(&cipher)).await;
        assert_eq!(receive_plane_index(3), 0);
        assert_eq!(
            routes.cores[3].local_datagram_lane,
            veil_session::LOCAL_SIGNALING_LANE
        );
        let held_route = routes.outgoing[3].lock().await;
        let held_pool = routes.cores[3].outbound_circuits.lock().await;
        let held_opening = routes.cores[3].outbound_opening.lock().await;
        let cell = cipher
            .seal(b"audio")
            .unwrap()
            .with_local_deadline(tokio::time::Instant::now() + Duration::from_millis(200));
        let result = tokio::time::timeout(Duration::from_millis(100), async {
            routes.warm(LocalMediaPlane::Primary).await;
            routes.send(LocalMediaPlane::Primary, &cell).await
        })
        .await;
        drop((held_route, held_pool, held_opening));
        routes.stop();
        runtime.stop().await.unwrap();
        assert!(!result.expect("audio must not await any control-route lock"));
    }

    fn offer(channel: u64, revision: u64) -> Offer {
        Offer {
            channel,
            revision,
            routes: (0..2)
                .map(|plane| ReceiveAddress {
                    plane,
                    relay: [0x21; 32],
                    cookie: [plane + 1; 16],
                    intro_key: [0x31; 32],
                })
                .collect(),
        }
    }

    fn extended_offer(channel: u64, revision: u64) -> Offer {
        let mut result = offer(channel, revision);
        for plane in 2..4 {
            let mut route = result.routes[0].clone();
            route.plane = plane;
            route.cookie = [plane + 1; 16];
            result.routes.push(route);
        }
        result
    }

    #[test]
    fn extended_offers_bind_four_distinct_receive_planes_and_keep_legacy_bytes() {
        let full = extended_offer(1, 1);
        assert_eq!(full.encode().len(), 345);
        assert_eq!(Offer::decode(&full.encode()), Some(full.clone()));
        assert_eq!(full.legacy().encode(), offer(1, 1).encode());
        for i in 0..4 {
            assert_eq!(full.receive_address(i).unwrap().plane as usize, i);
        }
        assert_eq!(full.legacy().receive_address(3).unwrap().plane, 0);
        assert_eq!(full.legacy().receive_address(2).unwrap().plane, 1);
        let mut partial = full.clone();
        partial.routes.remove(2); // screen address is not ready yet
        assert_eq!(Offer::decode(&partial.encode()), Some(partial.clone()));
        assert!(partial.receive_address(2).is_none());
        assert_eq!(partial.receive_address(3).unwrap().plane, 3);
        let mut invalid = full.clone();
        invalid.routes[3].plane = 4;
        assert!(Offer::decode(&invalid.encode()).is_none());
        invalid.routes[3].plane = 2;
        assert!(Offer::decode(&invalid.encode()).is_none());
        let mut primary_missing = full;
        primary_missing.routes.remove(0);
        assert!(Offer::decode(&primary_missing.encode()).is_none());
    }

    #[test]
    fn compatibility_reordering_cannot_collapse_extended_routes_or_change_addresses() {
        let mut inbox = OfferInbox::default();
        let full = extended_offer(1, 1);
        inbox.accept(full.legacy());
        inbox.accept(full.clone());
        assert!(inbox.is_current(&full));
        inbox.accept(full.legacy());
        inbox.accept(offer(1, 100)); // compatibility does not undo negotiated isolation
        assert!(inbox.is_current(&full));
        let next = extended_offer(1, 2);
        inbox.accept(next.clone());
        inbox.accept(full);
        assert!(inbox.is_current(&next));
        let mut conflict = next.clone();
        conflict.routes[3].cookie = [99; 16];
        inbox.accept(conflict);
        assert!(inbox.is_current(&next));
        let legacy_restart = offer(2, 1);
        inbox.accept(legacy_restart.clone());
        assert!(inbox.is_current(&legacy_restart));
        let mut conflict_extension = extended_offer(2, 1);
        conflict_extension.routes[0].cookie = [99; 16];
        inbox.accept(conflict_extension);
        assert!(inbox.is_current(&legacy_restart));
    }

    #[tokio::test]
    async fn compatibility_advertisement_stops_after_peer_proves_extended_decoder() {
        let peer = [0xc1; 32];
        let cipher = Arc::new(crate::media::cipher_for_test(&peer, &[1; 32], &[2; 32]).unwrap());
        let (_dir, mut runtime, routes) = fixture(peer, 1, cipher).await;
        let full = extended_offer(1, 1);
        assert_eq!(
            routes.advertisement_offers(full.clone()),
            vec![full.clone(), full.legacy()]
        );
        routes.accept_control(&full.encode());
        assert_eq!(routes.advertisement_offers(full.clone()), vec![full]);
        routes.stop();
        runtime.stop().await.unwrap();
    }

    #[test]
    fn offers_have_exact_bounded_shape_and_canonical_order() {
        let valid = offer(1, 1);
        let body = valid.encode();
        assert_eq!(body.len(), 183);
        assert_eq!(Offer::decode(&body), Some(valid.clone()));
        let mut reversed = valid.clone();
        reversed.routes.reverse();
        assert_eq!(Offer::decode(&reversed.encode()), Some(valid.clone()));
        let mut primary = valid.clone();
        primary.routes.pop();
        assert_eq!(Offer::decode(&primary.encode()), Some(primary));
        for len in 0..body.len() {
            assert!(Offer::decode(&body[..len]).is_none());
        }
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(Offer::decode(&trailing).is_none());
        for count in [0, 3, 255] {
            let mut bad = body.clone();
            bad[20] = count;
            assert!(Offer::decode(&bad).is_none());
        }
        for field in [4..12, 12..20, 22..54, 54..70, 70..102] {
            let mut bad = body.clone();
            bad[field].fill(0);
            assert!(Offer::decode(&bad).is_none());
        }
        let mut duplicate = valid.clone();
        duplicate.routes[1].plane = 0;
        assert!(Offer::decode(&duplicate.encode()).is_none());
        let mut secondary = valid.clone();
        secondary.routes.remove(0);
        assert!(Offer::decode(&secondary.encode()).is_none());
        let mut unknown = valid;
        unknown.routes[0].plane = 2;
        assert!(Offer::decode(&unknown.encode()).is_none());
    }

    #[test]
    fn stale_and_conflicting_offers_cannot_retarget_a_route() {
        let mut inbox = OfferInbox::default();
        let old = offer(1, 1);
        inbox.accept(old.clone());
        let newer = offer(1, 2);
        inbox.accept(newer.clone());
        inbox.accept(old);
        assert!(inbox.is_current(&newer));
        let mut conflict = newer.clone();
        conflict.routes[0].cookie = [0x72; 16];
        inbox.accept(conflict);
        assert!(inbox.is_current(&newer));
        inbox.accept(newer.clone()); // Retry is idempotent.
        assert!(inbox.is_current(&newer));
        let rebuilt = offer(2, 1);
        inbox.accept(rebuilt.clone());
        inbox.accept(offer(1, u64::MAX));
        assert!(inbox.is_current(&rebuilt));
    }

    #[tokio::test]
    async fn outgoing_route_replacement_cancels_the_old_open() {
        let peer = [0xe8; 32];
        let cipher =
            Arc::new(crate::media::cipher_for_test(&peer, &[0x21; 32], &[0x22; 32]).unwrap());
        let (_dir, mut node, routes) = fixture(peer, 0xe801, cipher).await;
        let (attempts, mut started) = tokio::sync::mpsc::unbounded_channel();
        let old = extended_offer(1, 1);
        routes.accept_control(&old.encode());
        let runner = Arc::clone(&routes);
        let worker = tokio::spawn(async move {
            runner
                .run_sender_with(0, || {
                    let cookie = runner
                        .offers
                        .lock()
                        .unwrap()
                        .destination(0)
                        .unwrap()
                        .1
                        .cookie;
                    let attempts = attempts.clone();
                    async move {
                        attempts.send(cookie).unwrap();
                        std::future::pending::<()>().await;
                    }
                })
                .await;
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), started.recv())
                .await
                .unwrap(),
            Some([1; 16]),
        );
        let mut auxiliary = extended_offer(1, 2);
        auxiliary.routes[1].cookie = [6; 16];
        routes.accept_control(&auxiliary.encode());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), started.recv())
                .await
                .is_err()
        );
        let mut replacement = extended_offer(1, 3);
        replacement.routes[0].cookie = [7; 16];
        routes.accept_control(&replacement.encode());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), started.recv())
                .await
                .unwrap(),
            Some([7; 16]),
        );
        worker.abort();
        let _ = worker.await;
        routes.stop();
        node.stop().await.unwrap();
    }

    #[tokio::test]
    async fn stopping_routes_cancels_workers_and_prevents_restart() {
        let peer = [0xe8; 32];
        let cipher =
            Arc::new(crate::media::cipher_for_test(&peer, &[0x21; 32], &[0x22; 32]).unwrap());
        let (_dir, mut node, routes) = fixture(peer, 0xe801, cipher).await;
        routes.start(&tokio::runtime::Handle::current());
        let aborts: Vec<_> = routes
            .tasks
            .lock()
            .unwrap()
            .iter()
            .map(|t| t.abort_handle())
            .collect();
        assert_eq!(aborts.len(), 9);
        assert!(!routes.screen_active.load(Ordering::Acquire));
        routes.stop();
        routes.accept_control(&offer(1, 1).encode());
        assert!(routes.received_offer_for_test().is_none());
        routes.start(&tokio::runtime::Handle::current());
        assert!(routes.tasks.lock().unwrap().is_empty());
        let weak = Arc::downgrade(&routes);
        drop(routes);
        tokio::time::timeout(Duration::from_secs(1), async {
            while aborts.iter().any(|h| !h.is_finished()) || weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        node.stop().await.unwrap();
    }
}

#[cfg(test)]
#[tokio::test]
async fn incoming_private_route_repair_supersedes_a_pending_open() {
    let (wake, mut repairs) = tokio::sync::watch::channel(());
    let (entered, started) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(async move {
        let old = open_until_receive_repair(&mut repairs, async {
            entered.send(()).unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(old.is_none());
        open_until_receive_repair(&mut repairs, async { 7 }).await
    });
    started.await.unwrap();
    wake.send_modify(|_| {});
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .unwrap()
            .unwrap(),
        Some(7),
    );
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn healthy_private_candidate_can_win_while_preferred_relay_confirms() {
    let start = tokio::time::Instant::now();
    let winner = first_ready_private_route([1, 2], |candidate| async move {
        if candidate == 1 {
            tokio::time::sleep(CIRCUIT_CONFIRM_TIMEOUT).await;
        }
        Some(candidate)
    })
    .await;
    assert_eq!(winner, Some(2));
    assert!(start.elapsed() < CIRCUIT_CONFIRM_TIMEOUT);
}

#[cfg(test)]
#[test]
fn receive_planes_spread_first_attempts_without_losing_candidates() {
    for n in 0..=6 {
        let original: Vec<_> = (0..n).map(|id| [id; 32]).collect();
        let mut first = HashSet::new();
        for plane in 0..4 {
            let mut candidates = original.clone();
            spread_receive_relays(&mut candidates, usize::MAX, plane);
            first.extend(candidates.first().copied());
            candidates.sort_unstable();
            assert_eq!(candidates, original);
        }
        assert_eq!(first.len(), original.len().min(4));
    }
}
