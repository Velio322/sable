use crate::crypto::{DIR_CLIENT_TO_SERVER, DIR_SERVER_TO_CLIENT};
use crate::protocol::{CarrierRx, CarrierTx, Frame};
use dashmap::DashMap;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};

const MAX_UNACKED_WINDOW: usize = 256;
const ACK_EVERY_N_FRAMES: u64 = 2;

pub struct StopSignal {
    stopped: AtomicBool,
    notify: Notify,
}

impl StopSignal {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            stopped: AtomicBool::new(false),
            notify: Notify::new(),
        })
    }

    pub fn trigger(&self) {
        self.stopped.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    pub async fn wait(&self) {
        loop {
            let n = self.notify.notified();
            if self.stopped.load(Ordering::Acquire) {
                return;
            }
            n.await;
        }
    }
}

#[derive(Debug, Clone)]
pub enum StreamEvent {
    OpenOk,
    OpenErr(String),
    Data(Vec<u8>),
    Fin,
    Rst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierOutcome {
    Retired,
    PeerClosed,
    Stalled,
    Superseded,
    Error,
}

struct SessionQueues {
    tx_next_seq: u64,
    highest_acked_seq: u64,
    unacked: VecDeque<(u64, Frame)>,
    send_queue: VecDeque<Frame>,
    queued_seqs: HashSet<u64>,
    rx_next_seq: u64,
    rx_reorder: BTreeMap<u64, Frame>,
    last_ack_sent: u64,
    oldest_unacked_at: Option<Instant>,
}

impl Default for SessionQueues {
    fn default() -> Self {
        Self {
            tx_next_seq: 1,
            highest_acked_seq: 0,
            unacked: VecDeque::new(),
            send_queue: VecDeque::new(),
            queued_seqs: HashSet::new(),
            rx_next_seq: 1,
            rx_reorder: BTreeMap::new(),
            last_ack_sent: 0,
            oldest_unacked_at: None,
        }
    }
}

pub struct ReliableSession {
    pub session_id: [u8; 16],
    pub session_key: [u8; 32],
    pub user_id: String,
    queues: Mutex<SessionQueues>,
    pub tx_notify: Notify,
    pub ack_notify: Notify,
    pub streams: DashMap<u32, mpsc::Sender<StreamEvent>>,
    pub next_stream_id: AtomicU32,
    pub closed: AtomicBool,
    pub upload_bytes: AtomicU64,
    pub download_bytes: AtomicU64,
    pub carrier_rotations: AtomicU64,
    pub retransmits: AtomicU64,
    pub last_activity_epoch_ms: AtomicU64,
    pub rx_data_counter: Option<Arc<AtomicU64>>,
    pub tx_data_counter: Option<Arc<AtomicU64>>,
    /// Server-side mutex ensuring at most one carrier drains/pumps queues at a time.
    pub carrier_slot: tokio::sync::Mutex<()>,
    active_stop: Mutex<Option<Arc<StopSignal>>>,
}

pub fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl ReliableSession {
    pub fn new(
        session_id: [u8; 16],
        session_key: [u8; 32],
        user_id: String,
        rx_data_counter: Option<Arc<AtomicU64>>,
        tx_data_counter: Option<Arc<AtomicU64>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            session_id,
            session_key,
            user_id,
            queues: Mutex::new(SessionQueues::default()),
            tx_notify: Notify::new(),
            ack_notify: Notify::new(),
            streams: DashMap::new(),
            next_stream_id: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            upload_bytes: AtomicU64::new(0),
            download_bytes: AtomicU64::new(0),
            carrier_rotations: AtomicU64::new(0),
            retransmits: AtomicU64::new(0),
            last_activity_epoch_ms: AtomicU64::new(now_epoch_ms()),
            rx_data_counter,
            tx_data_counter,
            carrier_slot: tokio::sync::Mutex::new(()),
            active_stop: Mutex::new(None),
        })
    }

    pub fn touch(&self) {
        self.last_activity_epoch_ms
            .store(now_epoch_ms(), Ordering::Relaxed);
    }

    pub fn register_stop_notifier(&self, signal: Arc<StopSignal>) {
        let mut guard = self.active_stop.lock().unwrap();
        if let Some(prev) = guard.replace(signal) {
            prev.trigger();
        }
    }

    pub fn signal_current_carrier_stop(&self) {
        if let Some(prev) = self.active_stop.lock().unwrap().as_ref() {
            prev.trigger();
        }
    }

    pub fn alloc_stream_id(&self) -> u32 {
        self.next_stream_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn register_stream(&self, stream_id: u32) -> mpsc::Receiver<StreamEvent> {
        let (tx, rx) = mpsc::channel(128);
        self.streams.insert(stream_id, tx);
        rx
    }

    pub fn remove_stream(&self, stream_id: u32) {
        self.streams.remove(&stream_id);
    }

    pub async fn enqueue_reliable(&self, make_frame: impl Fn(u64) -> Frame) -> bool {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return false;
            }
            let notified = self.ack_notify.notified();
            {
                let mut q = self.queues.lock().unwrap();
                if q.unacked.len() < MAX_UNACKED_WINDOW {
                    let seq = q.tx_next_seq;
                    q.tx_next_seq += 1;
                    let frame = make_frame(seq);
                    if q.unacked.is_empty() {
                        q.oldest_unacked_at = Some(Instant::now());
                    }
                    q.unacked.push_back((seq, frame.clone()));
                    q.send_queue.push_back(frame);
                    q.queued_seqs.insert(seq);
                    drop(q);
                    self.tx_notify.notify_one();
                    return true;
                }
            }
            notified.await;
        }
    }

    pub fn enqueue_reliable_sync(&self, make_frame: impl FnOnce(u64) -> Frame) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let mut q = self.queues.lock().unwrap();
        let seq = q.tx_next_seq;
        q.tx_next_seq += 1;
        let frame = make_frame(seq);
        if q.unacked.is_empty() {
            q.oldest_unacked_at = Some(Instant::now());
        }
        q.unacked.push_back((seq, frame.clone()));
        q.send_queue.push_back(frame);
        q.queued_seqs.insert(seq);
        drop(q);
        self.tx_notify.notify_one();
    }

    fn pop_outbound(&self) -> Option<Frame> {
        let mut q = self.queues.lock().unwrap();
        while let Some(f) = q.send_queue.pop_front() {
            if let Some(seq) = f.reliable_seq() {
                q.queued_seqs.remove(&seq);
                if seq <= q.highest_acked_seq {
                    continue;
                }
            }
            return Some(f);
        }
        None
    }

    fn peek_outbound_wire_est(&self) -> Option<usize> {
        let mut q = self.queues.lock().unwrap();
        while let Some(front) = q.send_queue.front() {
            if let Some(seq) = front.reliable_seq() {
                if seq <= q.highest_acked_seq {
                    q.send_queue.pop_front();
                    q.queued_seqs.remove(&seq);
                    continue;
                }
            }
            return Some(front.estimated_wire_len());
        }
        None
    }

    /// Pushes a popped frame back to the front of `send_queue` if writing failed before flush.
    fn push_front_outbound(&self, frame: Frame) {
        let mut q = self.queues.lock().unwrap();
        if let Some(seq) = frame.reliable_seq() {
            if q.unacked.iter().any(|(s, _)| *s == seq) && q.queued_seqs.insert(seq) {
                q.send_queue.push_front(frame);
            }
        }
    }

    pub fn requeue_unacked(&self) -> usize {
        let mut q = self.queues.lock().unwrap();
        let mut added = 0usize;
        let items: Vec<(u64, Frame)> = q.unacked.iter().cloned().collect();
        for (seq, frame) in items.into_iter().rev() {
            if q.queued_seqs.insert(seq) {
                q.send_queue.push_front(frame);
                added += 1;
            }
        }
        if added > 0 {
            self.retransmits.fetch_add(added as u64, Ordering::Relaxed);
            q.oldest_unacked_at = Some(Instant::now());
        }
        drop(q);
        if added > 0 {
            self.tx_notify.notify_one();
        }
        added
    }

    fn on_ack(&self, ack_seq: u64) {
        let mut q = self.queues.lock().unwrap();
        q.highest_acked_seq = q.highest_acked_seq.max(ack_seq);
        let mut progressed = false;
        while let Some((seq, _)) = q.unacked.front() {
            if *seq <= ack_seq {
                q.unacked.pop_front();
                progressed = true;
            } else {
                break;
            }
        }
        let acked = q.highest_acked_seq;
        let mut purged_seqs = Vec::new();
        q.send_queue.retain(|f| match f.reliable_seq() {
            Some(s) if s <= acked => {
                purged_seqs.push(s);
                false
            }
            _ => true,
        });
        for s in purged_seqs {
            q.queued_seqs.remove(&s);
        }
        if progressed {
            q.oldest_unacked_at = if q.unacked.is_empty() {
                None
            } else {
                Some(Instant::now())
            };
            drop(q);
            self.ack_notify.notify_waiters();
        }
    }

    fn oldest_unacked_elapsed(&self) -> Option<Duration> {
        let q = self.queues.lock().unwrap();
        q.oldest_unacked_at.map(|t| t.elapsed())
    }

    pub fn reset_ack_sent(&self) {
        let mut q = self.queues.lock().unwrap();
        q.last_ack_sent = 0;
    }

    pub fn highest_rx_seq(&self) -> u64 {
        self.queues.lock().unwrap().rx_next_seq.saturating_sub(1)
    }

    pub fn mark_ack_sent(&self, ack_seq: u64) {
        let mut q = self.queues.lock().unwrap();
        q.last_ack_sent = q.last_ack_sent.max(ack_seq);
    }

    fn ack_to_send(&self, force: bool) -> Option<u64> {
        let mut q = self.queues.lock().unwrap();
        let highest = q.rx_next_seq.saturating_sub(1);
        if highest == 0 {
            return None;
        }
        if highest > q.last_ack_sent && (force || highest - q.last_ack_sent >= ACK_EVERY_N_FRAMES) {
            q.last_ack_sent = highest;
            Some(highest)
        } else {
            None
        }
    }

    fn ingest_rx(&self, frame: Frame) -> (Vec<Frame>, bool) {
        let Some(seq) = frame.reliable_seq() else {
            return (Vec::new(), false);
        };
        let mut q = self.queues.lock().unwrap();
        if seq < q.rx_next_seq {
            // Duplicate delivery from carrier retransmit; force fresh ACK in case prior ACK was lost
            q.last_ack_sent = 0;
            return (Vec::new(), true);
        }
        q.rx_reorder.entry(seq).or_insert(frame);
        let mut next_seq = q.rx_next_seq;
        let mut ready = Vec::new();
        while let Some(next) = q.rx_reorder.remove(&next_seq) {
            next_seq += 1;
            ready.push(next);
        }
        q.rx_next_seq = next_seq;
        let need_ack_now =
            q.rx_next_seq.saturating_sub(1) >= q.last_ack_sent + ACK_EVERY_N_FRAMES;
        (ready, need_ack_now)
    }

    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.ack_notify.notify_waiters();
        self.tx_notify.notify_waiters();
        self.signal_current_carrier_stop();
        for entry in self.streams.iter() {
            let _ = entry.value().try_send(StreamEvent::Rst);
        }
        self.streams.clear();
    }
}

/// Runs one encrypted carrier connection until budget retirement, peer retirement,
/// stall detection, or transport failure. Guarantees unacknowledged reliable frames
/// remain queued in `session` for immediate retransmission on the next carrier.
pub async fn run_carrier_io<R, W, F>(
    session: &Arc<ReliableSession>,
    carrier_id: u32,
    is_client: bool,
    mut reader: R,
    mut writer: W,
    initial_wire_bytes: usize,
    max_carrier_bytes: usize,
    stall_timeout_ms: u64,
    prewarm_hint: Option<&Notify>,
    mut on_open: F,
) -> CarrierOutcome
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(u32, String),
{
    use std::sync::atomic::AtomicUsize;

    let (tx_dir, rx_dir) = if is_client {
        (DIR_CLIENT_TO_SERVER, DIR_SERVER_TO_CLIENT)
    } else {
        (DIR_SERVER_TO_CLIENT, DIR_CLIENT_TO_SERVER)
    };
    let mut tx = CarrierTx::new(&session.session_key, carrier_id, tx_dir);
    let mut rx = CarrierRx::new(&session.session_key, carrier_id, rx_dir);

    session.reset_ack_sent();

    let stop_signal = StopSignal::new();
    session.register_stop_notifier(stop_signal.clone());

    let total_bytes = Arc::new(AtomicUsize::new(initial_wire_bytes));
    let stall_timeout = Duration::from_millis(stall_timeout_ms.max(500));
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Frame>(32);
    let (peer_retired_tx, mut peer_retired_rx) = tokio::sync::watch::channel(false);
    let (peer_ack_tx, mut peer_ack_rx) = tokio::sync::watch::channel::<Option<u64>>(None);
    let (rx_ack_tx, mut rx_ack_rx) = tokio::sync::watch::channel::<u64>(0);

    let total_bytes_rx = total_bytes.clone();
    let sess_rx = session.clone();
    let stop_rx = stop_signal.clone();
    let rx_fut = async move {
        loop {
            let read_res = tokio::select! {
                biased;
                _ = stop_rx.wait() => break CarrierOutcome::Superseded,
                res = rx.read_frame(&mut reader, None) => res,
            };
            match read_res {
                Ok((frame, n)) => {
                    total_bytes_rx.fetch_add(n, Ordering::Relaxed);
                    sess_rx.touch();
                    match frame {
                        Frame::Ack { ack_seq } => {
                            sess_rx.on_ack(ack_seq);
                            let _ = peer_ack_tx.send(Some(ack_seq));
                        }
                        Frame::CarrierRetire { .. } => {
                            let _ = peer_retired_tx.send(true);
                            sess_rx.tx_notify.notify_one();
                            break CarrierOutcome::Retired;
                        }
                        Frame::Ping { ts } => {
                            let _ = ctrl_tx.try_send(Frame::Pong { ts });
                            sess_rx.tx_notify.notify_one();
                        }
                        Frame::Pong { .. } => {}
                        other => {
                            let (ready, need_ack) = sess_rx.ingest_rx(other);
                            for rf in ready {
                                dispatch_ready_frame(&sess_rx, rf, &mut on_open).await;
                            }
                            if need_ack {
                                let _ = rx_ack_tx.send(sess_rx.highest_rx_seq());
                                sess_rx.tx_notify.notify_one();
                            }
                        }
                    }
                }
                Err(_) => break CarrierOutcome::PeerClosed,
            }
        }
    };

    let total_bytes_tx = total_bytes.clone();
    let sess_tx = session.clone();
    let stop_tx = stop_signal.clone();
    let tx_fut = async move {
        let mut prewarmed = false;
        let prewarm_threshold = max_carrier_bytes.saturating_mul(60) / 100;
        let mut ack_interval = tokio::time::interval(Duration::from_millis(10));
        ack_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut stall_interval = tokio::time::interval(Duration::from_millis(200));
        stall_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_ping_at: Option<Instant> = None;
        let mut unacked_flush_batch = 0u32;
        let mut in_flight: VecDeque<(u64, usize)> = VecDeque::new();
        let mut in_flight_bytes: usize = 0;
        let mut sent_any_frame = false;
        let max_in_flight = if max_carrier_bytes > 0 {
            (max_carrier_bytes * 45 / 100).max(2_200)
        } else {
            usize::MAX
        };
        let flush_every = if max_carrier_bytes > 0 { 1 } else { 2 };

        if carrier_id > 1 {
            let ack_seq = sess_tx.highest_rx_seq();
            match tx.write_frame(&mut writer, &Frame::Ack { ack_seq }).await {
                Ok(wn) => {
                    sess_tx.mark_ack_sent(ack_seq);
                    total_bytes_tx.fetch_add(wn, Ordering::Relaxed);
                    if writer.flush().await.is_err() {
                        return CarrierOutcome::Error;
                    }
                }
                Err(_) => return CarrierOutcome::Error,
            }
            let sync_deadline = tokio::time::sleep(Duration::from_millis(250));
            tokio::pin!(sync_deadline);
            while peer_ack_rx.borrow_and_update().is_none() {
                tokio::select! {
                    biased;
                    _ = stop_tx.wait() => return CarrierOutcome::Superseded,
                    res = peer_retired_rx.changed() => {
                        if res.is_ok() && *peer_retired_rx.borrow() {
                            if let Some(ack_seq) = sess_tx.ack_to_send(true) {
                                let _ = tx.write_frame(&mut writer, &Frame::Ack { ack_seq }).await;
                            }
                            let _ = tx.write_frame(&mut writer, &Frame::CarrierRetire { carrier_id }).await;
                            let _ = writer.flush().await;
                            return CarrierOutcome::Retired;
                        }
                    }
                    res = peer_ack_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                    }
                    _ = &mut sync_deadline => {
                        break;
                    }
                }
            }
        } else if let Some(ack_seq) = sess_tx.ack_to_send(true) {
            // If prior carrier left unacknowledged rx frames, send cumulative ACK immediately
            match tx.write_frame(&mut writer, &Frame::Ack { ack_seq }).await {
                Ok(wn) => {
                    total_bytes_tx.fetch_add(wn, Ordering::Relaxed);
                    let _ = writer.flush().await;
                }
                Err(_) => return CarrierOutcome::Error,
            }
        }

        loop {
            if stop_tx.is_stopped() {
                return CarrierOutcome::Superseded;
            }
            if sess_tx.closed.load(Ordering::Acquire) {
                return CarrierOutcome::PeerClosed;
            }
            if let Some(acked) = *peer_ack_rx.borrow_and_update() {
                while let Some(&(s, b)) = in_flight.front() {
                    if s <= acked {
                        in_flight.pop_front();
                        in_flight_bytes = in_flight_bytes.saturating_sub(b);
                    } else {
                        break;
                    }
                }
            }

            let cur_bytes = total_bytes_tx.load(Ordering::Relaxed);
            if max_carrier_bytes > 0 {
                if !prewarmed && cur_bytes >= prewarm_threshold {
                    prewarmed = true;
                    if let Some(hint) = prewarm_hint {
                        hint.notify_one();
                    }
                }
                if cur_bytes >= max_carrier_bytes || *peer_retired_rx.borrow() {
                    if let Some(ack_seq) = sess_tx.ack_to_send(true) {
                        let _ = tx.write_frame(&mut writer, &Frame::Ack { ack_seq }).await;
                    }
                    let _ = tx
                        .write_frame(&mut writer, &Frame::CarrierRetire { carrier_id })
                        .await;
                    let _ = writer.flush().await;
                    return CarrierOutcome::Retired;
                }
            } else if *peer_retired_rx.borrow() {
                if let Some(ack_seq) = sess_tx.ack_to_send(true) {
                    let _ = tx.write_frame(&mut writer, &Frame::Ack { ack_seq }).await;
                }
                let _ = tx
                    .write_frame(&mut writer, &Frame::CarrierRetire { carrier_id })
                    .await;
                let _ = writer.flush().await;
                return CarrierOutcome::Retired;
            }

            if let Ok(cf) = ctrl_rx.try_recv() {
                match tx.write_frame(&mut writer, &cf).await {
                    Ok(wn) => {
                        total_bytes_tx.fetch_add(wn, Ordering::Relaxed);
                        let _ = writer.flush().await;
                        continue;
                    }
                    Err(_) => return CarrierOutcome::Error,
                }
            }

            let mut paused_in_flight = false;
            if let Some(est) = sess_tx.peek_outbound_wire_est() {
                if max_carrier_bytes > 0
                    && cur_bytes + est > max_carrier_bytes
                    && (sent_any_frame || cur_bytes >= max_carrier_bytes)
                {
                    if let Some(ack_seq) = sess_tx.ack_to_send(true) {
                        let _ = tx.write_frame(&mut writer, &Frame::Ack { ack_seq }).await;
                    }
                    let _ = tx
                        .write_frame(&mut writer, &Frame::CarrierRetire { carrier_id })
                        .await;
                    let _ = writer.flush().await;
                    return CarrierOutcome::Retired;
                } else if max_carrier_bytes == 0
                    || in_flight_bytes == 0
                    || in_flight_bytes + est <= max_in_flight
                {
                    if let Some(frame) = sess_tx.pop_outbound() {
                        match tx.write_frame(&mut writer, &frame).await {
                            Ok(wn) => {
                                total_bytes_tx.fetch_add(wn, Ordering::Relaxed);
                                sent_any_frame = true;
                                if let Some(seq) = frame.reliable_seq() {
                                    in_flight.push_back((seq, wn));
                                    in_flight_bytes = in_flight_bytes.saturating_add(wn);
                                }
                                sess_tx.touch();
                                unacked_flush_batch += 1;
                                if unacked_flush_batch >= flush_every {
                                    unacked_flush_batch = 0;
                                    if writer.flush().await.is_err() {
                                        return CarrierOutcome::Error;
                                    }
                                }
                                continue;
                            }
                            Err(_) => {
                                sess_tx.push_front_outbound(frame);
                                return CarrierOutcome::Error;
                            }
                        }
                    }
                } else {
                    paused_in_flight = true;
                }
            }

            if unacked_flush_batch > 0 {
                unacked_flush_batch = 0;
                if writer.flush().await.is_err() {
                    return CarrierOutcome::Error;
                }
            }

            let rx_ack_changed = rx_ack_rx.has_changed().unwrap_or(false);
            if rx_ack_changed {
                let _ = rx_ack_rx.borrow_and_update();
            }
            if let Some(ack_seq) = sess_tx.ack_to_send(rx_ack_changed) {
                match tx.write_frame(&mut writer, &Frame::Ack { ack_seq }).await {
                    Ok(wn) => {
                        total_bytes_tx.fetch_add(wn, Ordering::Relaxed);
                        let _ = writer.flush().await;
                    }
                    Err(_) => return CarrierOutcome::Error,
                }
            }

            let tx_wait = sess_tx.tx_notify.notified();
            if !paused_in_flight && sess_tx.peek_outbound_wire_est().is_some() {
                continue;
            }

            tokio::select! {
                biased;
                _ = stop_tx.wait() => {
                    return CarrierOutcome::Superseded;
                }
                res = peer_retired_rx.changed() => {
                    if res.is_ok() && *peer_retired_rx.borrow() {
                        if let Some(ack_seq) = sess_tx.ack_to_send(true) {
                            let _ = tx.write_frame(&mut writer, &Frame::Ack { ack_seq }).await;
                        }
                        let _ = tx.write_frame(&mut writer, &Frame::CarrierRetire { carrier_id }).await;
                        let _ = writer.flush().await;
                        return CarrierOutcome::Retired;
                    }
                }
                res = peer_ack_rx.changed(), if paused_in_flight => {
                    if res.is_ok() {
                        continue;
                    }
                }
                res = rx_ack_rx.changed() => {
                    if res.is_ok() {
                        let _ = rx_ack_rx.borrow_and_update();
                        if let Some(ack_seq) = sess_tx.ack_to_send(true) {
                            match tx.write_frame(&mut writer, &Frame::Ack { ack_seq }).await {
                                Ok(wn) => {
                                    total_bytes_tx.fetch_add(wn, Ordering::Relaxed);
                                    let _ = writer.flush().await;
                                }
                                Err(_) => return CarrierOutcome::Error,
                            }
                        }
                    }
                }
                _ = tx_wait, if !paused_in_flight => {
                    continue;
                }
                Some(cf) = ctrl_rx.recv() => {
                    match tx.write_frame(&mut writer, &cf).await {
                        Ok(wn) => {
                            total_bytes_tx.fetch_add(wn, Ordering::Relaxed);
                            let _ = writer.flush().await;
                        }
                        Err(_) => return CarrierOutcome::Error,
                    }
                }
                _ = ack_interval.tick() => {
                    if let Some(ack_seq) = sess_tx.ack_to_send(true) {
                        match tx.write_frame(&mut writer, &Frame::Ack { ack_seq }).await {
                            Ok(wn) => {
                                total_bytes_tx.fetch_add(wn, Ordering::Relaxed);
                                let _ = writer.flush().await;
                            }
                            Err(_) => return CarrierOutcome::Error,
                        }
                    }
                }
                _ = stall_interval.tick() => {
                    if let Some(elapsed) = sess_tx.oldest_unacked_elapsed() {
                        if elapsed >= stall_timeout / 2 && last_ping_at.is_none() {
                            last_ping_at = Some(Instant::now());
                            let _ = tx.write_frame(&mut writer, &Frame::Ping { ts: now_epoch_ms() }).await;
                            let _ = writer.flush().await;
                        }
                        if elapsed >= stall_timeout {
                            return CarrierOutcome::Stalled;
                        }
                    } else {
                        last_ping_at = None;
                    }
                }
            }
        }
    };

    tokio::pin!(rx_fut);
    tokio::pin!(tx_fut);

    let outcome = tokio::select! {
        tx_out = &mut tx_fut => {
            if tx_out == CarrierOutcome::Retired {
                let _ = tokio::time::timeout(Duration::from_millis(120), &mut rx_fut).await;
            }
            tx_out
        }
        rx_out = &mut rx_fut => {
            if rx_out == CarrierOutcome::Retired {
                let _ = tokio::time::timeout(Duration::from_millis(120), &mut tx_fut).await;
            }
            rx_out
        }
    };

    session.requeue_unacked();
    session.carrier_rotations.fetch_add(1, Ordering::Relaxed);
    outcome
}

async fn dispatch_ready_frame<F>(session: &Arc<ReliableSession>, frame: Frame, on_open: &mut F)
where
    F: FnMut(u32, String),
{
    match frame {
        Frame::Open {
            stream_id, target, ..
        } => {
            on_open(stream_id, target);
        }
        Frame::OpenOk { stream_id, .. } => {
            if let Some(tx) = session.streams.get(&stream_id).map(|e| e.value().clone()) {
                let _ = tx.send(StreamEvent::OpenOk).await;
            }
        }
        Frame::OpenErr {
            stream_id, message, ..
        } => {
            if let Some(tx) = session.streams.get(&stream_id).map(|e| e.value().clone()) {
                let _ = tx.send(StreamEvent::OpenErr(message)).await;
            }
        }
        Frame::Data {
            stream_id, payload, ..
        } => {
            let len = payload.len() as u64;
            if let Some(ref c) = session.rx_data_counter {
                c.fetch_add(len, Ordering::Relaxed);
            }
            if let Some(tx) = session.streams.get(&stream_id).map(|e| e.value().clone()) {
                if tx.send(StreamEvent::Data(payload)).await.is_err() {
                    session.enqueue_reliable_sync(|seq| Frame::Rst { seq, stream_id });
                }
            }
        }
        Frame::Fin { stream_id, .. } => {
            if let Some(tx) = session.streams.get(&stream_id).map(|e| e.value().clone()) {
                let _ = tx.send(StreamEvent::Fin).await;
            }
        }
        Frame::Rst { stream_id, .. } => {
            if let Some((_, tx)) = session.streams.remove(&stream_id) {
                let _ = tx.send(StreamEvent::Rst).await;
            }
        }
        Frame::Ack { .. }
        | Frame::CarrierRetire { .. }
        | Frame::Ping { .. }
        | Frame::Pong { .. } => {}
    }
}
