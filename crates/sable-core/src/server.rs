use crate::config::{ServerConfig, TransportMode};
use crate::crypto::{decode_key32, derive_session_key, user_token};
use crate::obfs::{apply_server_mss, build_fake_tls_server_hello, consume_optional_tls_prefix};
use crate::protocol::{read_carrier_hello, CarrierHello, Frame, MAX_CHUNK_PAYLOAD};
use crate::session::{now_epoch_ms, run_carrier_io, ReliableSession, StreamEvent};
use dashmap::DashMap;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const SESSION_IDLE_TTL_MS: u64 = 180_000;

struct UserStats {
    user_id: String,
    username: String,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
}

struct ServerSessionEntry {
    session: Arc<ReliableSession>,
    used_carriers: Mutex<HashSet<u32>>,
    highest_carrier_id: AtomicU32,
}

#[derive(Clone)]
pub struct SableServerHandle {
    pub listen_addr: SocketAddr,
    pub shutdown: Arc<Notify>,
    sessions: Arc<DashMap<[u8; 16], Arc<ServerSessionEntry>>>,
    user_stats: Arc<HashMap<[u8; 16], Arc<UserStats>>>,
}

impl SableServerHandle {
    pub fn total_carrier_rotations(&self) -> u64 {
        self.sessions
            .iter()
            .map(|e| e.value().session.carrier_rotations.load(Ordering::Relaxed))
            .sum()
    }

    pub fn metrics_json(&self) -> serde_json::Value {
        let mut users = serde_json::Map::new();
        for st in self.user_stats.values() {
            users.insert(
                st.user_id.clone(),
                serde_json::json!({
                    "username": st.username,
                    "upload": st.upload.load(Ordering::Relaxed),
                    "download": st.download.load(Ordering::Relaxed),
                }),
            );
        }
        serde_json::json!({
            "activeSessions": self.sessions.len(),
            "carrierRotations": self.total_carrier_rotations(),
            "users": users,
        })
    }

    pub fn stop(&self) {
        self.shutdown.notify_waiters();
    }
}

pub async fn run_server(cfg: ServerConfig, shutdown: Arc<Notify>) -> anyhow::Result<()> {
    let handle = spawn_server(cfg).await?;
    let external = shutdown.clone();
    external.notified().await;
    handle.stop();
    Ok(())
}

pub async fn spawn_server(cfg: ServerConfig) -> anyhow::Result<SableServerHandle> {
    let server_sk = decode_key32(&cfg.private_key)?;
    let bind_addr = format!("{}:{}", cfg.listen, cfg.port);
    let listener = TcpListener::bind(&bind_addr).await?;
    let listen_addr = listener.local_addr()?;

    let mut user_stats_map: HashMap<[u8; 16], Arc<UserStats>> = HashMap::new();
    for u in &cfg.users {
        let tok = user_token(&u.secret);
        user_stats_map.insert(
            tok,
            Arc::new(UserStats {
                user_id: u.id.clone(),
                username: u.username.clone(),
                upload: Arc::new(AtomicU64::new(0)),
                download: Arc::new(AtomicU64::new(0)),
            }),
        );
    }

    let user_stats = Arc::new(user_stats_map);
    let sessions: Arc<DashMap<[u8; 16], Arc<ServerSessionEntry>>> = Arc::new(DashMap::new());
    let shutdown = Arc::new(Notify::new());

    let handle = SableServerHandle {
        listen_addr,
        shutdown: shutdown.clone(),
        sessions: sessions.clone(),
        user_stats: user_stats.clone(),
    };

    if cfg.metrics_port > 0 {
        let metrics_handle = handle.clone();
        let metrics_port = cfg.metrics_port;
        tokio::spawn(async move {
            run_metrics_server(metrics_port, metrics_handle).await;
        });
    }

    // Periodic idle session GC
    {
        let gc_sessions = sessions.clone();
        let gc_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    _ = gc_shutdown.notified() => break,
                    _ = iv.tick() => {
                        let now = now_epoch_ms();
                        let stale: Vec<[u8; 16]> = gc_sessions
                            .iter()
                            .filter(|e| {
                                let last = e.value().session.last_activity_epoch_ms.load(Ordering::Relaxed);
                                now.saturating_sub(last) > SESSION_IDLE_TTL_MS
                            })
                            .map(|e| *e.key())
                            .collect();
                        for sid in stale {
                            if let Some((_, entry)) = gc_sessions.remove(&sid) {
                                entry.session.shutdown();
                            }
                        }
                    }
                }
            }
        });
    }

    let cfg = Arc::new(cfg);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.notified() => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, _peer)) => {
                            let cfg = cfg.clone();
                            let sessions = sessions.clone();
                            let user_stats = user_stats.clone();
                            tokio::spawn(async move {
                                let _ = handle_carrier_conn(stream, server_sk, cfg, sessions, user_stats).await;
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "sable-server accept error");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(handle)
}

async fn handle_carrier_conn(
    mut stream: TcpStream,
    server_sk: [u8; 32],
    cfg: Arc<ServerConfig>,
    sessions: Arc<DashMap<[u8; 16], Arc<ServerSessionEntry>>>,
    user_stats: Arc<HashMap<[u8; 16], Arc<UserStats>>>,
) -> anyhow::Result<()> {
    let _ = stream.set_nodelay(true);
    if cfg.server_mss > 0 {
        apply_server_mss(&stream, cfg.server_mss);
    }

    let (first_b, used_tls) =
        tokio::time::timeout(Duration::from_secs(5), consume_optional_tls_prefix(&mut stream))
            .await??;

    let hello = tokio::time::timeout(
        Duration::from_secs(5),
        read_carrier_hello(&mut stream, first_b, &server_sk, |sid| {
            sessions.get(sid).map(|e| e.value().session.session_key)
        }),
    )
    .await??;

    let mut initial_wire = if used_tls { 260 } else { 110 };

    if used_tls {
        let sh = build_fake_tls_server_hello();
        initial_wire += sh.len();
        stream.write_all(&sh).await?;
        stream.flush().await?;
    }

    let (entry, carrier_id) = match hello {
        CarrierHello::NewSession {
            shared_secret,
            session_id,
            user_token: tok,
            carrier_id,
            ..
        } => {
            if carrier_id == 0 {
                anyhow::bail!("invalid carrier_id 0");
            }
            let stats = user_stats
                .get(&tok)
                .ok_or_else(|| anyhow::anyhow!("unauthorized sable user"))?;
            let session_key = derive_session_key(&shared_secret, &session_id, &tok);
            let session = ReliableSession::new(
                session_id,
                session_key,
                stats.user_id.clone(),
                Some(stats.upload.clone()),
                Some(stats.download.clone()),
            );
            let mut used = HashSet::new();
            used.insert(carrier_id);
            let entry = Arc::new(ServerSessionEntry {
                session,
                used_carriers: Mutex::new(used),
                highest_carrier_id: AtomicU32::new(carrier_id),
            });
            sessions.insert(session_id, entry.clone());
            (entry, carrier_id)
        }
        CarrierHello::ResumeSession {
            session_id,
            carrier_id,
            ..
        } => {
            if carrier_id == 0 {
                anyhow::bail!("invalid carrier_id 0");
            }
            let entry = sessions
                .get(&session_id)
                .map(|e| e.value().clone())
                .ok_or_else(|| anyhow::anyhow!("unknown session"))?;
            {
                let mut used = entry.used_carriers.lock().unwrap();
                if !used.insert(carrier_id) {
                    anyhow::bail!("replayed carrier_id {carrier_id}");
                }
            }
            let prev = entry
                .highest_carrier_id
                .fetch_max(carrier_id, Ordering::AcqRel);
            if carrier_id < prev {
                anyhow::bail!("stale carrier_id {carrier_id} < {prev}");
            }
            entry.session.signal_current_carrier_stop();
            (entry, carrier_id)
        }
    };

    let _slot = entry.session.carrier_slot.lock().await;
    if carrier_id < entry.highest_carrier_id.load(Ordering::Acquire) {
        return Ok(());
    }
    let max_bytes = match cfg.mode {
        TransportMode::Tcp => 0,
        TransportMode::ShortTcp => {
            if cfg.max_carrier_bytes == 0 {
                crate::config::DEFAULT_MAX_CARRIER_BYTES
            } else {
                cfg.max_carrier_bytes.clamp(4096, 65_536)
            }
        }
    };

    let (reader, writer) = tokio::io::split(stream);
    let sess = entry.session.clone();
    let _outcome = run_carrier_io(
        &sess,
        carrier_id,
        false,
        reader,
        writer,
        initial_wire,
        max_bytes,
        cfg.stall_timeout_ms,
        None,
        |stream_id, target| {
            let s = sess.clone();
            let rx = s.register_stream(stream_id);
            tokio::spawn(async move {
                bridge_server_stream(s, stream_id, target, rx).await;
            });
        },
    )
    .await;

    Ok(())
}

async fn bridge_server_stream(
    session: Arc<ReliableSession>,
    stream_id: u32,
    target: String,
    mut rx: tokio::sync::mpsc::Receiver<StreamEvent>,
) {
    let conn = match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&target)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let msg = format!("dial failed: {e}");
            let _ = session
                .enqueue_reliable(|seq| Frame::OpenErr {
                    seq,
                    stream_id,
                    message: msg.clone(),
                })
                .await;
            session.remove_stream(stream_id);
            return;
        }
        Err(_) => {
            let _ = session
                .enqueue_reliable(|seq| Frame::OpenErr {
                    seq,
                    stream_id,
                    message: "dial timed out".to_string(),
                })
                .await;
            session.remove_stream(stream_id);
            return;
        }
    };

    let _ = conn.set_nodelay(true);
    if !session
        .enqueue_reliable(|seq| Frame::OpenOk { seq, stream_id })
        .await
    {
        session.remove_stream(stream_id);
        return;
    }

    let (mut target_rx, mut target_tx) = tokio::io::split(conn);
    let sess_up = session.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_CHUNK_PAYLOAD];
        loop {
            match target_rx.read(&mut buf).await {
                Ok(0) => {
                    let _ = sess_up
                        .enqueue_reliable(|seq| Frame::Fin { seq, stream_id })
                        .await;
                    break;
                }
                Ok(n) => {
                    let payload = buf[..n].to_vec();
                    if let Some(ref c) = sess_up.tx_data_counter {
                        c.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    if !sess_up
                        .enqueue_reliable(|seq| Frame::Data {
                            seq,
                            stream_id,
                            payload: payload.clone(),
                        })
                        .await
                    {
                        break;
                    }
                }
                Err(_) => {
                    let _ = sess_up
                        .enqueue_reliable(|seq| Frame::Rst { seq, stream_id })
                        .await;
                    break;
                }
            }
        }
    });

    while let Some(ev) = rx.recv().await {
        match ev {
            StreamEvent::Data(data) => {
                if target_tx.write_all(&data).await.is_err() {
                    let _ = session
                        .enqueue_reliable(|seq| Frame::Rst { seq, stream_id })
                        .await;
                    break;
                }
            }
            StreamEvent::Fin => {
                let _ = target_tx.shutdown().await;
                break;
            }
            StreamEvent::Rst | StreamEvent::OpenErr(_) => {
                break;
            }
            StreamEvent::OpenOk => {}
        }
    }

    let _ = up_task.await;
    session.remove_stream(stream_id);
}

async fn run_metrics_server(port: u16, handle: SableServerHandle) {
    let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await else {
        tracing::warn!(port, "failed to bind sable metrics server");
        return;
    };
    loop {
        tokio::select! {
            _ = handle.shutdown.notified() => break,
            res = listener.accept() => {
                let Ok((mut stream, _)) = res else { continue };
                let h = handle.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf).await;
                    let req = String::from_utf8_lossy(&buf);
                    let (status, body) = if req.starts_with("GET /health") {
                        ("200 OK", "{\"ok\":true}".to_string())
                    } else {
                        ("200 OK", h.metrics_json().to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        }
    }
}
