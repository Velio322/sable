use crate::config::ClientConfig;
use crate::crypto::{decode_key32, derive_session_key, ephemeral_x25519, user_token};
use crate::obfs::{
    build_fake_tls_client_hello, consume_optional_tls_prefix, write_desynced, ObfsMode,
};
use crate::protocol::{
    encode_new_session_hello, encode_resume_session_hello, Frame, MAX_CHUNK_PAYLOAD,
};
use crate::session::{run_carrier_io, CarrierOutcome, ReliableSession, StreamEvent};
use rand::{rngs::OsRng, RngCore};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};

#[derive(Clone)]
pub struct SableClientHandle {
    pub socks_addr: Option<SocketAddr>,
    pub http_addr: Option<SocketAddr>,
    pub session: Arc<Mutex<Arc<ReliableSession>>>,
    pub shutdown: Arc<Notify>,
    ready: Arc<AtomicBool>,
    ready_notify: Arc<Notify>,
}

impl SableClientHandle {
    pub async fn wait_ready(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        loop {
            if self.ready.load(Ordering::Acquire) {
                return true;
            }
            tokio::select! {
                _ = &mut deadline => return self.ready.load(Ordering::Acquire),
                _ = self.ready_notify.notified() => {}
            }
        }
    }

    pub async fn carrier_rotations(&self) -> u64 {
        let s = self.session.lock().await.clone();
        s.carrier_rotations.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.shutdown.notify_waiters();
    }
}

fn new_reliable_session(cfg: &ClientConfig) -> anyhow::Result<Arc<ReliableSession>> {
    let server_pk = decode_key32(&cfg.public_key)?;
    let (eph_sk, eph_pk) = ephemeral_x25519();
    let _ = eph_pk;
    let shared = crate::crypto::x25519_shared(&eph_sk, &server_pk);
    let mut sid = [0u8; 16];
    OsRng.fill_bytes(&mut sid);
    let tok = user_token(&cfg.secret);
    let sess_key = derive_session_key(&shared, &sid, &tok);
    Ok(ReliableSession::new(sid, sess_key, String::new(), None, None))
}

struct SessionCreds {
    session: Arc<ReliableSession>,
    server_pk: [u8; 32],
    eph_sk: [u8; 32],
    eph_pk: [u8; 32],
    user_tok: [u8; 16],
    next_carrier_id: AtomicU32,
}

fn create_session_creds(cfg: &ClientConfig) -> anyhow::Result<SessionCreds> {
    let server_pk = decode_key32(&cfg.public_key)?;
    let (eph_sk, eph_pk) = ephemeral_x25519();
    let shared = crate::crypto::x25519_shared(&eph_sk, &server_pk);
    let mut sid = [0u8; 16];
    OsRng.fill_bytes(&mut sid);
    let user_tok = user_token(&cfg.secret);
    let sess_key = derive_session_key(&shared, &sid, &user_tok);
    let session = ReliableSession::new(sid, sess_key, String::new(), None, None);
    Ok(SessionCreds {
        session,
        server_pk,
        eph_sk,
        eph_pk,
        user_tok,
        next_carrier_id: AtomicU32::new(1),
    })
}

pub async fn run_client(cfg: ClientConfig, shutdown: Arc<Notify>) -> anyhow::Result<()> {
    let handle = spawn_client(cfg).await?;
    shutdown.notified().await;
    handle.stop();
    Ok(())
}

pub async fn spawn_client(cfg: ClientConfig) -> anyhow::Result<SableClientHandle> {
    let creds = create_session_creds(&cfg)?;
    let shared_session = Arc::new(Mutex::new(creds.session.clone()));
    let shutdown = Arc::new(Notify::new());
    let ready = Arc::new(AtomicBool::new(false));
    let ready_notify = Arc::new(Notify::new());

    let socks_listener = if let Some(ref addr) = cfg.socks_listen {
        Some(TcpListener::bind(addr).await?)
    } else {
        None
    };
    let http_listener = if let Some(ref addr) = cfg.http_listen {
        Some(TcpListener::bind(addr).await?)
    } else {
        None
    };

    let socks_addr = socks_listener.as_ref().and_then(|l| l.local_addr().ok());
    let http_addr = http_listener.as_ref().and_then(|l| l.local_addr().ok());

    // Carrier supervisor task
    {
        let cfg = Arc::new(cfg.clone());
        let shared_session = shared_session.clone();
        let shutdown = shutdown.clone();
        let ready = ready.clone();
        let ready_notify = ready_notify.clone();
        tokio::spawn(async move {
            carrier_supervisor_loop(cfg, creds, shared_session, shutdown, ready, ready_notify).await;
        });
    }

    if let Some(listener) = socks_listener {
        let sess_ref = shared_session.clone();
        let stop = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    res = listener.accept() => {
                        if let Ok((sock, _)) = res {
                            let s = sess_ref.lock().await.clone();
                            tokio::spawn(async move {
                                let _ = handle_socks5_conn(sock, s).await;
                            });
                        }
                    }
                }
            }
        });
    }

    if let Some(listener) = http_listener {
        let sess_ref = shared_session.clone();
        let stop = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    res = listener.accept() => {
                        if let Ok((sock, _)) = res {
                            let s = sess_ref.lock().await.clone();
                            tokio::spawn(async move {
                                let _ = handle_http_connect_conn(sock, s).await;
                            });
                        }
                    }
                }
            }
        });
    }

    Ok(SableClientHandle {
        socks_addr,
        http_addr,
        session: shared_session,
        shutdown,
        ready,
        ready_notify,
    })
}

async fn carrier_supervisor_loop(
    cfg: Arc<ClientConfig>,
    mut creds: SessionCreds,
    shared_session: Arc<Mutex<Arc<ReliableSession>>>,
    shutdown: Arc<Notify>,
    ready: Arc<AtomicBool>,
    ready_notify: Arc<Notify>,
) {
    let max_bytes = cfg.effective_max_carrier_bytes();
    let target_addr = format!("{}:{}", cfg.server_host, cfg.server_port);
    let mut is_new_session = true;
    let mut backoff_ms: u64 = 0;

    let prewarm_hint = Arc::new(Notify::new());
    let prewarmed_sock: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));

    // Pre-dial helper for zero-stall carrier rotation
    if max_bytes > 0 {
        let hint = prewarm_hint.clone();
        let slot = prewarmed_sock.clone();
        let addr = target_addr.clone();
        let stop = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = hint.notified() => {
                        if slot.lock().await.is_some() {
                            continue;
                        }
                        if let Ok(Ok(stream)) = tokio::time::timeout(
                            Duration::from_secs(5),
                            TcpStream::connect(&addr),
                        ).await {
                            let _ = stream.set_nodelay(true);
                            *slot.lock().await = Some(stream);
                        }
                    }
                }
            }
        });
    }

    loop {
        let stop_fut = shutdown.notified();
        tokio::pin!(stop_fut);

        if backoff_ms > 0 {
            tokio::select! {
                _ = &mut stop_fut => break,
                _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            }
        }

        let maybe_prewarmed = prewarmed_sock.lock().await.take();
        let mut stream = if let Some(s) = maybe_prewarmed {
            s
        } else {
            let dial = tokio::time::timeout(
                Duration::from_secs(8),
                TcpStream::connect(&target_addr),
            );
            tokio::select! {
                _ = &mut stop_fut => break,
                res = dial => {
                    match res {
                        Ok(Ok(s)) => s,
                        _ => {
                            backoff_ms = if backoff_ms == 0 { 150 } else { (backoff_ms * 2).min(2500) };
                            continue;
                        }
                    }
                }
            }
        };

        let _ = stream.set_nodelay(true);
        let carrier_id = creds.next_carrier_id.fetch_add(1, Ordering::Relaxed);

        let hello_bytes = if is_new_session {
            match encode_new_session_hello(
                &creds.server_pk,
                &creds.eph_sk,
                &creds.eph_pk,
                &creds.session.session_id,
                &creds.user_tok,
                carrier_id,
            ) {
                Ok(b) => b,
                Err(_) => break,
            }
        } else {
            match encode_resume_session_hello(
                &creds.session.session_key,
                &creds.session.session_id,
                carrier_id,
            ) {
                Ok(b) => b,
                Err(_) => break,
            }
        };

        let mut initial_wire = hello_bytes.len();
        let write_res = if cfg.obfs == ObfsMode::TlsFake {
            let mut ch = build_fake_tls_client_hello(&cfg.decoy_sni);
            initial_wire += ch.len();
            let ch_res = write_desynced(&mut stream, &ch, cfg.split_bytes, cfg.split_delay_ms).await;
            ch.clear();
            if ch_res.is_ok() {
                stream.write_all(&hello_bytes).await
            } else {
                ch_res
            }
        } else {
            write_desynced(&mut stream, &hello_bytes, cfg.split_bytes, cfg.split_delay_ms).await
        };

        if write_res.is_err() || stream.flush().await.is_err() {
            backoff_ms = if backoff_ms == 0 { 100 } else { (backoff_ms * 2).min(2000) };
            continue;
        }

        if cfg.obfs == ObfsMode::TlsFake {
            match tokio::time::timeout(Duration::from_secs(5), consume_optional_tls_prefix(&mut stream)).await {
                Ok(Ok((_, true))) => {
                    initial_wire += 95;
                }
                _ => {
                    // Server rejected Resume (e.g., panel restarted) or timed out
                    if !is_new_session {
                        if let Ok(fresh) = create_session_creds(&cfg) {
                            creds.session.shutdown();
                            creds = fresh;
                            *shared_session.lock().await = creds.session.clone();
                            is_new_session = true;
                        }
                    }
                    backoff_ms = 100;
                    continue;
                }
            }
        }

        is_new_session = false;
        backoff_ms = 0;
        if !ready.swap(true, Ordering::AcqRel) {
            ready_notify.notify_waiters();
        }

        let (reader, writer) = tokio::io::split(stream);
        let started = Instant::now();
        let sess = creds.session.clone();
        let outcome = tokio::select! {
            _ = shutdown.notified() => {
                sess.shutdown();
                return;
            }
            out = run_carrier_io(
                &sess,
                carrier_id,
                true,
                reader,
                writer,
                initial_wire,
                max_bytes,
                cfg.stall_timeout_ms,
                Some(&prewarm_hint),
                |_sid, _target| {},
            ) => out,
        };

        match outcome {
            CarrierOutcome::Retired => {
                backoff_ms = 0;
            }
            CarrierOutcome::PeerClosed | CarrierOutcome::Stalled | CarrierOutcome::Error => {
                // If server rejected Resume immediately before any data, recreate session
                if started.elapsed() < Duration::from_millis(80)
                    && sess.upload_bytes.load(Ordering::Relaxed) == 0
                    && sess.download_bytes.load(Ordering::Relaxed) == 0
                    && sess.streams.is_empty()
                    && sess.carrier_rotations.load(Ordering::Relaxed) > 1
                {
                    if let Ok(fresh) = create_session_creds(&cfg) {
                        creds.session.shutdown();
                        creds = fresh;
                        *shared_session.lock().await = creds.session.clone();
                        is_new_session = true;
                    }
                }
                backoff_ms = 25;
            }
            CarrierOutcome::Superseded => {}
        }
    }
}

pub async fn self_test(cfg: &ClientConfig) -> anyhow::Result<u128> {
    let server_pk = decode_key32(&cfg.public_key)?;
    let (eph_sk, eph_pk) = ephemeral_x25519();
    let shared = crate::crypto::x25519_shared(&eph_sk, &server_pk);
    let mut sid = [0u8; 16];
    OsRng.fill_bytes(&mut sid);
    let user_tok = user_token(&cfg.secret);
    let sess_key = derive_session_key(&shared, &sid, &user_tok);

    let start = Instant::now();
    let mut stream = tokio::time::timeout(
        Duration::from_secs(6),
        TcpStream::connect((cfg.server_host.as_str(), cfg.server_port)),
    )
    .await??;
    let _ = stream.set_nodelay(true);

    let hello = encode_new_session_hello(&server_pk, &eph_sk, &eph_pk, &sid, &user_tok, 1)?;
    if cfg.obfs == ObfsMode::TlsFake {
        let ch = build_fake_tls_client_hello(&cfg.decoy_sni);
        write_desynced(&mut stream, &ch, cfg.split_bytes, cfg.split_delay_ms).await?;
    }
    stream.write_all(&hello).await?;
    stream.flush().await?;

    if cfg.obfs == ObfsMode::TlsFake {
        let (_, used_tls) = tokio::time::timeout(
            Duration::from_secs(5),
            consume_optional_tls_prefix(&mut stream),
        )
        .await??;
        if !used_tls {
            anyhow::bail!("Expected fake TLS ServerHello response");
        }
    }

    let mut tx = crate::protocol::CarrierTx::new(&sess_key, 1, crate::crypto::DIR_CLIENT_TO_SERVER);
    let mut rx = crate::protocol::CarrierRx::new(&sess_key, 1, crate::crypto::DIR_SERVER_TO_CLIENT);
    tx.write_frame(&mut stream, &Frame::Ping { ts: 42 }).await?;
    stream.flush().await?;

    let (resp, _) =
        tokio::time::timeout(Duration::from_secs(5), rx.read_frame(&mut stream, None)).await??;
    match resp {
        Frame::Pong { ts: 42 } => Ok(start.elapsed().as_millis()),
        other => anyhow::bail!("Unexpected frame: {other:?}"),
    }
}

async fn handle_socks5_conn(
    mut sock: TcpStream,
    session: Arc<ReliableSession>,
) -> anyhow::Result<()> {
    let _ = sock.set_nodelay(true);
    let mut hdr = [0u8; 2];
    sock.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        anyhow::bail!("unsupported SOCKS version {}", hdr[0]);
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    sock.read_exact(&mut methods).await?;
    sock.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    sock.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = sock
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        anyhow::bail!("only SOCKS5 CONNECT is supported");
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            sock.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            sock.read_exact(&mut dom).await?;
            String::from_utf8(dom)?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            sock.read_exact(&mut ip).await?;
            format!("[{}]", Ipv6Addr::from(ip))
        }
        _ => anyhow::bail!("unsupported SOCKS5 address type"),
    };
    let mut port_buf = [0u8; 2];
    sock.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    let target = format!("{host}:{port}");

    let stream_id = session.alloc_stream_id();
    let mut rx = session.register_stream(stream_id);
    if !session
        .enqueue_reliable(|seq| Frame::Open {
            seq,
            stream_id,
            target: target.clone(),
        })
        .await
    {
        session.remove_stream(stream_id);
        let _ = sock
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    match tokio::time::timeout(Duration::from_secs(12), rx.recv()).await {
        Ok(Some(StreamEvent::OpenOk)) => {
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
        }
        _ => {
            let _ = sock
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            session.remove_stream(stream_id);
            return Ok(());
        }
    }

    bridge_client_local_socket(sock, session, stream_id, rx).await;
    Ok(())
}

async fn handle_http_connect_conn(
    sock: TcpStream,
    session: Arc<ReliableSession>,
) -> anyhow::Result<()> {
    let _ = sock.set_nodelay(true);
    let (sock_r, mut sock_w) = tokio::io::split(sock);
    let mut br = BufReader::new(sock_r);

    let mut request_line = String::new();
    br.read_line(&mut request_line).await?;
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 || !parts[0].eq_ignore_ascii_case("CONNECT") {
        let _ = sock_w
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            .await;
        return Ok(());
    }
    let target = parts[1].to_string();

    loop {
        let mut hdr = String::new();
        let n = br.read_line(&mut hdr).await?;
        if n == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }

    let stream_id = session.alloc_stream_id();
    let mut rx = session.register_stream(stream_id);
    if !session
        .enqueue_reliable(|seq| Frame::Open {
            seq,
            stream_id,
            target: target.clone(),
        })
        .await
    {
        session.remove_stream(stream_id);
        let _ = sock_w
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            .await;
        return Ok(());
    }

    match tokio::time::timeout(Duration::from_secs(12), rx.recv()).await {
        Ok(Some(StreamEvent::OpenOk)) => {
            sock_w
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
        }
        _ => {
            let _ = sock_w
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await;
            session.remove_stream(stream_id);
            return Ok(());
        }
    }

    let mut sock = br.into_inner().unsplit(sock_w);
    let _ = sock.flush().await;
    bridge_client_local_socket(sock, session, stream_id, rx).await;
    Ok(())
}

async fn bridge_client_local_socket(
    sock: TcpStream,
    session: Arc<ReliableSession>,
    stream_id: u32,
    mut rx: tokio::sync::mpsc::Receiver<StreamEvent>,
) {
    let (mut local_rx, mut local_tx) = tokio::io::split(sock);
    let sess_up = session.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_CHUNK_PAYLOAD];
        loop {
            match local_rx.read(&mut buf).await {
                Ok(0) => {
                    let _ = sess_up
                        .enqueue_reliable(|seq| Frame::Fin { seq, stream_id })
                        .await;
                    break;
                }
                Ok(n) => {
                    let payload = buf[..n].to_vec();
                    sess_up
                        .upload_bytes
                        .fetch_add(n as u64, Ordering::Relaxed);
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
                session
                    .download_bytes
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
                if local_tx.write_all(&data).await.is_err() {
                    let _ = session
                        .enqueue_reliable(|seq| Frame::Rst { seq, stream_id })
                        .await;
                    break;
                }
            }
            StreamEvent::Fin => {
                let _ = local_tx.shutdown().await;
                break;
            }
            StreamEvent::Rst | StreamEvent::OpenErr(_) | StreamEvent::OpenOk => {
                break;
            }
        }
    }

    let _ = up_task.await;
    session.remove_stream(stream_id);
}

#[allow(dead_code)]
fn _keep_unused_ok() {
    let _ = new_reliable_session;
}
