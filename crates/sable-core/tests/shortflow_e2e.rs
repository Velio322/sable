use sable_core::client::spawn_client;
use sable_core::config::{ClientConfig, ServerConfig, ServerUser, TransportMode};
use sable_core::crypto::generate_keypair;
use sable_core::obfs::ObfsMode;
use sable_core::server::spawn_server;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_echo_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Simulates a Russian ISP TSPU 16KB middlebox: forwards traffic until `cap_bytes`
/// per TCP connection is exceeded, then hard-drops the socket.
async fn spawn_16kb_tspu_middlebox(
    upstream: std::net::SocketAddr,
    cap_bytes: usize,
    killed_count: Arc<AtomicUsize>,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut cli, _)) = listener.accept().await {
            let killed = killed_count.clone();
            tokio::spawn(async move {
                let Ok(mut srv) = TcpStream::connect(upstream).await else {
                    return;
                };
                let (mut cr, mut cw) = cli.split();
                let (mut sr, mut sw) = srv.split();
                let total = Arc::new(AtomicUsize::new(0));
                let t1 = total.clone();
                let t2 = total.clone();

                let f1 = async {
                    let mut buf = [0u8; 2048];
                    loop {
                        let n = cr.read(&mut buf).await.ok()?;
                        if n == 0 {
                            return Some(());
                        }
                        if t1.fetch_add(n, Ordering::Relaxed) + n > cap_bytes {
                            killed.fetch_add(1, Ordering::Relaxed);
                            return None;
                        }
                        sw.write_all(&buf[..n]).await.ok()?;
                    }
                };
                let f2 = async {
                    let mut buf = [0u8; 2048];
                    loop {
                        let n = sr.read(&mut buf).await.ok()?;
                        if n == 0 {
                            return Some(());
                        }
                        if t2.fetch_add(n, Ordering::Relaxed) + n > cap_bytes {
                            killed.fetch_add(1, Ordering::Relaxed);
                            return None;
                        }
                        cw.write_all(&buf[..n]).await.ok()?;
                    }
                };
                tokio::select! {
                    _ = f1 => {}
                    _ = f2 => {}
                }
            });
        }
    });
    addr
}

async fn socks5_connect(proxy: std::net::SocketAddr, target: std::net::SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut ack = [0u8; 2];
    s.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0x05, 0x00]);

    let std::net::SocketAddr::V4(v4) = target else {
        panic!("expected ipv4 target");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).await.unwrap();

    let mut resp = [0u8; 10];
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp[1], 0x00, "SOCKS5 connect failed: {resp:?}");
    s
}

#[tokio::test]
async fn shortflow_survives_16kb_tspu_killer() {
    let (sk, pk) = generate_keypair();
    let echo_addr = spawn_echo_server().await;

    let server = spawn_server(ServerConfig {
        listen: "127.0.0.1".to_string(),
        port: 0,
        private_key: sk,
        mode: TransportMode::ShortTcp,
        max_carrier_bytes: 9_500,
        obfs: ObfsMode::TlsFake,
        decoy_sni: "www.google.com".to_string(),
        server_mss: 128,
        metrics_port: 0,
        stall_timeout_ms: 1500,
        users: vec![ServerUser {
            id: "u1".to_string(),
            username: "tester".to_string(),
            secret: "super-secret-token".to_string(),
        }],
    })
    .await
    .unwrap();

    let middlebox_kills = Arc::new(AtomicUsize::new(0));
    let tspu_addr =
        spawn_16kb_tspu_middlebox(server.listen_addr, 16_384, middlebox_kills.clone()).await;

    let client = spawn_client(ClientConfig {
        server_host: "127.0.0.1".to_string(),
        server_port: tspu_addr.port(),
        public_key: pk,
        secret: "super-secret-token".to_string(),
        mode: TransportMode::ShortTcp,
        max_carrier_bytes: 9_500,
        obfs: ObfsMode::TlsFake,
        decoy_sni: "www.google.com".to_string(),
        split_bytes: 4,
        split_delay_ms: 1,
        stall_timeout_ms: 1500,
        socks_listen: Some("127.0.0.1:0".to_string()),
        http_listen: None,
    })
    .await
    .unwrap();

    assert!(client.wait_ready(Duration::from_secs(5)).await);

    let mut proxy_sock = socks5_connect(client.socks_addr.unwrap(), echo_addr).await;

    // Stream 128 KiB (>8x the 16KB TSPU cap)
    let total_bytes = 128 * 1024;
    let payload: Vec<u8> = (0..total_bytes).map(|i| ((i * 131 + 17) & 0xff) as u8).collect();
    let payload_clone = payload.clone();

    let (mut pr, mut pw) = proxy_sock.split();
    let write_task = async move {
        pw.write_all(&payload_clone).await.unwrap();
        pw.flush().await.unwrap();
    };
    let mut echoed = vec![0u8; total_bytes];
    let read_task = async {
        pr.read_exact(&mut echoed).await.unwrap();
    };
    tokio::join!(write_task, read_task);

    assert_eq!(echoed, payload);
    // In ShortTcp with 9.5KB cap, zero sockets should hit the 16KB TSPU killer!
    assert_eq!(middlebox_kills.load(Ordering::Relaxed), 0);
    assert!(
        client.carrier_rotations().await >= 10,
        "expected >= 10 rotations, got {}",
        client.carrier_rotations().await
    );

    let metrics = server.metrics_json();
    let up = metrics["users"]["u1"]["upload"].as_u64().unwrap();
    let down = metrics["users"]["u1"]["download"].as_u64().unwrap();
    assert!(up >= total_bytes as u64);
    assert!(down >= total_bytes as u64);

    client.stop();
    server.stop();
}

#[tokio::test]
async fn shortflow_recovers_from_forced_abrupt_drops_and_http_connect() {
    let (sk, pk) = generate_keypair();
    let echo_addr = spawn_echo_server().await;

    // Deliberately disable cooperative retirement so the middlebox kills sockets abruptly!
    let server = spawn_server(ServerConfig {
        listen: "127.0.0.1".to_string(),
        port: 0,
        private_key: sk,
        mode: TransportMode::Tcp,
        max_carrier_bytes: 0,
        obfs: ObfsMode::Random,
        decoy_sni: "www.google.com".to_string(),
        server_mss: 0,
        metrics_port: 0,
        stall_timeout_ms: 800,
        users: vec![ServerUser {
            id: "u2".to_string(),
            username: "dropper".to_string(),
            secret: "drop-secret".to_string(),
        }],
    })
    .await
    .unwrap();

    let middlebox_kills = Arc::new(AtomicUsize::new(0));
    let tspu_addr =
        spawn_16kb_tspu_middlebox(server.listen_addr, 12_000, middlebox_kills.clone()).await;

    let client = spawn_client(ClientConfig {
        server_host: "127.0.0.1".to_string(),
        server_port: tspu_addr.port(),
        public_key: pk,
        secret: "drop-secret".to_string(),
        mode: TransportMode::Tcp,
        max_carrier_bytes: 0,
        obfs: ObfsMode::Random,
        decoy_sni: "www.google.com".to_string(),
        split_bytes: 0,
        split_delay_ms: 0,
        stall_timeout_ms: 800,
        socks_listen: None,
        http_listen: Some("127.0.0.1:0".to_string()),
    })
    .await
    .unwrap();

    assert!(client.wait_ready(Duration::from_secs(5)).await);

    let mut s = TcpStream::connect(client.http_addr.unwrap()).await.unwrap();
    let connect_req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    s.write_all(connect_req.as_bytes()).await.unwrap();

    let mut hdr_buf = [0u8; 64];
    let n = s.read(&mut hdr_buf).await.unwrap();
    let hdr_str = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(
        hdr_str.contains("200 Connection Established"),
        "bad HTTP CONNECT reply: {hdr_str}"
    );

    let total_bytes = 64 * 1024;
    let payload: Vec<u8> = (0..total_bytes).map(|i| ((i * 73 + 5) & 0xff) as u8).collect();
    let p_clone = payload.clone();
    let (mut sr, mut sw) = s.split();
    let mut got = vec![0u8; total_bytes];
    tokio::join!(
        async move {
            sw.write_all(&p_clone).await.unwrap();
            sw.flush().await.unwrap();
        },
        async {
            sr.read_exact(&mut got).await.unwrap();
        }
    );

    assert_eq!(got, payload);
    assert!(middlebox_kills.load(Ordering::Relaxed) >= 4);

    client.stop();
    server.stop();
}
