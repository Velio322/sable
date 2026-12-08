use crate::db::enums::{DbProtocol, Protocol};
use crate::error::{AppError, AppResult};
use crate::services::protocol_credentials::get_protocol_secret_raw;
use crate::services::sni_probe;
use crate::state::AppState;
use mypanel_proto::links::{build_entry, EntryContext};
use mypanel_proto::subscription::xray_outbounds_list;
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::net::TcpListener;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatIssue {
    pub code: String,
    pub severity: String, // "info" | "warn" | "error"
    pub affected_apps: Vec<String>,
    pub message: String,
    pub autofix_action: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppCompatStatus {
    pub app: String,
    pub compatible: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatibilityReport {
    pub issues: Vec<CompatIssue>,
    pub matrix: Vec<AppCompatStatus>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecoyProbeResult {
    pub url: Option<String>,
    pub reachable: bool,
    pub http_status: Option<u16>,
    pub cert_cn: Option<String>,
    pub cert_valid: Option<bool>,
    pub tls13: bool,
    pub h2: bool,
    pub rtt_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeModeResult {
    pub mode: String,
    pub ok: bool,
    pub rtt_ms: u64,
    pub exit_ip: Option<String>,
    pub error: Option<String>,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct E2eTestReport {
    pub inbound_id: String,
    pub tag: String,
    pub protocol: String,
    pub node_address: String,
    pub xray_binary_available: bool,
    pub decoy: DecoyProbeResult,
    pub modes: Vec<HandshakeModeResult>,
    pub compatibility: CompatibilityReport,
}

fn non_empty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

pub fn analyze_inbound_compatibility(
    protocol: Protocol,
    settings: &Value,
    stream: &Value,
) -> CompatibilityReport {
    let mut issues: Vec<CompatIssue> = Vec::new();

    let network = non_empty_str(stream.get("network")).unwrap_or_else(|| "tcp".to_string());
    let security = non_empty_str(stream.get("security")).unwrap_or_else(|| "none".to_string());

    let reality = stream.get("realitySettings");
    let has_mldsa65 = non_empty_str(stream.get("mldsa65Seed")).is_some()
        || non_empty_str(reality.and_then(|r| r.get("mldsa65Seed"))).is_some()
        || non_empty_str(reality.and_then(|r| r.get("mldsa65Verify"))).is_some();

    if security == "reality" && has_mldsa65 {
        issues.push(CompatIssue {
            code: "MLDSA65_SINGBOX_INCOMPAT".to_string(),
            severity: "error".to_string(),
            affected_apps: vec![
                "OpenWrt / tachyon-core".to_string(),
                "sing-box 1.12–1.14".to_string(),
                "Mihomo / Clash".to_string(),
            ],
            message: "mldsa65Seed enabled on Reality inbound: Xray 26 signs auth cert with ML-DSA-65, causing immediate EOF on sing-box / OpenWrt / Clash clients".to_string(),
            autofix_action: Some("remove_mldsa65".to_string()),
        });
    }

    if network == "xhttp" || network == "splithttp" {
        let xhttp = stream.get("xhttpSettings");
        let mode = non_empty_str(xhttp.and_then(|x| x.get("mode")))
            .unwrap_or_else(|| "auto".to_string());
        if mode == "stream-one" {
            issues.push(CompatIssue {
                code: "XHTTP_STREAM_ONE_STRICT".to_string(),
                severity: "warn".to_string(),
                affected_apps: vec![
                    "OpenWrt / tachyon-core".to_string(),
                    "sing-box".to_string(),
                    "Shadowrocket".to_string(),
                ],
                message: "XHTTP server mode is locked to 'stream-one': clients defaulting to 'packet-up' (sing-box / OpenWrt) will time out. Set server mode to 'auto'".to_string(),
                autofix_action: Some("set_xhttp_mode_auto".to_string()),
            });
        }

        let has_h2 = stream
            .get("alpn")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("h2")))
            || reality
                .and_then(|r| r.get("alpn"))
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("h2")));
        if !has_h2 {
            issues.push(CompatIssue {
                code: "XHTTP_MISSING_H2_ALPN".to_string(),
                severity: "warn".to_string(),
                affected_apps: vec![
                    "OpenWrt / tachyon-core".to_string(),
                    "sing-box".to_string(),
                    "Happ".to_string(),
                ],
                message: "XHTTP works best with explicit ALPN [\"h2\", \"http/1.1\"]; missing 'h2' can downgrade or stall packet-up streams".to_string(),
                autofix_action: Some("set_h2_alpn".to_string()),
            });
        }
    }

    if protocol == Protocol::Vless {
        let enc = non_empty_str(settings.get("decryption"))
            .or_else(|| non_empty_str(settings.get("vlessDecryption")))
            .or_else(|| non_empty_str(settings.get("encryption")));
        if let Some(ref e) = enc {
            if !e.eq_ignore_ascii_case("none") {
                issues.push(CompatIssue {
                    code: "VLESS_PQ_ENC_UNSUPPORTED".to_string(),
                    severity: "error".to_string(),
                    affected_apps: vec![
                        "OpenWrt / tachyon-core".to_string(),
                        "sing-box".to_string(),
                    ],
                    message: "VLESS Encryption (PQ/X25519) is Xray-26-only and skipped/unsupported in sing-box/OpenWrt subscriptions".to_string(),
                    autofix_action: None,
                });
            }
        }
    }

    let matrix = build_compat_matrix(protocol, &issues);
    CompatibilityReport { issues, matrix }
}

fn build_compat_matrix(protocol: Protocol, issues: &[CompatIssue]) -> Vec<AppCompatStatus> {
    let has_code = |code: &str| issues.iter().any(|i| i.code == code);
    let mldsa = has_code("MLDSA65_SINGBOX_INCOMPAT");
    let stream_one = has_code("XHTTP_STREAM_ONE_STRICT");
    let vless_pq = has_code("VLESS_PQ_ENC_UNSUPPORTED");

    let apps = [
        "OpenWrt / tachyon-core",
        "sing-box 1.12+",
        "Happ (iOS/Android/Desktop)",
        "v2rayN / Xray 26",
        "Mihomo / Clash Meta",
        "Hiddify",
    ];

    apps.iter()
        .map(|app| {
            let mut compatible = true;
            let mut note = None;
            if *app == "OpenWrt / tachyon-core" || *app == "sing-box 1.12+" {
                if matches!(protocol, Protocol::Mieru | Protocol::Tgweb) {
                    compatible = false;
                    note = Some(format!("{protocol:?} uses dedicated binary, not sing-box"));
                } else if vless_pq {
                    compatible = false;
                    note = Some("VLESS Encryption not supported in sing-box".to_string());
                } else if mldsa {
                    compatible = false;
                    note = Some("Blocked by mldsa65Seed (EOF during handshake)".to_string());
                } else if stream_one {
                    compatible = false;
                    note = Some("Server XHTTP mode='stream-one' conflicts with packet-up".to_string());
                }
            } else if *app == "Mihomo / Clash Meta" {
                if matches!(protocol, Protocol::Shadowtls | Protocol::Tgweb) {
                    compatible = false;
                    note = Some(format!("{protocol:?} unsupported in Clash YAML"));
                } else if mldsa {
                    compatible = false;
                    note = Some("mldsa65Seed unsupported by Mihomo".to_string());
                }
            } else if *app == "Happ (iOS/Android/Desktop)" || *app == "v2rayN / Xray 26" {
                if matches!(protocol, Protocol::Tgweb | Protocol::Naiveproxy) {
                    compatible = *app == "Happ (iOS/Android/Desktop)";
                    if !compatible {
                        note = Some(format!("{protocol:?} uses standalone link"));
                    }
                }
            }
            AppCompatStatus {
                app: (*app).to_string(),
                compatible,
                note,
            }
        })
        .collect()
}

fn free_local_port() -> AppResult<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| AppError::internal(format!("Failed to bind ephemeral port: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| AppError::internal(format!("Failed to read ephemeral addr: {e}")))?
        .port();
    drop(listener);
    Ok(port)
}

fn diagnose_xray_stderr(stderr: &str, err_msg: &str) -> Option<String> {
    let combined = format!("{stderr}\n{err_msg}").to_ascii_lowercase();
    if combined.contains("eof") || combined.contains("broken pipe") || combined.contains("reset by peer") {
        if combined.contains("mldsa") {
            return Some("ML-DSA-65 signature mismatch between client and server".to_string());
        }
        return Some("Immediate EOF during TLS/REALITY handshake: check mldsa65Seed, shortId, publicKey, or SNI/dest reachability".to_string());
    }
    if combined.contains("timed out") || combined.contains("timeout") {
        return Some("TCP/TLS handshake timed out: check firewall/ISP IP block, port, or XHTTP mode (stream-one vs auto)".to_string());
    }
    if combined.contains("bad record mac") || combined.contains("decryption failed") {
        return Some("Reality auth failed: verify publicKey/privateKey & shortId".to_string());
    }
    None
}

async fn probe_decoy_target(sni: &str, port: u16, node_addr: &str) -> DecoyProbeResult {
    let sni_clean = sni.trim();
    if sni_clean.is_empty() {
        return DecoyProbeResult {
            url: None,
            reachable: false,
            http_status: None,
            cert_cn: None,
            cert_valid: None,
            tls13: false,
            h2: false,
            rtt_ms: None,
            error: Some("No SNI configured".to_string()),
        };
    }

    let probe_target = format!("{sni_clean}:{port}");
    let sni_res = sni_probe::probe_reality_target(&probe_target, Some(sni_clean)).await;
    let url = if port == 443 {
        format!("https://{sni_clean}/")
    } else {
        format!("https://{sni_clean}:{port}/")
    };

    let mut http_status = None;
    let mut http_err = None;
    if let Ok(ip) = node_addr.parse::<std::net::IpAddr>() {
        if let Ok(client) = reqwest::Client::builder()
            .resolve(sni_clean, std::net::SocketAddr::new(ip, port))
            .timeout(Duration::from_secs(4))
            .build()
        {
            match client.head(&url).send().await {
                Ok(resp) => http_status = Some(resp.status().as_u16()),
                Err(e) => http_err = Some(e.to_string()),
            }
        }
    }

    match sni_res {
        Ok(sr) => DecoyProbeResult {
            url: Some(url),
            reachable: sr.reachable,
            http_status,
            cert_cn: sr.cert_san.first().cloned().or(sr.cert_subject).or(sr.cert_issuer),
            cert_valid: Some(sr.cert_valid_time),
            tls13: sr.tls13,
            h2: sr.h2,
            rtt_ms: Some(sr.latency_ms),
            error: if sr.issues.is_empty() {
                http_err
            } else {
                Some(sr.issues.join("; "))
            },
        },
        Err(e) => DecoyProbeResult {
            url: Some(url),
            reachable: false,
            http_status,
            cert_cn: None,
            cert_valid: None,
            tls13: false,
            h2: false,
            rtt_ms: None,
            error: Some(e.to_string()),
        },
    }
}

pub async fn run_e2e_handshake_test(
    state: &AppState,
    inbound_id: &str,
    requested_modes: Option<Vec<String>>,
) -> AppResult<E2eTestReport> {
    let row = sqlx::query(
        r#"SELECT i.id, i."nodeId" AS node_id, i.protocol, i.tag, i.port, i.settings, i.stream,
                  n.host AS node_address, n.name AS node_name
           FROM "Inbound" i
           JOIN "Node" n ON n.id = i."nodeId"
           WHERE i.id = $1"#,
    )
    .bind(inbound_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Inbound not found"))?;

    let db_proto: DbProtocol = row.try_get("protocol")?;
    let protocol = Protocol::from(db_proto);
    let tag: String = row.try_get("tag")?;
    let port: i32 = row.try_get("port")?;
    let settings: Value = row.try_get("settings")?;
    let stream: Value = row.try_get("stream")?;
    let node_address: String = row.try_get("node_address")?;

    let compatibility = analyze_inbound_compatibility(protocol, &settings, &stream);

    // Pick first active client assigned to this inbound directly or via InternalSquad
    let client_row = sqlx::query(
        r#"SELECT c.id, c.username, c.uuid, c.protocols
           FROM "Client" c
           WHERE c.banned = false
             AND (
               EXISTS (SELECT 1 FROM "ClientInbound" ci WHERE ci."inboundId" = $1 AND ci."clientId" = c.id AND ci.enable = true)
               OR EXISTS (
                 SELECT 1 FROM "ClientInternalSquad" cis
                 JOIN "InternalSquadInbound" isi ON isi."squadId" = cis."squadId"
                 WHERE isi."inboundId" = $1 AND cis."clientId" = c.id
               )
             )
           ORDER BY c."createdAt" ASC
           LIMIT 1"#,
    )
    .bind(inbound_id)
    .fetch_optional(&state.db)
    .await?;

    let (uuid, password, client_username) = if let Some(cr) = client_row {
        let cid: String = cr.try_get("id")?;
        let uname: String = cr.try_get("username")?;
        let cuuid: String = cr.try_get("uuid")?;
        let ss_method = settings.get("method").and_then(Value::as_str);
        let secret = if protocol.is_uuid_auth() {
            String::new()
        } else {
            get_protocol_secret_raw(state, &cid, protocol, ss_method)
                .await
                .unwrap_or_default()
        };
        (cuuid, secret, uname)
    } else {
        (uuid::Uuid::new_v4().to_string(), String::new(), "e2e-probe".to_string())
    };

    let ctx = EntryContext {
        node_host: node_address.clone(),
        port: u16::try_from(port).unwrap_or(443),
        client_uuid: uuid,
        client_id: client_username,
        secret: password,
    };
    let entry = build_entry(protocol, &tag, &settings, &stream, &ctx)
        .map_err(|e| AppError::bad_request(e.to_string()))?
        .ok_or_else(|| AppError::bad_request("Failed to build client entry for inbound"))?;

    let decoy_sni = entry
        .sni
        .as_deref()
        .unwrap_or("")
        .to_string();
    let decoy = probe_decoy_target(&decoy_sni, entry.port, &node_address).await;

    let xray_bin = "/usr/local/bin/xray";
    let xray_binary_available = tokio::fs::metadata(xray_bin).await.is_ok();
    let is_xray = matches!(
        protocol,
        Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks
    );

    let mut modes = Vec::new();
    if xray_binary_available && is_xray {
        let net = entry.network.as_deref().unwrap_or("tcp").to_ascii_lowercase();
        let test_list: Vec<String> = if let Some(req) = requested_modes.filter(|v| !v.is_empty()) {
            req
        } else if net == "xhttp" || net == "splithttp" {
            vec!["packet-up".to_string(), "stream-one".to_string()]
        } else {
            vec![net.clone()]
        };

        for mode in test_list {
            let mut test_entry = entry.clone();
            if net == "xhttp" || net == "splithttp" {
                test_entry.xhttp_mode = Some(mode.clone());
            }
            let socks_port = free_local_port()?;
            let outbounds = xray_outbounds_list(&[test_entry])
                .map_err(|e| AppError::bad_request(e.to_string()))?;
            let mut xray_cfg = json!({
                "log": { "loglevel": "warning" },
                "inbounds": [{
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": { "udp": true }
                }],
                "outbounds": outbounds
            });
            if let Some(obs) = xray_cfg.get_mut("outbounds").and_then(Value::as_array_mut) {
                if let Some(first) = obs.first_mut().and_then(Value::as_object_mut) {
                    first.insert("tag".to_string(), json!("proxy"));
                }
            }

            let tmpdir = tempfile::tempdir()
                .map_err(|e| AppError::internal(format!("Tempdir error: {e}")))?;
            let cfg_path = tmpdir.path().join("client.json");
            let cfg_bytes = serde_json::to_vec_pretty(&xray_cfg)
                .map_err(|e| AppError::internal(e.to_string()))?;
            tokio::fs::write(&cfg_path, &cfg_bytes)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?;

            let mut child = Command::new(xray_bin)
                .args(["run", "-c", &cfg_path.to_string_lossy()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| AppError::internal(format!("Failed to spawn xray: {e}")))?;

            let start = Instant::now();
            // Wait briefly for SOCKS5 port to bind
            let mut bound = false;
            for _ in 0..25 {
                if tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
                    .await
                    .is_ok()
                {
                    bound = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(60)).await;
            }

            let mut mode_ok = false;
            let mut exit_ip = None;
            let mut err_msg = None;

            if !bound {
                err_msg = Some("Temporary Xray client failed to bind local SOCKS port".to_string());
            } else if let Ok(proxy) = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
            {
                if let Ok(http) = reqwest::Client::builder()
                    .proxy(proxy)
                    .timeout(Duration::from_secs(6))
                    .build()
                {
                    match http.get("https://api.ipify.org").send().await {
                        Ok(resp) if resp.status().is_success() => {
                            let ip_txt = resp.text().await.unwrap_or_default().trim().to_string();
                            exit_ip = (!ip_txt.is_empty()).then_some(ip_txt);
                            mode_ok = true;
                        }
                        Ok(resp) => {
                            err_msg = Some(format!("Probe returned HTTP {}", resp.status()));
                        }
                        Err(e) => {
                            err_msg = Some(e.to_string());
                        }
                    }
                }
            }

            let rtt_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
            let _ = child.kill().await;
            let out = child.wait_with_output().await.ok();
            let stderr = out
                .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                .unwrap_or_default();
            let hint = if mode_ok {
                None
            } else {
                diagnose_xray_stderr(&stderr, err_msg.as_deref().unwrap_or(""))
            };
            if err_msg.is_none() && !mode_ok && !stderr.is_empty() {
                err_msg = Some(stderr.lines().last().unwrap_or("").to_string());
            }

            modes.push(HandshakeModeResult {
                mode,
                ok: mode_ok,
                rtt_ms,
                exit_ip,
                error: err_msg,
                hint,
            });
        }
    }

    Ok(E2eTestReport {
        inbound_id: inbound_id.to_string(),
        tag,
        protocol: protocol.as_str().to_string(),
        node_address,
        xray_binary_available,
        decoy,
        modes,
        compatibility,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_mldsa65_and_stream_one_incompatibilities() {
        let stream = json!({
            "network": "xhttp",
            "security": "reality",
            "realitySettings": {
                "mldsa65Seed": "some-seed"
            },
            "xhttpSettings": {
                "mode": "stream-one"
            }
        });
        let report = analyze_inbound_compatibility(Protocol::Vless, &json!({}), &stream);
        assert!(report.issues.iter().any(|i| i.code == "MLDSA65_SINGBOX_INCOMPAT"));
        assert!(report.issues.iter().any(|i| i.code == "XHTTP_STREAM_ONE_STRICT"));
        let openwrt = report
            .matrix
            .iter()
            .find(|m| m.app.contains("OpenWrt"))
            .unwrap();
        assert!(!openwrt.compatible);
    }

    #[test]
    fn compatible_xhttp_auto_has_no_errors() {
        let stream = json!({
            "network": "xhttp",
            "security": "reality",
            "alpn": ["h2", "http/1.1"],
            "realitySettings": {
                "publicKey": "abc",
                "shortId": "1234"
            },
            "xhttpSettings": {
                "mode": "auto",
                "path": "/xh"
            }
        });
        let report = analyze_inbound_compatibility(Protocol::Vless, &json!({}), &stream);
        assert!(report.issues.is_empty());
        assert!(report.matrix.iter().all(|m| m.compatible));
    }
}
