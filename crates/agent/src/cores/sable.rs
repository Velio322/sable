//! Built-in Sable Core (`Protocol::Sable`) server configuration and metrics helpers.

use crate::cores::{extract_protocol_users, safe_id, str_or_empty};
use mypanel_proto::{InboundConfig, Protocol, TrafficCounter};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const SABLE_METRICS_BASE_PORT: u16 = 19094;

pub fn sable_config_path(config_dir: &Path, inbound_id: &str) -> Result<PathBuf, String> {
    let id = safe_id(inbound_id)?;
    Ok(config_dir.join(format!("sable-{id}.json")))
}

pub fn generate_config(inbound: &InboundConfig, metrics_port: u16) -> Result<String, String> {
    if inbound.protocol != Protocol::Sable {
        return Err(format!("Protocol {} is not supported by sable-server", inbound.protocol));
    }
    let s = &inbound.settings;
    let private_key = str_or_empty(s, "privateKey");
    if private_key.is_empty() {
        return Err("Sable inbound requires settings.privateKey".into());
    }
    let mode = s
        .get("mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("short-tcp");
    let max_carrier_bytes = s
        .get("maxCarrierBytes")
        .and_then(Value::as_u64)
        .unwrap_or(10_500);
    let obfs = s
        .get("obfs")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("tls-fake");
    let decoy_sni = s
        .get("decoySni")
        .or_else(|| s.get("sni"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("www.google.com");
    let server_mss = s
        .get("serverMss")
        .and_then(Value::as_u64)
        .unwrap_or(128);
    let stall_timeout_ms = s
        .get("stallTimeoutMs")
        .and_then(Value::as_u64)
        .unwrap_or(2500);

    let users_raw = extract_protocol_users(&inbound.users, s, false)?;
    let users: Vec<Value> = users_raw
        .into_iter()
        .filter(|u| !u.password.trim().is_empty())
        .map(|u| {
            json!({
                "id": u.id,
                "username": u.username,
                "secret": u.password,
            })
        })
        .collect();

    let listen = if inbound.listen.trim().is_empty() {
        "0.0.0.0"
    } else {
        inbound.listen.trim()
    };

    let cfg = json!({
        "listen": listen,
        "port": inbound.port,
        "privateKey": private_key,
        "mode": mode,
        "maxCarrierBytes": max_carrier_bytes,
        "obfs": obfs,
        "decoySni": decoy_sni,
        "serverMss": server_mss,
        "metricsPort": metrics_port,
        "stallTimeoutMs": stall_timeout_ms,
        "users": users,
    });

    serde_json::to_string_pretty(&cfg).map_err(|e| format!("Failed to serialize sable config: {e}"))
}

pub fn parse_sable_metrics(raw: &str) -> HashMap<String, TrafficCounter> {
    let mut out = HashMap::new();
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return out;
    };
    let Some(users) = val.get("users").and_then(Value::as_object) else {
        return out;
    };
    for (uid, entry) in users {
        let up = entry.get("upload").and_then(Value::as_u64).unwrap_or(0);
        let down = entry.get("download").and_then(Value::as_u64).unwrap_or(0);
        if up > 0 || down > 0 {
            out.insert(
                uid.clone(),
                TrafficCounter {
                    upload: up,
                    download: down,
                    unmetered: false,
                },
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use mypanel_proto::NodeUser;

    #[test]
    fn generates_valid_sable_server_config_and_parses_metrics() {
        let (sk, _) = sable_core::crypto::generate_keypair();
        let ib = InboundConfig {
            id: "ib-sable".into(),
            protocol: Protocol::Sable,
            tag: "SABLE_HETZNER".into(),
            port: 443,
            listen: "0.0.0.0".into(),
            settings: json!({
                "privateKey": sk,
                "mode": "short-tcp",
                "maxCarrierBytes": 10500,
                "obfs": "tls-fake",
                "decoySni": "www.google.com",
                "serverMss": 128,
            }),
            stream: json!({}),
            routing: json!({}),
            sniffing: false,
            remark: None,
            enable: true,
            users: vec![NodeUser {
                id: "c1".into(),
                uuid: "uuid1".into(),
                email: "alice".into(),
                name: "alice".into(),
                username: "alice".into(),
                password: Some("secret123".into()),
                auth: None,
                level: 0,
                flow: None,
            }],
            port_shares: Vec::new(),
            hosts: Vec::new(),
        };
        let rendered = generate_config(&ib, 19094).unwrap();
        let parsed: sable_core::config::ServerConfig = serde_json::from_str(&rendered).unwrap();
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.users.len(), 1);
        assert_eq!(parsed.users[0].secret, "secret123");

        let m = parse_sable_metrics(r#"{"users":{"c1":{"upload":100,"download":500}}}"#);
        assert_eq!(m["c1"].upload, 100);
        assert_eq!(m["c1"].download, 500);
    }
}
