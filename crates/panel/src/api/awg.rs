use crate::api::common::{ok, valid_id, AppJson};
use crate::api::network_tools::generate_wireguard_keypair;
use crate::auth::crypto::{open_if_encrypted, seal_if_key};
use crate::auth::extract::AuthUser;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::routing::{delete, get};
use axum::{Json, Router};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashSet;

const AWG_AAD: &str = "awg:key";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/interfaces", get(list_interfaces).post(create_interface))
        .route("/interfaces/{id}", delete(delete_interface))
        .route("/interfaces/{id}/server-config", get(get_server_config))
        .route(
            "/interfaces/{id}/peers",
            get(list_peers).post(create_peer),
        )
        .route("/peers/{peer_id}/config", get(get_peer_config))
        .route("/peers/{peer_id}", delete(delete_peer))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInterfaceReq {
    node_id: String,
    name: Option<String>,
    listen_port: Option<i32>,
    subnet: Option<String>,
    dns: Option<String>,
    mtu: Option<i32>,
    jc: Option<i32>,
    jmin: Option<i32>,
    jmax: Option<i32>,
    s1: Option<i32>,
    s2: Option<i32>,
    endpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreatePeerReq {
    name: String,
    client_id: Option<String>,
    allowed_ips: Option<String>,
}

fn is_valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn generate_awg_magic_headers() -> (i64, i64, i64, i64) {
    use rand::Rng;
    let mut rng = rand::rngs::OsRng;
    let mut chosen = Vec::with_capacity(4);
    while chosen.len() < 4 {
        let cand = rng.gen_range(100_000_i64..=2_000_000_000_i64);
        if !chosen.contains(&cand) {
            chosen.push(cand);
        }
    }
    (chosen[0], chosen[1], chosen[2], chosen[3])
}

fn generate_preshared_key() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn parse_ipv4_prefix_24(subnet: &str) -> AppResult<[u8; 3]> {
    let trimmed = subnet.trim();
    let base = trimmed.split('/').next().unwrap_or(trimmed);
    let ip: std::net::Ipv4Addr = base
        .parse()
        .map_err(|_| AppError::validation("subnet", "Subnet must look like 10.66.66.0/24"))?;
    let octets = ip.octets();
    Ok([octets[0], octets[1], octets[2]])
}

/// Allocates the next free `.2..=.254` `/32` IPv4 host inside the interface subnet.
pub(crate) fn allocate_next_ip(subnet: &str, used_ips: &[String]) -> AppResult<String> {
    let prefix = parse_ipv4_prefix_24(subnet)?;
    let mut used_last_octet = HashSet::new();
    for raw in used_ips {
        let base = raw.split('/').next().unwrap_or(raw).trim();
        if let Ok(addr) = base.parse::<std::net::Ipv4Addr>() {
            let oct = addr.octets();
            if oct[0] == prefix[0] && oct[1] == prefix[1] && oct[2] == prefix[2] {
                used_last_octet.insert(oct[3]);
            }
        }
    }
    for host in 2..=254_u8 {
        if !used_last_octet.contains(&host) {
            return Ok(format!("{}.{}.{}.{}/32", prefix[0], prefix[1], prefix[2], host));
        }
    }
    Err(AppError::bad_request("Subnet /24 pool exhausted (max 253 peers)"))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_awg_client_config(
    peer_priv: &str,
    assigned_ip: &str,
    dns: &str,
    mtu: i32,
    jc: i32,
    jmin: i32,
    jmax: i32,
    s1: i32,
    s2: i32,
    h1: i64,
    h2: i64,
    h3: i64,
    h4: i64,
    server_pub: &str,
    preshared_key: &str,
    endpoint_host: &str,
    listen_port: i32,
    allowed_ips: &str,
) -> String {
    format!(
        "[Interface]\n\
         PrivateKey = {peer_priv}\n\
         Address = {assigned_ip}\n\
         DNS = {dns}\n\
         MTU = {mtu}\n\
         Jc = {jc}\n\
         Jmin = {jmin}\n\
         Jmax = {jmax}\n\
         S1 = {s1}\n\
         S2 = {s2}\n\
         H1 = {h1}\n\
         H2 = {h2}\n\
         H3 = {h3}\n\
         H4 = {h4}\n\n\
         [Peer]\n\
         PublicKey = {server_pub}\n\
         PresharedKey = {preshared_key}\n\
         Endpoint = {endpoint_host}:{listen_port}\n\
         AllowedIPs = {allowed_ips}\n\
         PersistentKeepalive = 25\n"
    )
}

async fn list_interfaces(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let rows = sqlx::query(
        r#"SELECT a.id, a."nodeId", n.name AS node_name, n.host AS node_host,
                  a.name, a."listenPort", a.subnet, a."serverIp", a."publicKey",
                  a.dns, a.mtu, a.jc, a.jmin, a.jmax, a.s1, a.s2, a.h1, a.h2, a.h3, a.h4,
                  a.endpoint, a.enabled, a."createdAt",
                  (SELECT COUNT(*) FROM "AwgPeer" p WHERE p."interfaceId" = a.id) AS peer_count
           FROM "AwgInterface" a
           JOIN "Node" n ON n.id = a."nodeId"
           ORDER BY n.name ASC, a.name ASC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let created: chrono::NaiveDateTime = r.try_get("createdAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "nodeId": r.try_get::<String, _>("nodeId")?,
            "nodeName": r.try_get::<String, _>("node_name")?,
            "nodeHost": r.try_get::<String, _>("node_host")?,
            "name": r.try_get::<String, _>("name")?,
            "listenPort": r.try_get::<i32, _>("listenPort")?,
            "subnet": r.try_get::<String, _>("subnet")?,
            "serverIp": r.try_get::<String, _>("serverIp")?,
            "publicKey": r.try_get::<String, _>("publicKey")?,
            "dns": r.try_get::<String, _>("dns")?,
            "mtu": r.try_get::<i32, _>("mtu")?,
            "jc": r.try_get::<i32, _>("jc")?,
            "jmin": r.try_get::<i32, _>("jmin")?,
            "jmax": r.try_get::<i32, _>("jmax")?,
            "s1": r.try_get::<i32, _>("s1")?,
            "s2": r.try_get::<i32, _>("s2")?,
            "h1": r.try_get::<i64, _>("h1")?,
            "h2": r.try_get::<i64, _>("h2")?,
            "h3": r.try_get::<i64, _>("h3")?,
            "h4": r.try_get::<i64, _>("h4")?,
            "endpoint": r.try_get::<Option<String>, _>("endpoint")?,
            "enabled": r.try_get::<bool, _>("enabled")?,
            "peerCount": r.try_get::<i64, _>("peer_count")?,
            "createdAt": crate::db::ts::format_iso(&created),
        }));
    }
    Ok(Json(out))
}

async fn create_interface(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<CreateInterfaceReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&body.node_id)?;
    let node_host: String = sqlx::query_scalar(r#"SELECT host FROM "Node" WHERE id = $1"#)
        .bind(&body.node_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::not_found("Node not found"))?;

    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("awg0")
        .to_string();
    if !is_valid_iface_name(&name) {
        return Err(AppError::validation(
            "name",
            "Interface name must be 1..=15 alphanumeric/hyphen/underscore chars",
        ));
    }

    let listen_port = body.listen_port.unwrap_or(51820).clamp(1024, 65535);
    let subnet_raw = body
        .subnet
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("10.66.66.0/24");
    let prefix = parse_ipv4_prefix_24(subnet_raw)?;
    let subnet = format!("{}.{}.{}.0/24", prefix[0], prefix[1], prefix[2]);
    let server_ip = format!("{}.{}.{}.1/24", prefix[0], prefix[1], prefix[2]);

    let dns = body
        .dns
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1.1.1.1, 8.8.8.8")
        .to_string();
    let mtu = body.mtu.unwrap_or(1420).clamp(1200, 1500);
    let jc = body.jc.unwrap_or(4).clamp(1, 128);
    let jmin = body.jmin.unwrap_or(40).clamp(8, 1280);
    let jmax = body.jmax.unwrap_or(70).max(jmin + 1).clamp(9, 1280);
    let s1 = body.s1.unwrap_or(30).clamp(15, 150);
    let mut s2 = body.s2.unwrap_or(45).clamp(15, 150);
    if s1 + 56 == s2 {
        s2 = if s2 < 149 { s2 + 1 } else { s2 - 1 };
    }
    let (h1, h2, h3, h4) = generate_awg_magic_headers();
    let (priv_plain, pub_key) = generate_wireguard_keypair();
    let sealed_priv = seal_if_key(state.encryption_key(), &priv_plain, AWG_AAD)?;

    let endpoint = body
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(Some(node_host));

    let id = crate::db::new_id();
    let now = crate::db::now();
    sqlx::query(
        r#"INSERT INTO "AwgInterface"
           (id, "nodeId", name, "listenPort", subnet, "serverIp", "publicKey", "privateKey",
            dns, mtu, jc, jmin, jmax, s1, s2, h1, h2, h3, h4, endpoint, enabled, "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, true, $21, $21)"#,
    )
    .bind(&id)
    .bind(&body.node_id)
    .bind(&name)
    .bind(listen_port)
    .bind(&subnet)
    .bind(&server_ip)
    .bind(&pub_key)
    .bind(&sealed_priv)
    .bind(&dns)
    .bind(mtu)
    .bind(jc)
    .bind(jmin)
    .bind(jmax)
    .bind(s1)
    .bind(s2)
    .bind(h1)
    .bind(h2)
    .bind(h3)
    .bind(h4)
    .bind(&endpoint)
    .bind(now)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "id": id,
        "nodeId": body.node_id,
        "name": name,
        "listenPort": listen_port,
        "subnet": subnet,
        "serverIp": server_ip,
        "publicKey": pub_key,
    })))
}

async fn delete_interface(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let res = sqlx::query(r#"DELETE FROM "AwgInterface" WHERE id = $1"#)
        .bind(&id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("AWG interface not found"));
    }
    Ok(ok())
}

async fn get_server_config(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let r = sqlx::query(
        r#"SELECT name, "listenPort", "serverIp", "privateKey", mtu, jc, jmin, jmax, s1, s2, h1, h2, h3, h4
           FROM "AwgInterface" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("AWG interface not found"))?;

    let name: String = r.try_get("name")?;
    let port: i32 = r.try_get("listenPort")?;
    let server_ip: String = r.try_get("serverIp")?;
    let sealed_priv: String = r.try_get("privateKey")?;
    let priv_key = open_if_encrypted(state.encryption_key(), &sealed_priv, AWG_AAD)?;

    let peers = sqlx::query(
        r#"SELECT name, "publicKey", "presharedKey", "assignedIp"
           FROM "AwgPeer" WHERE "interfaceId" = $1 AND enabled = true
           ORDER BY "createdAt" ASC"#,
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let mut cfg = format!(
        "[Interface]\n\
         PrivateKey = {priv_key}\n\
         Address = {server_ip}\n\
         ListenPort = {port}\n\
         MTU = {}\n\
         Jc = {}\n\
         Jmin = {}\n\
         Jmax = {}\n\
         S1 = {}\n\
         S2 = {}\n\
         H1 = {}\n\
         H2 = {}\n\
         H3 = {}\n\
         H4 = {}\n\
         PostUp = iptables -t nat -A POSTROUTING -o $(ip route show default | awk '{{print $5}}') -j MASQUERADE\n\
         PostDown = iptables -t nat -D POSTROUTING -o $(ip route show default | awk '{{print $5}}') -j MASQUERADE\n",
        r.try_get::<i32, _>("mtu")?,
        r.try_get::<i32, _>("jc")?,
        r.try_get::<i32, _>("jmin")?,
        r.try_get::<i32, _>("jmax")?,
        r.try_get::<i32, _>("s1")?,
        r.try_get::<i32, _>("s2")?,
        r.try_get::<i64, _>("h1")?,
        r.try_get::<i64, _>("h2")?,
        r.try_get::<i64, _>("h3")?,
        r.try_get::<i64, _>("h4")?,
    );

    for p in peers {
        let pname: String = p.try_get("name")?;
        let ppub: String = p.try_get("publicKey")?;
        let sealed_psk: String = p.try_get("presharedKey")?;
        let psk = open_if_encrypted(state.encryption_key(), &sealed_psk, AWG_AAD)?;
        let pip: String = p.try_get("assignedIp")?;
        cfg.push_str(&format!(
            "\n# {pname}\n[Peer]\nPublicKey = {ppub}\nPresharedKey = {psk}\nAllowedIPs = {pip}\n"
        ));
    }

    let install_script = format!(
        "mkdir -p /etc/amnezia/amneziawg && cat <<'EOF' > /etc/amnezia/amneziawg/{name}.conf\n{cfg}EOF\nchmod 600 /etc/amnezia/amneziawg/{name}.conf && awg-quick down {name} 2>/dev/null || true && awg-quick up {name}"
    );

    Ok(Json(json!({
        "interfaceName": name,
        "config": cfg,
        "installScript": install_script,
    })))
}

async fn list_peers(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    valid_id(&id)?;
    let rows = sqlx::query(
        r#"SELECT id, "interfaceId", "clientId", name, "publicKey", "assignedIp", "allowedIps", enabled, "createdAt"
           FROM "AwgPeer"
           WHERE "interfaceId" = $1
           ORDER BY "createdAt" ASC"#,
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let created: chrono::NaiveDateTime = r.try_get("createdAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "interfaceId": r.try_get::<String, _>("interfaceId")?,
            "clientId": r.try_get::<Option<String>, _>("clientId")?,
            "name": r.try_get::<String, _>("name")?,
            "publicKey": r.try_get::<String, _>("publicKey")?,
            "assignedIp": r.try_get::<String, _>("assignedIp")?,
            "allowedIps": r.try_get::<String, _>("allowedIps")?,
            "enabled": r.try_get::<bool, _>("enabled")?,
            "createdAt": crate::db::ts::format_iso(&created),
        }));
    }
    Ok(Json(out))
}

async fn create_peer(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    AppJson(body): AppJson<CreatePeerReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let peer_name = body.name.trim();
    if peer_name.is_empty() || peer_name.len() > 64 {
        return Err(AppError::validation("name", "Peer name must be 1..=64 chars"));
    }
    if let Some(ref cid) = body.client_id {
        if !cid.trim().is_empty() {
            valid_id(cid.trim())?;
        }
    }

    let subnet: String = sqlx::query_scalar(r#"SELECT subnet FROM "AwgInterface" WHERE id = $1"#)
        .bind(&id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::not_found("AWG interface not found"))?;

    let used_ips: Vec<String> =
        sqlx::query_scalar(r#"SELECT "assignedIp" FROM "AwgPeer" WHERE "interfaceId" = $1"#)
            .bind(&id)
            .fetch_all(&state.db)
            .await?;

    let assigned_ip = allocate_next_ip(&subnet, &used_ips)?;
    let (priv_plain, pub_key) = generate_wireguard_keypair();
    let psk_plain = generate_preshared_key();
    let sealed_priv = seal_if_key(state.encryption_key(), &priv_plain, AWG_AAD)?;
    let sealed_psk = seal_if_key(state.encryption_key(), &psk_plain, AWG_AAD)?;

    let allowed_ips = body
        .allowed_ips
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("0.0.0.0/0, ::/0")
        .to_string();

    let peer_id = crate::db::new_id();
    let now = crate::db::now();
    sqlx::query(
        r#"INSERT INTO "AwgPeer"
           (id, "interfaceId", "clientId", name, "publicKey", "privateKey", "presharedKey",
            "assignedIp", "allowedIps", enabled, "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true, $10, $10)"#,
    )
    .bind(&peer_id)
    .bind(&id)
    .bind(body.client_id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(peer_name)
    .bind(&pub_key)
    .bind(&sealed_priv)
    .bind(&sealed_psk)
    .bind(&assigned_ip)
    .bind(&allowed_ips)
    .bind(now)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "id": peer_id,
        "interfaceId": id,
        "name": peer_name,
        "publicKey": pub_key,
        "assignedIp": assigned_ip,
        "allowedIps": allowed_ips,
    })))
}

async fn get_peer_config(
    State(state): State<AppState>,
    user: AuthUser,
    Path(peer_id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&peer_id)?;
    let r = sqlx::query(
        r#"SELECT p.name AS peer_name, p."privateKey" AS peer_priv, p."presharedKey" AS peer_psk,
                  p."assignedIp" AS assigned_ip, p."allowedIps" AS allowed_ips,
                  a.name AS iface_name, a."listenPort" AS listen_port, a."publicKey" AS server_pub,
                  a.dns, a.mtu, a.jc, a.jmin, a.jmax, a.s1, a.s2, a.h1, a.h2, a.h3, a.h4,
                  COALESCE(NULLIF(a.endpoint, ''), n.host) AS endpoint_host
           FROM "AwgPeer" p
           JOIN "AwgInterface" a ON a.id = p."interfaceId"
           JOIN "Node" n ON n.id = a."nodeId"
           WHERE p.id = $1"#,
    )
    .bind(&peer_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("AWG peer not found"))?;

    let peer_priv = open_if_encrypted(
        state.encryption_key(),
        &r.try_get::<String, _>("peer_priv")?,
        AWG_AAD,
    )?;
    let peer_psk = open_if_encrypted(
        state.encryption_key(),
        &r.try_get::<String, _>("peer_psk")?,
        AWG_AAD,
    )?;
    let peer_name: String = r.try_get("peer_name")?;
    let assigned_ip: String = r.try_get("assigned_ip")?;
    let endpoint_host: String = r.try_get("endpoint_host")?;
    let listen_port: i32 = r.try_get("listen_port")?;

    let config = render_awg_client_config(
        &peer_priv,
        &assigned_ip,
        &r.try_get::<String, _>("dns")?,
        r.try_get::<i32, _>("mtu")?,
        r.try_get::<i32, _>("jc")?,
        r.try_get::<i32, _>("jmin")?,
        r.try_get::<i32, _>("jmax")?,
        r.try_get::<i32, _>("s1")?,
        r.try_get::<i32, _>("s2")?,
        r.try_get::<i64, _>("h1")?,
        r.try_get::<i64, _>("h2")?,
        r.try_get::<i64, _>("h3")?,
        r.try_get::<i64, _>("h4")?,
        &r.try_get::<String, _>("server_pub")?,
        &peer_psk,
        &endpoint_host,
        listen_port,
        &r.try_get::<String, _>("allowed_ips")?,
    );

    Ok(Json(json!({
        "filename": format!("{}-{}.conf", r.try_get::<String, _>("iface_name")?, peer_name),
        "config": config,
        "endpoint": format!("{endpoint_host}:{listen_port}"),
        "assignedIp": assigned_ip,
    })))
}

async fn delete_peer(
    State(state): State<AppState>,
    user: AuthUser,
    Path(peer_id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&peer_id)?;
    let res = sqlx::query(r#"DELETE FROM "AwgPeer" WHERE id = $1"#)
        .bind(&peer_id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("AWG peer not found"));
    }
    Ok(ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_next_ip_picks_first_free_host() {
        let used = vec!["10.66.66.2/32".to_string(), "10.66.66.3/32".to_string()];
        assert_eq!(
            allocate_next_ip("10.66.66.0/24", &used).unwrap(),
            "10.66.66.4/32"
        );
    }

    #[test]
    fn render_awg_client_config_contains_obfuscation_params() {
        let conf = render_awg_client_config(
            "PRIV",
            "10.66.66.2/32",
            "1.1.1.1",
            1420,
            4,
            40,
            70,
            30,
            45,
            100001,
            200002,
            300003,
            400004,
            "PUB",
            "PSK",
            "vpn.example.com",
            51820,
            "0.0.0.0/0, ::/0",
        );
        assert!(conf.contains("Jc = 4"));
        assert!(conf.contains("H1 = 100001"));
        assert!(conf.contains("H4 = 400004"));
        assert!(conf.contains("PresharedKey = PSK"));
        assert!(conf.contains("Endpoint = vpn.example.com:51820"));
    }
}
