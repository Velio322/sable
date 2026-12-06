use crate::api::common::{ok, valid_id, AppJson};
use crate::auth::extract::AuthUser;
use crate::db::enums::{DbProtocol, Protocol};
use crate::error::{AppError, AppResult};
use crate::services::{outbox, sni_probe};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::Row;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/cascades", get(list_cascades).post(create_cascade))
        .route(
            "/cascades/{id}",
            put(update_cascade).delete(delete_cascade),
        )
        .route("/warp/generate-keys", post(warp_generate_keys))
        .route("/warp/{node_id}", get(get_warp).post(save_warp))
        .route("/acme", get(list_acme).post(create_acme))
        .route("/acme/{id}", delete(delete_acme))
        .route("/acme/{id}/verify", post(verify_acme))
}

/// Generates a Curve25519 keypair (`(private_base64, public_base64)`) using OS CSPRNG.
pub(crate) fn generate_wireguard_keypair() -> (String, String) {
    use rand::RngCore;
    let mut secret_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let secret = x25519_dalek::StaticSecret::from(secret_bytes);
    let public = x25519_dalek::PublicKey::from(&secret);
    (
        base64::engine::general_purpose::STANDARD.encode(secret.to_bytes()),
        base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
    )
}

fn derive_reality_public_key(priv_b64: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(priv_b64.trim())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(priv_b64.trim()))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(priv_b64.trim()))
        .ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    let secret = x25519_dalek::StaticSecret::from(arr);
    let public = x25519_dalek::PublicKey::from(&secret);
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.as_bytes()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CascadeReq {
    name: Option<String>,
    bridge_node_id: Option<String>,
    exit_inbound_id: Option<String>,
    outbound_tag: Option<String>,
    bridge_inbound_tags: Option<Vec<String>>,
    domains: Option<Vec<String>>,
    enabled: Option<bool>,
}

fn sanitize_tag(raw: &str, fallback_id: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        format!("cascade-{}", &fallback_id[..8.min(fallback_id.len())])
    } else if trimmed.starts_with("cascade-") {
        trimmed.to_string()
    } else {
        format!("cascade-{trimmed}")
    }
}

fn build_cascade_outbound(
    outbound_tag: &str,
    exit_host: &str,
    exit_port: i32,
    proto: Protocol,
    exit_settings: &Value,
    exit_stream: &Value,
    client_uuid: &str,
) -> AppResult<Value> {
    let network = exit_stream
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    let security = exit_stream
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none");

    let mut stream_out = Map::new();
    stream_out.insert("network".into(), json!(network));
    stream_out.insert("security".into(), json!(security));

    if security.eq_ignore_ascii_case("reality") {
        let rs = exit_stream
            .get("realitySettings")
            .and_then(Value::as_object);
        let sni = rs
            .and_then(|m| m.get("serverNames"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .unwrap_or("www.microsoft.com");
        let short_id = rs
            .and_then(|m| m.get("shortIds"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .unwrap_or("");
        let pub_key = rs
            .and_then(|m| m.get("publicKey"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| {
                rs.and_then(|m| m.get("privateKey"))
                    .and_then(Value::as_str)
                    .and_then(derive_reality_public_key)
            })
            .unwrap_or_default();
        stream_out.insert(
            "realitySettings".into(),
            json!({
                "show": false,
                "fingerprint": "chrome",
                "serverName": sni,
                "publicKey": pub_key,
                "shortId": short_id,
                "spiderX": "/"
            }),
        );
    } else if security.eq_ignore_ascii_case("tls") {
        let sni = exit_stream
            .pointer("/tlsSettings/serverName")
            .and_then(Value::as_str)
            .unwrap_or(exit_host);
        stream_out.insert(
            "tlsSettings".into(),
            json!({
                "serverName": sni,
                "allowInsecure": false
            }),
        );
    }

    for k in ["wsSettings", "xhttpSettings", "grpcSettings", "httpupgradeSettings"] {
        if let Some(sub) = exit_stream.get(k).filter(|v| v.is_object()) {
            stream_out.insert(k.into(), sub.clone());
        }
    }

    let flow = exit_settings
        .get("flow")
        .and_then(Value::as_str)
        .or_else(|| exit_stream.get("flow").and_then(Value::as_str))
        .unwrap_or("");

    let outbound = match proto {
        Protocol::Vless => {
            let mut user_obj = Map::new();
            user_obj.insert("id".into(), json!(client_uuid));
            user_obj.insert("encryption".into(), json!("none"));
            if !flow.is_empty() {
                user_obj.insert("flow".into(), json!(flow));
            }
            json!({
                "tag": outbound_tag,
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": exit_host,
                        "port": exit_port,
                        "users": [Value::Object(user_obj)]
                    }]
                },
                "streamSettings": Value::Object(stream_out)
            })
        }
        Protocol::Trojan => json!({
            "tag": outbound_tag,
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": exit_host,
                    "port": exit_port,
                    "password": client_uuid
                }]
            },
            "streamSettings": Value::Object(stream_out)
        }),
        Protocol::Vmess => json!({
            "tag": outbound_tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": exit_host,
                    "port": exit_port,
                    "users": [{
                        "id": client_uuid,
                        "alterId": 0,
                        "security": "auto"
                    }]
                }]
            },
            "streamSettings": Value::Object(stream_out)
        }),
        Protocol::Shadowsocks => {
            let method = exit_settings
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("aes-256-gcm");
            json!({
                "tag": outbound_tag,
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": exit_host,
                        "port": exit_port,
                        "method": method,
                        "password": client_uuid
                    }]
                },
                "streamSettings": Value::Object(stream_out)
            })
        }
        _ => {
            return Err(AppError::validation(
                "exitInboundId",
                format!(
                    "Exit inbound protocol '{}' cannot be used as Xray cascade target (use VLESS, TROJAN, VMESS, or SHADOWSOCKS)",
                    proto.as_str()
                ),
            ));
        }
    };

    Ok(outbound)
}

async fn sync_bridge_xray_profile(db: &sqlx::PgPool, bridge_node_id: &str) -> AppResult<()> {
    let row = sqlx::query(r#"SELECT "xrayProfile" FROM "Node" WHERE id = $1"#)
        .bind(bridge_node_id)
        .fetch_optional(db)
        .await?;
    let Some(node_row) = row else {
        return Ok(());
    };
    let mut profile: Map<String, Value> = node_row
        .try_get::<Option<Value>, _>("xrayProfile")
        .ok()
        .flatten()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    let links = sqlx::query(
        r#"SELECT c."outboundTag", c."bridgeInboundTags", c.domains, c."clientUuid",
                  i.protocol, i.port, i.settings, i.stream, n.host
           FROM "CascadeLink" c
           JOIN "Inbound" i ON i.id = c."exitInboundId"
           JOIN "Node" n ON n.id = c."exitNodeId"
           WHERE c."bridgeNodeId" = $1 AND c.enabled = true AND i.enable = true"#,
    )
    .bind(bridge_node_id)
    .fetch_all(db)
    .await?;

    let mut outbounds: Vec<Value> = profile
        .get("outbounds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|o| {
            !o.get("tag")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("cascade-"))
        })
        .collect();

    let mut rules: Vec<Value> = profile
        .get("routing")
        .and_then(|r| r.get("rules"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            !r.get("outboundTag")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("cascade-"))
        })
        .collect();

    for l in links {
        let db_proto: DbProtocol = l.try_get("protocol")?;
        let proto: Protocol = db_proto.into();
        let otag: String = l.try_get("outboundTag")?;
        let host: String = l.try_get("host")?;
        let port: i32 = l.try_get("port")?;
        let settings: Value = l.try_get("settings")?;
        let stream: Value = l.try_get("stream")?;
        let cuuid: String = l.try_get("clientUuid")?;
        let ib_tags: Vec<String> = l.try_get("bridgeInboundTags").unwrap_or_default();
        let domains: Vec<String> = l.try_get("domains").unwrap_or_default();

        if let Ok(ob) = build_cascade_outbound(&otag, &host, port, proto, &settings, &stream, &cuuid) {
            outbounds.push(ob);
            let mut rule = Map::new();
            rule.insert("type".into(), json!("field"));
            rule.insert("outboundTag".into(), json!(otag));
            if !ib_tags.is_empty() {
                rule.insert("inboundTag".into(), json!(ib_tags));
            }
            if !domains.is_empty() {
                rule.insert("domain".into(), json!(domains));
            }
            if ib_tags.is_empty() && domains.is_empty() {
                rule.insert("network".into(), json!("tcp,udp"));
            }
            rules.insert(0, Value::Object(rule));
        }
    }

    if outbounds.is_empty() {
        profile.remove("outbounds");
    } else {
        profile.insert("outbounds".into(), Value::Array(outbounds));
    }

    let mut routing_obj = profile
        .get("routing")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if rules.is_empty() {
        routing_obj.remove("rules");
    } else {
        routing_obj.insert("rules".into(), Value::Array(rules));
    }
    if routing_obj.is_empty() {
        profile.remove("routing");
    } else {
        if !routing_obj.contains_key("domainStrategy") {
            routing_obj.insert("domainStrategy".into(), json!("IPIfNonMatch"));
        }
        profile.insert("routing".into(), Value::Object(routing_obj));
    }

    let val = if profile.is_empty() {
        Value::Null
    } else {
        Value::Object(profile)
    };
    sqlx::query(r#"UPDATE "Node" SET "xrayProfile" = $2, "updatedAt" = $3 WHERE id = $1"#)
        .bind(bridge_node_id)
        .bind(val)
        .bind(crate::db::now())
        .execute(db)
        .await?;
    Ok(())
}

async fn list_cascades(State(state): State<AppState>, user: AuthUser) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let rows = sqlx::query(
        r#"SELECT c.id, c.name, c."bridgeNodeId", c."exitNodeId", c."exitInboundId",
                  c."outboundTag", COALESCE(c."bridgeInboundTags", ARRAY[]::TEXT[]) AS bridge_tags,
                  COALESCE(c.domains, ARRAY[]::TEXT[]) AS domains, c.enabled,
                  c."createdAt", c."updatedAt",
                  bn.name AS bridge_name, en.name AS exit_name,
                  i.tag AS exit_tag, i.protocol::text AS exit_proto, i.port AS exit_port
           FROM "CascadeLink" c
           JOIN "Node" bn ON bn.id = c."bridgeNodeId"
           JOIN "Node" en ON en.id = c."exitNodeId"
           JOIN "Inbound" i ON i.id = c."exitInboundId"
           ORDER BY c."createdAt" DESC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let created: chrono::NaiveDateTime = r.try_get("createdAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "name": r.try_get::<String, _>("name")?,
            "bridgeNodeId": r.try_get::<String, _>("bridgeNodeId")?,
            "bridgeNodeName": r.try_get::<String, _>("bridge_name")?,
            "exitNodeId": r.try_get::<String, _>("exitNodeId")?,
            "exitNodeName": r.try_get::<String, _>("exit_name")?,
            "exitInboundId": r.try_get::<String, _>("exitInboundId")?,
            "exitInboundTag": r.try_get::<String, _>("exit_tag")?,
            "exitProtocol": r.try_get::<String, _>("exit_proto")?,
            "exitPort": r.try_get::<i32, _>("exit_port")?,
            "outboundTag": r.try_get::<String, _>("outboundTag")?,
            "bridgeInboundTags": r.try_get::<Vec<String>, _>("bridge_tags")?,
            "domains": r.try_get::<Vec<String>, _>("domains")?,
            "enabled": r.try_get::<bool, _>("enabled")?,
            "createdAt": crate::db::ts::format_iso(&created),
        }));
    }
    Ok(Json(out))
}

async fn create_cascade(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<CascadeReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 100)
        .ok_or_else(|| AppError::validation("name", "Cascade name is required"))?
        .to_string();
    let bridge_id = body
        .bridge_node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("bridgeNodeId", "bridgeNodeId is required"))?
        .to_string();
    valid_id(&bridge_id)?;
    let exit_inbound_id = body
        .exit_inbound_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("exitInboundId", "exitInboundId is required"))?
        .to_string();
    valid_id(&exit_inbound_id)?;

    let ib = sqlx::query(
        r#"SELECT i."nodeId" AS exit_node_id, i.protocol, i.port, i.settings, i.stream, n.host
           FROM "Inbound" i
           JOIN "Node" n ON n.id = i."nodeId"
           WHERE i.id = $1"#,
    )
    .bind(&exit_inbound_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Exit inbound not found"))?;

    let exit_node_id: String = ib.try_get("exit_node_id")?;
    if exit_node_id == bridge_id {
        return Err(AppError::validation(
            "exitInboundId",
            "Bridge node and Exit node must be different",
        ));
    }
    let db_proto: DbProtocol = ib.try_get("protocol")?;
    let proto: Protocol = db_proto.into();
    let exit_host: String = ib.try_get("host")?;
    let exit_port: i32 = ib.try_get("port")?;
    let exit_settings: Value = ib.try_get("settings")?;
    let exit_stream: Value = ib.try_get("stream")?;

    let id = crate::db::new_id();
    let client_uuid = crate::db::new_id();
    let outbound_tag = sanitize_tag(body.outbound_tag.as_deref().unwrap_or(&name), &id);
    // Validate outbound generation upfront
    let _ = build_cascade_outbound(
        &outbound_tag,
        &exit_host,
        exit_port,
        proto,
        &exit_settings,
        &exit_stream,
        &client_uuid,
    )?;

    let bridge_tags: Vec<String> = body
        .bridge_inbound_tags
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let domains: Vec<String> = body
        .domains
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let enabled = body.enabled.unwrap_or(true);
    let now = crate::db::now();

    sqlx::query(
        r#"INSERT INTO "CascadeLink"
           (id, name, "bridgeNodeId", "exitNodeId", "exitInboundId", "outboundTag",
            "bridgeInboundTags", domains, "clientUuid", enabled, "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(&bridge_id)
    .bind(&exit_node_id)
    .bind(&exit_inbound_id)
    .bind(&outbound_tag)
    .bind(&bridge_tags)
    .bind(&domains)
    .bind(&client_uuid)
    .bind(enabled)
    .bind(now)
    .execute(&state.db)
    .await?;

    sync_bridge_xray_profile(&state.db, &bridge_id).await?;
    state.invalidate_derived();
    outbox::spawn_push_config_many(&state, vec![bridge_id, exit_node_id]);

    Ok(Json(json!({
        "id": id,
        "name": name,
        "outboundTag": outbound_tag,
        "enabled": enabled
    })))
}

async fn update_cascade(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    AppJson(body): AppJson<CascadeReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let ex = sqlx::query(
        r#"SELECT name, "bridgeNodeId", "exitNodeId", "bridgeInboundTags", domains, enabled
           FROM "CascadeLink" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Cascade link not found"))?;

    let bridge_id: String = ex.try_get("bridgeNodeId")?;
    let exit_id: String = ex.try_get("exitNodeId")?;
    let name: String = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| ex.try_get("name").unwrap_or_default());
    let enabled = body.enabled.unwrap_or_else(|| ex.try_get("enabled").unwrap_or(true));
    let bridge_tags: Vec<String> = body
        .bridge_inbound_tags
        .map(|v| v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_else(|| ex.try_get("bridgeInboundTags").unwrap_or_default());
    let domains: Vec<String> = body
        .domains
        .map(|v| v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_else(|| ex.try_get("domains").unwrap_or_default());

    sqlx::query(
        r#"UPDATE "CascadeLink"
           SET name = $2, "bridgeInboundTags" = $3, domains = $4, enabled = $5, "updatedAt" = $6
           WHERE id = $1"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(&bridge_tags)
    .bind(&domains)
    .bind(enabled)
    .bind(crate::db::now())
    .execute(&state.db)
    .await?;

    sync_bridge_xray_profile(&state.db, &bridge_id).await?;
    state.invalidate_derived();
    outbox::spawn_push_config_many(&state, vec![bridge_id, exit_id]);
    Ok(ok())
}

async fn delete_cascade(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let row = sqlx::query(
        r#"DELETE FROM "CascadeLink" WHERE id = $1 RETURNING "bridgeNodeId", "exitNodeId""#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Cascade link not found"))?;
    let bridge_id: String = row.try_get("bridgeNodeId")?;
    let exit_id: String = row.try_get("exitNodeId")?;

    sync_bridge_xray_profile(&state.db, &bridge_id).await?;
    state.invalidate_derived();
    outbox::spawn_push_config_many(&state, vec![bridge_id, exit_id]);
    Ok(ok())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveWarpReq {
    enabled: bool,
    private_key: Option<String>,
    peer_public_key: Option<String>,
    endpoint: Option<String>,
    local_addresses: Option<Vec<String>>,
    reserved: Option<Vec<u8>>,
    mtu: Option<i32>,
    domains: Option<Vec<String>>,
    route_all: Option<bool>,
    generate_keys: Option<bool>,
}

const CLOUDFLARE_WARP_PUBKEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const CLOUDFLARE_WARP_ENDPOINT: &str = "engage.cloudflareclient.com:2408";

fn build_warp_outbound(
    private_key: &str,
    peer_public_key: &str,
    endpoint: &str,
    local_addresses: &[String],
    reserved: &[u8],
    mtu: i32,
) -> Value {
    json!({
        "tag": "warp",
        "protocol": "wireguard",
        "settings": {
            "secretKey": private_key,
            "address": local_addresses,
            "peers": [{
                "publicKey": peer_public_key,
                "endpoint": endpoint,
                "allowedIPs": ["0.0.0.0/0", "::/0"],
                "keepAlive": 25
            }],
            "reserved": reserved,
            "mtu": mtu,
            "workers": 2
        }
    })
}

async fn warp_generate_keys(user: AuthUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let (priv_k, pub_k) = generate_wireguard_keypair();
    Ok(Json(json!({
        "privateKey": priv_k,
        "publicKey": pub_k,
        "peerPublicKey": CLOUDFLARE_WARP_PUBKEY,
        "endpoint": CLOUDFLARE_WARP_ENDPOINT,
        "localAddresses": ["172.16.0.2/32", "2606:4700:110:8a36:df92:102a:9602:fa18/128"],
        "reserved": [0, 0, 0],
        "mtu": 1280
    })))
}

async fn get_warp(
    State(state): State<AppState>,
    user: AuthUser,
    Path(node_id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&node_id)?;
    let prof_opt: Option<Value> =
        sqlx::query_scalar(r#"SELECT "xrayProfile" FROM "Node" WHERE id = $1"#)
            .bind(&node_id)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| AppError::not_found("Node not found"))?;

    let prof = prof_opt.as_ref().and_then(Value::as_object);
    let warp_ob = prof
        .and_then(|m| m.get("outbounds"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find(|o| o.get("tag").and_then(Value::as_str) == Some("warp")));

    let warp_rule = prof
        .and_then(|m| m.get("routing"))
        .and_then(|r| r.get("rules"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get("outboundTag").and_then(Value::as_str) == Some("warp"))
        });

    let domains: Vec<String> = warp_rule
        .and_then(|r| r.get("domain"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let route_all = domains.is_empty() && warp_rule.is_some();

    if let Some(ob) = warp_ob {
        let s = ob.get("settings");
        Ok(Json(json!({
            "nodeId": node_id,
            "enabled": true,
            "hasPrivateKey": s.and_then(|v| v.get("secretKey")).and_then(Value::as_str).is_some_and(|k| !k.is_empty()),
            "peerPublicKey": s.and_then(|v| v.pointer("/peers/0/publicKey")).and_then(Value::as_str).unwrap_or(CLOUDFLARE_WARP_PUBKEY),
            "endpoint": s.and_then(|v| v.pointer("/peers/0/endpoint")).and_then(Value::as_str).unwrap_or(CLOUDFLARE_WARP_ENDPOINT),
            "localAddresses": s.and_then(|v| v.get("address")).cloned().unwrap_or_else(|| json!(["172.16.0.2/32"])),
            "reserved": s.and_then(|v| v.get("reserved")).cloned().unwrap_or_else(|| json!([0, 0, 0])),
            "mtu": s.and_then(|v| v.get("mtu")).and_then(Value::as_i64).unwrap_or(1280),
            "domains": domains,
            "routeAll": route_all,
        })))
    } else {
        Ok(Json(json!({
            "nodeId": node_id,
            "enabled": false,
            "hasPrivateKey": false,
            "peerPublicKey": CLOUDFLARE_WARP_PUBKEY,
            "endpoint": CLOUDFLARE_WARP_ENDPOINT,
            "localAddresses": ["172.16.0.2/32", "2606:4700:110:8a36:df92:102a:9602:fa18/128"],
            "reserved": [0, 0, 0],
            "mtu": 1280,
            "domains": ["geosite:openai"],
            "routeAll": false,
        })))
    }
}

async fn save_warp(
    State(state): State<AppState>,
    user: AuthUser,
    Path(node_id): Path<String>,
    AppJson(body): AppJson<SaveWarpReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&node_id)?;
    let prof_opt: Option<Value> =
        sqlx::query_scalar(r#"SELECT "xrayProfile" FROM "Node" WHERE id = $1"#)
            .bind(&node_id)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| AppError::not_found("Node not found"))?;

    let mut profile: Map<String, Value> = prof_opt
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    let prev_secret = profile
        .get("outbounds")
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find(|o| o.get("tag").and_then(Value::as_str) == Some("warp")))
        .and_then(|o| o.pointer("/settings/secretKey"))
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let mut outbounds: Vec<Value> = profile
        .get("outbounds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|o| o.get("tag").and_then(Value::as_str) != Some("warp"))
        .collect();

    let mut rules: Vec<Value> = profile
        .get("routing")
        .and_then(|r| r.get("rules"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.get("outboundTag").and_then(Value::as_str) != Some("warp"))
        .collect();

    let mut generated_pub: Option<String> = None;
    if body.enabled {
        let priv_key = if body.generate_keys == Some(true) {
            let (pk, pubk) = generate_wireguard_keypair();
            generated_pub = Some(pubk);
            pk
        } else if let Some(raw_pk) = body.private_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            raw_pk.to_string()
        } else if let Some(prev) = prev_secret {
            prev
        } else {
            let (pk, pubk) = generate_wireguard_keypair();
            generated_pub = Some(pubk);
            pk
        };
        let peer_pub = body
            .peer_public_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(CLOUDFLARE_WARP_PUBKEY);
        let endpoint = body
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(CLOUDFLARE_WARP_ENDPOINT);
        let addrs: Vec<String> = body
            .local_addresses
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["172.16.0.2/32".to_string()]);
        let reserved: Vec<u8> = body
            .reserved
            .filter(|v| v.len() == 3)
            .unwrap_or_else(|| vec![0, 0, 0]);
        let mtu = body.mtu.unwrap_or(1280).clamp(576, 1500);
        outbounds.push(build_warp_outbound(
            &priv_key, peer_pub, endpoint, &addrs, &reserved, mtu,
        ));

        let domains: Vec<String> = body
            .domains
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if body.route_all == Some(true) || !domains.is_empty() {
            let mut rule = Map::new();
            rule.insert("type".into(), json!("field"));
            rule.insert("outboundTag".into(), json!("warp"));
            if !domains.is_empty() {
                rule.insert("domain".into(), json!(domains));
            } else {
                rule.insert("network".into(), json!("tcp,udp"));
            }
            rules.insert(0, Value::Object(rule));
        }
    }

    if outbounds.is_empty() {
        profile.remove("outbounds");
    } else {
        profile.insert("outbounds".into(), Value::Array(outbounds));
    }

    let mut routing_obj = profile
        .get("routing")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if rules.is_empty() {
        routing_obj.remove("rules");
    } else {
        routing_obj.insert("rules".into(), Value::Array(rules));
    }
    if routing_obj.is_empty() {
        profile.remove("routing");
    } else {
        if !routing_obj.contains_key("domainStrategy") {
            routing_obj.insert("domainStrategy".into(), json!("IPIfNonMatch"));
        }
        profile.insert("routing".into(), Value::Object(routing_obj));
    }

    let val = if profile.is_empty() {
        Value::Null
    } else {
        Value::Object(profile)
    };
    sqlx::query(r#"UPDATE "Node" SET "xrayProfile" = $2, "updatedAt" = $3 WHERE id = $1"#)
        .bind(&node_id)
        .bind(val)
        .bind(crate::db::now())
        .execute(&state.db)
        .await?;

    state.invalidate_derived();
    outbox::spawn_push_config_many(&state, vec![node_id]);

    Ok(Json(json!({
        "ok": true,
        "enabled": body.enabled,
        "publicKey": generated_pub,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateAcmeReq {
    node_id: String,
    domain: String,
    email: String,
    provider: Option<String>,
    challenge_type: Option<String>,
    auto_renew: Option<bool>,
}

fn is_safe_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.contains('.')
        && !d.starts_with('-')
        && !d.starts_with('.')
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn acme_install_command(domain: &str, email: &str, provider: &str, challenge: &str) -> String {
    let server = if provider == "zerossl" {
        "zerossl"
    } else {
        "letsencrypt"
    };
    let flag = if challenge == "tls-alpn-01" {
        "--alpn"
    } else {
        "--standalone"
    };
    format!(
        "curl https://get.acme.sh | sh -s email={email} && mkdir -p /etc/sable/certs/{domain} && ~/.acme.sh/acme.sh --issue -d {domain} {flag} --server {server} && ~/.acme.sh/acme.sh --install-cert -d {domain} --fullchain-file /etc/sable/certs/{domain}/fullchain.pem --key-file /etc/sable/certs/{domain}/privkey.pem --reloadcmd \"systemctl reload mypanel3-agent || true\""
    )
}

async fn list_acme(State(state): State<AppState>, user: AuthUser) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let rows = sqlx::query(
        r#"SELECT a.id, a."nodeId", n.name AS node_name, a.domain, a.email, a.provider,
                  a."challengeType", a."certPath", a."keyPath", a.status,
                  a."lastIssuedAt", a."expiresAt", a."lastError", a."autoRenew", a."createdAt"
           FROM "NodeAcmeCert" a
           JOIN "Node" n ON n.id = a."nodeId"
           ORDER BY a."createdAt" DESC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let domain: String = r.try_get("domain")?;
        let email: String = r.try_get("email")?;
        let provider: String = r.try_get("provider")?;
        let challenge: String = r.try_get("challengeType")?;
        let last_issued: Option<chrono::NaiveDateTime> = r.try_get("lastIssuedAt")?;
        let expires: Option<chrono::NaiveDateTime> = r.try_get("expiresAt")?;
        let created: chrono::NaiveDateTime = r.try_get("createdAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "nodeId": r.try_get::<String, _>("nodeId")?,
            "nodeName": r.try_get::<String, _>("node_name")?,
            "domain": domain,
            "email": email,
            "provider": provider,
            "challengeType": challenge,
            "certPath": r.try_get::<String, _>("certPath")?,
            "keyPath": r.try_get::<String, _>("keyPath")?,
            "status": r.try_get::<String, _>("status")?,
            "lastIssuedAt": last_issued.map(|d| crate::db::ts::format_iso(&d)),
            "expiresAt": expires.map(|d| crate::db::ts::format_iso(&d)),
            "lastError": r.try_get::<Option<String>, _>("lastError")?,
            "autoRenew": r.try_get::<bool, _>("autoRenew")?,
            "installCommand": acme_install_command(&domain, &email, &provider, &challenge),
            "createdAt": crate::db::ts::format_iso(&created),
        }));
    }
    Ok(Json(out))
}

async fn create_acme(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<CreateAcmeReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&body.node_id)?;
    let domain = body.domain.trim().to_ascii_lowercase();
    if !is_safe_domain(&domain) {
        return Err(AppError::validation("domain", "Invalid domain name"));
    }
    let email = body.email.trim().to_string();
    if !email.contains('@') || email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::validation("email", "Valid email is required"));
    }
    let provider = match body.provider.as_deref().unwrap_or("letsencrypt") {
        "zerossl" => "zerossl",
        _ => "letsencrypt",
    };
    let challenge = match body.challenge_type.as_deref().unwrap_or("http-01") {
        "tls-alpn-01" => "tls-alpn-01",
        _ => "http-01",
    };
    let cert_path = format!("/etc/sable/certs/{domain}/fullchain.pem");
    let key_path = format!("/etc/sable/certs/{domain}/privkey.pem");
    let id = crate::db::new_id();
    let now = crate::db::now();

    sqlx::query(
        r#"INSERT INTO "NodeAcmeCert"
           (id, "nodeId", domain, email, provider, "challengeType", "certPath", "keyPath",
            status, "autoRenew", "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'PENDING', $9, $10, $10)"#,
    )
    .bind(&id)
    .bind(&body.node_id)
    .bind(&domain)
    .bind(&email)
    .bind(provider)
    .bind(challenge)
    .bind(&cert_path)
    .bind(&key_path)
    .bind(body.auto_renew.unwrap_or(true))
    .bind(now)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "id": id,
        "domain": domain,
        "certPath": cert_path,
        "keyPath": key_path,
        "status": "PENDING",
        "installCommand": acme_install_command(&domain, &email, provider, challenge),
    })))
}

async fn verify_acme(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let domain: String =
        sqlx::query_scalar(r#"SELECT domain FROM "NodeAcmeCert" WHERE id = $1"#)
            .bind(&id)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| AppError::not_found("ACME record not found"))?;

    let now = crate::db::now();
    let probe = sni_probe::probe_reality_target(&format!("{domain}:443"), Some(&domain)).await;
    let (status, last_error, expires_at, issued_at) = match probe {
        Ok(res) if res.reachable && res.cert_valid_time && res.sni_matches_cert => {
            let exp = res
                .cert_not_after
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok().or_else(|| chrono::DateTime::parse_from_rfc2822(s).ok()))
                .map(|dt| dt.naive_utc());
            ("ACTIVE", None, exp, Some(now))
        }
        Ok(res) => (
            "ERROR",
            Some(
                if res.issues.is_empty() {
                    "TLS check failed".to_string()
                } else {
                    res.issues.join("; ")
                },
            ),
            None,
            None,
        ),
        Err(e) => ("ERROR", Some(e.to_string()), None, None),
    };

    sqlx::query(
        r#"UPDATE "NodeAcmeCert"
           SET status = $2, "lastError" = $3, "expiresAt" = COALESCE($4, "expiresAt"),
               "lastIssuedAt" = COALESCE($5, "lastIssuedAt"), "updatedAt" = $6
           WHERE id = $1"#,
    )
    .bind(&id)
    .bind(status)
    .bind(&last_error)
    .bind(expires_at)
    .bind(issued_at)
    .bind(now)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "id": id,
        "domain": domain,
        "status": status,
        "lastError": last_error,
        "expiresAt": expires_at.map(|d| crate::db::ts::format_iso(&d)),
    })))
}

async fn delete_acme(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let res = sqlx::query(r#"DELETE FROM "NodeAcmeCert" WHERE id = $1"#)
        .bind(&id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("ACME record not found"));
    }
    Ok(ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_keypair_is_valid_base64_32_bytes() {
        let (priv_k, pub_k) = generate_wireguard_keypair();
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(&priv_k).unwrap().len(), 32);
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(&pub_k).unwrap().len(), 32);
        assert_ne!(priv_k, pub_k);
    }

    #[test]
    fn builds_vless_reality_cascade_and_warp_outbounds() {
        let (priv_b64, _) = generate_wireguard_keypair();
        let priv_url = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(base64::engine::general_purpose::STANDARD.decode(&priv_b64).unwrap());
        let ob = build_cascade_outbound(
            "cascade-eu",
            "198.51.100.10",
            443,
            Protocol::Vless,
            &json!({ "flow": "xtls-rprx-vision" }),
            &json!({
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverNames": ["www.microsoft.com"],
                    "shortIds": ["a1b2c3d4"],
                    "privateKey": priv_url
                }
            }),
            "11111111-1111-1111-1111-111111111111",
        )
        .unwrap();

        assert_eq!(ob["tag"], "cascade-eu");
        assert_eq!(ob["protocol"], "vless");
        assert_eq!(ob["settings"]["vnext"][0]["address"], "198.51.100.10");
        assert_eq!(ob["streamSettings"]["realitySettings"]["serverName"], "www.microsoft.com");
        assert!(!ob["streamSettings"]["realitySettings"]["publicKey"]
            .as_str()
            .unwrap()
            .is_empty());

        let warp = build_warp_outbound(
            &priv_b64,
            CLOUDFLARE_WARP_PUBKEY,
            CLOUDFLARE_WARP_ENDPOINT,
            &["172.16.0.2/32".into()],
            &[1, 2, 3],
            1280,
        );
        assert_eq!(warp["tag"], "warp");
        assert_eq!(warp["protocol"], "wireguard");
        assert_eq!(warp["settings"]["mtu"], 1280);
    }
}
