use crate::api::common::{ok, valid_id, AppJson};
use crate::audit::{self, AuditEntry};
use crate::auth::crypto::{open_if_encrypted, seal_if_key, AAD_SYSTEM_SETTING};
use crate::auth::extract::AuthUser;
use crate::error::{AppError, AppResult};
use crate::net::{user_agent, ClientIp};
use crate::services::vpspay::{
    extract_server_id, extract_server_ips, extract_servers_array, mask_key_prefix,
    validate_api_token, validate_server_id, VpsPayClient, DEFAULT_BASE_URL,
};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

const KEY_TOKEN: &str = "vpspay_api_token";
const KEY_PREFIX: &str = "vpspay_api_key_prefix";
const KEY_LAST_CHECK: &str = "vpspay_last_checked_at";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/config", get(get_config).put(save_config).delete(delete_config))
        .route("/check", post(check_auth))
        .route("/account", get(get_account))
        .route("/servers", get(list_servers))
        .route("/auto-link", post(auto_link))
        .route("/nodes/{node_id}/link", put(link_node))
        .route("/servers/{server_id}", get(get_server))
        .route("/servers/{server_id}/status", get(get_status))
        .route("/servers/{server_id}/traffic", get(get_traffic))
        .route("/servers/{server_id}/connection", get(get_connection))
        .route("/servers/{server_id}/os", get(list_os))
        .route("/servers/{server_id}/power", post(power_server))
        .route("/servers/{server_id}/password", post(change_password))
        .route("/servers/{server_id}/name", post(rename_server))
        .route("/servers/{server_id}/reinstall", post(reinstall_os))
        .route("/servers/{server_id}/renew", post(renew_server))
        .route("/servers/{server_id}/auto-renew", post(set_auto_renew))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveConfigReq {
    token: String,
    #[serde(default = "default_true")]
    verify: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkNodeReq {
    vpspay_server_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PowerReq {
    action: String,
}

#[derive(Debug, Deserialize)]
struct PasswordReq {
    password: String,
}

#[derive(Debug, Deserialize)]
struct RenameReq {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReinstallReq {
    os: i64,
    confirm_server_id: String,
}

#[derive(Debug, Deserialize)]
struct RenewReq {
    months: i32,
}

#[derive(Debug, Deserialize)]
struct AutoRenewReq {
    enabled: bool,
}

async fn read_setting_str(state: &AppState, key: &str) -> AppResult<Option<String>> {
    let val: Option<Value> = sqlx::query_scalar(r#"SELECT value FROM "SystemSetting" WHERE key = $1"#)
        .bind(key)
        .fetch_optional(&state.db)
        .await?;
    Ok(val.and_then(|v| v.as_str().map(ToString::to_string)))
}

async fn upsert_setting_str(state: &AppState, key: &str, value: &str) -> AppResult<()> {
    let now = crate::db::now();
    sqlx::query(
        r#"INSERT INTO "SystemSetting" (id, key, value, "updatedAt")
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, "updatedAt" = EXCLUDED."updatedAt""#,
    )
    .bind(crate::db::new_id())
    .bind(key)
    .bind(Value::String(value.to_string()))
    .bind(now)
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn load_vpspay_client(state: &AppState) -> AppResult<VpsPayClient> {
    let stored = read_setting_str(state, KEY_TOKEN)
        .await?
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| AppError::bad_request("VPSPay API token is not configured"))?;
    let plain = open_if_encrypted(state.encryption_key(), &stored, AAD_SYSTEM_SETTING)?;
    Ok(VpsPayClient::new(state.http_client.clone(), plain))
}

async fn resolve_host_ip(host: &str) -> Option<String> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.is_empty() {
        return None;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let addrs = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((clean, 443)),
    )
    .await
    .ok()?
    .ok()?;
    let mut v4: Option<String> = None;
    let mut v6: Option<String> = None;
    for sa in addrs {
        match sa.ip() {
            IpAddr::V4(ip) if v4.is_none() => v4 = Some(ip.to_string()),
            IpAddr::V6(ip) if v6.is_none() => v6 = Some(ip.to_string()),
            _ => {}
        }
    }
    v4.or(v6)
}

async fn get_config(State(state): State<AppState>, user: AuthUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let rows = sqlx::query(
        r#"SELECT key, value FROM "SystemSetting" WHERE key = ANY($1::text[])"#,
    )
    .bind(&[KEY_TOKEN, KEY_PREFIX, KEY_LAST_CHECK])
    .fetch_all(&state.db)
    .await?;

    let mut has_token = false;
    let mut prefix: Option<String> = None;
    let mut last_checked_at: Option<String> = None;

    for r in rows {
        let k: String = r.try_get("key")?;
        let v: Value = r.try_get("value")?;
        let s = v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string);
        match k.as_str() {
            KEY_TOKEN => has_token = s.is_some(),
            KEY_PREFIX => prefix = s,
            KEY_LAST_CHECK => last_checked_at = s,
            _ => {}
        }
    }

    Ok(Json(json!({
        "configured": has_token,
        "keyPrefix": prefix,
        "baseUrl": DEFAULT_BASE_URL,
        "lastCheckedAt": last_checked_at,
    })))
}

async fn save_config(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
    AppJson(body): AppJson<SaveConfigReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let token = validate_api_token(&body.token)?;

    let mut check_data = Value::Null;
    let mut verified_at: Option<String> = None;
    if body.verify {
        let client = VpsPayClient::new(state.http_client.clone(), &token);
        check_data = client.check_auth().await?;
        verified_at = Some(crate::db::ts::format_iso(&crate::db::now()));
    }

    let prefix = check_data
        .get("keyPrefix")
        .or_else(|| check_data.get("key_prefix"))
        .or_else(|| check_data.get("prefix"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| mask_key_prefix(&token));

    let sealed = seal_if_key(state.encryption_key(), &token, AAD_SYSTEM_SETTING)?;
    upsert_setting_str(&state, KEY_TOKEN, &sealed).await?;
    upsert_setting_str(&state, KEY_PREFIX, &prefix).await?;
    if let Some(ref ts) = verified_at {
        upsert_setting_str(&state, KEY_LAST_CHECK, ts).await?;
    }

    state.cache.del_prefix("settings:");
    audit::spawn(
        &state.db,
        AuditEntry::new("UPDATE", "vpspay_config")
            .user(&user.id)
            .resource_id(KEY_TOKEN)
            .details(json!({ "verified": body.verify, "keyPrefix": prefix }))
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );

    Ok(Json(json!({
        "configured": true,
        "keyPrefix": prefix,
        "baseUrl": DEFAULT_BASE_URL,
        "lastCheckedAt": verified_at,
        "check": check_data,
    })))
}

async fn delete_config(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    sqlx::query(r#"DELETE FROM "SystemSetting" WHERE key = ANY($1::text[])"#)
        .bind(&[KEY_TOKEN, KEY_PREFIX, KEY_LAST_CHECK])
        .execute(&state.db)
        .await?;
    state.cache.del_prefix("settings:");
    audit::spawn(
        &state.db,
        AuditEntry::new("DELETE", "vpspay_config")
            .user(&user.id)
            .resource_id(KEY_TOKEN)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(ok())
}

async fn check_auth(State(state): State<AppState>, user: AuthUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let client = load_vpspay_client(&state).await?;
    let data = client.check_auth().await?;
    let now_str = crate::db::ts::format_iso(&crate::db::now());
    let _ = upsert_setting_str(&state, KEY_LAST_CHECK, &now_str).await;
    Ok(Json(json!({
        "ok": true,
        "lastCheckedAt": now_str,
        "data": data,
    })))
}

async fn get_account(State(state): State<AppState>, user: AuthUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let client = load_vpspay_client(&state).await?;
    let data = client.get_account().await?;
    Ok(Json(json!({
        "ok": true,
        "data": data,
    })))
}

async fn fetch_node_ip_index(
    state: &AppState,
) -> AppResult<Vec<(String, String, String, Option<String>, Option<String>)>> {
    let rows = sqlx::query(
        r#"SELECT id, name, host, "vpspayServerId" FROM "Node" ORDER BY "createdAt" DESC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: String = r.try_get("id")?;
        let name: String = r.try_get("name")?;
        let host: String = r.try_get("host")?;
        let vpspay_id: Option<String> = r.try_get("vpspayServerId").ok().flatten();
        let resolved_ip = resolve_host_ip(&host).await;
        out.push((id, name, host, vpspay_id, resolved_ip));
    }
    Ok(out)
}

async fn list_servers(State(state): State<AppState>, user: AuthUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let client = load_vpspay_client(&state).await?;
    let raw = client.list_servers(100, 0).await?;
    let servers = extract_servers_array(&raw);
    let nodes = fetch_node_ip_index(&state).await?;

    let mut enriched = Vec::with_capacity(servers.len());
    for srv in servers {
        let sid = extract_server_id(&srv).unwrap_or_default();
        let ips = extract_server_ips(&srv);

        let linked = if !sid.is_empty() {
            nodes
                .iter()
                .find(|(_, _, _, vps_id, _)| vps_id.as_deref() == Some(sid.as_str()))
        } else {
            None
        };

        let suggested = if linked.is_none() && !ips.is_empty() {
            nodes.iter().find(|(_, _, host, _, resolved)| {
                let h = host.trim();
                ips.iter().any(|ip| ip == h || resolved.as_deref() == Some(ip.as_str()))
            })
        } else {
            None
        };

        let mut item = match srv {
            Value::Object(m) => m,
            other => {
                let mut m = Map::new();
                m.insert("value".into(), other);
                m
            }
        };
        item.insert(
            "_keeper".into(),
            json!({
                "serverId": sid,
                "ips": ips,
                "linkedNodeId": linked.map(|n| n.0.clone()),
                "linkedNodeName": linked.map(|n| n.1.clone()),
                "suggestedNodeId": suggested.map(|n| n.0.clone()),
                "suggestedNodeName": suggested.map(|n| n.1.clone()),
            }),
        );
        enriched.push(Value::Object(item));
    }

    Ok(Json(json!({
        "ok": true,
        "servers": enriched,
        "raw": raw,
    })))
}

async fn auto_link(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let client = load_vpspay_client(&state).await?;
    let raw = client.list_servers(100, 0).await?;
    let servers = extract_servers_array(&raw);
    let nodes = fetch_node_ip_index(&state).await?;

    let mut ip_to_server: HashMap<String, String> = HashMap::new();
    let mut used_server_ids: HashSet<String> = nodes
        .iter()
        .filter_map(|(_, _, _, vps_id, _)| vps_id.clone())
        .collect();

    for srv in &servers {
        if let Some(sid) = extract_server_id(srv) {
            for srv_ip in extract_server_ips(srv) {
                ip_to_server.entry(srv_ip).or_insert_with(|| sid.clone());
            }
        }
    }

    let now = crate::db::now();
    let mut matched = Vec::new();
    for (nid, nname, host, existing_vps_id, resolved_ip) in nodes {
        if existing_vps_id.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            continue;
        }
        let candidate_sid = ip_to_server
            .get(host.trim())
            .or_else(|| resolved_ip.as_deref().and_then(|r| ip_to_server.get(r)))
            .cloned();

        if let Some(sid) = candidate_sid {
            if used_server_ids.contains(&sid) {
                continue;
            }
            sqlx::query(r#"UPDATE "Node" SET "vpspayServerId" = $2, "updatedAt" = $3 WHERE id = $1"#)
                .bind(&nid)
                .bind(&sid)
                .bind(now)
                .execute(&state.db)
                .await?;
            used_server_ids.insert(sid.clone());
            matched.push(json!({
                "nodeId": nid,
                "nodeName": nname,
                "vpspayServerId": sid,
            }));
        }
    }

    if !matched.is_empty() {
        state.invalidate_derived();
        audit::spawn(
            &state.db,
            AuditEntry::new("AUTO_LINK", "vpspay")
                .user(&user.id)
                .details(json!({ "matched": matched }))
                .ip(&*ip)
                .user_agent(user_agent(&headers)),
        );
    }

    Ok(Json(json!({
        "ok": true,
        "count": matched.len(),
        "matched": matched,
    })))
}

async fn link_node(
    State(state): State<AppState>,
    user: AuthUser,
    Path(node_id): Path<String>,
    ip: ClientIp,
    headers: HeaderMap,
    AppJson(body): AppJson<LinkNodeReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&node_id)?;

    let normalized = match body.vpspay_server_id {
        Some(ref s) if !s.trim().is_empty() => Some(validate_server_id(s)?.to_string()),
        _ => None,
    };

    let res = sqlx::query(
        r#"UPDATE "Node" SET "vpspayServerId" = $2, "updatedAt" = $3 WHERE id = $1"#,
    )
    .bind(&node_id)
    .bind(&normalized)
    .bind(crate::db::now())
    .execute(&state.db)
    .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::not_found("Node not found"));
    }

    state.invalidate_derived();
    audit::spawn(
        &state.db,
        AuditEntry::new("LINK_VPSPAY", "node")
            .user(&user.id)
            .resource_id(&node_id)
            .details(json!({ "vpspayServerId": normalized }))
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );

    Ok(Json(json!({
        "ok": true,
        "nodeId": node_id,
        "vpspayServerId": normalized,
    })))
}

async fn get_server(
    State(state): State<AppState>,
    user: AuthUser,
    Path(server_id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let client = load_vpspay_client(&state).await?;
    let data = client.get_server(&server_id).await?;
    Ok(Json(data))
}

async fn get_status(
    State(state): State<AppState>,
    user: AuthUser,
    Path(server_id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let client = load_vpspay_client(&state).await?;
    let data = client.get_status(&server_id).await?;
    Ok(Json(data))
}

async fn get_traffic(
    State(state): State<AppState>,
    user: AuthUser,
    Path(server_id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let client = load_vpspay_client(&state).await?;
    let data = client.get_traffic(&server_id).await?;
    Ok(Json(data))
}

async fn get_connection(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
    Path(server_id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let sid = validate_server_id(&server_id)?.to_string();
    let client = load_vpspay_client(&state).await?;
    let data = client.get_connection(&sid).await?;
    audit::spawn(
        &state.db,
        AuditEntry::new("READ_CONNECTION", "vpspay_server")
            .user(&user.id)
            .resource_id(&sid)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(Json(data))
}

async fn list_os(
    State(state): State<AppState>,
    user: AuthUser,
    Path(server_id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let client = load_vpspay_client(&state).await?;
    let data = client.list_os(&server_id).await?;
    Ok(Json(data))
}

async fn power_server(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
    Path(server_id): Path<String>,
    AppJson(body): AppJson<PowerReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let sid = validate_server_id(&server_id)?.to_string();
    let action_upper = body.action.trim().to_ascii_uppercase();
    let client = load_vpspay_client(&state).await?;
    let data = client.power(&sid, &body.action).await?;
    audit::spawn(
        &state.db,
        AuditEntry::new(format!("POWER_{action_upper}"), "vpspay_server")
            .user(&user.id)
            .resource_id(&sid)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(Json(data))
}

async fn change_password(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
    Path(server_id): Path<String>,
    AppJson(body): AppJson<PasswordReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let sid = validate_server_id(&server_id)?.to_string();
    let client = load_vpspay_client(&state).await?;
    let data = client.change_password(&sid, &body.password).await?;
    // Never log passwords into audit details
    audit::spawn(
        &state.db,
        AuditEntry::new("CHANGE_PASSWORD", "vpspay_server")
            .user(&user.id)
            .resource_id(&sid)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(Json(data))
}

async fn rename_server(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
    Path(server_id): Path<String>,
    AppJson(body): AppJson<RenameReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let sid = validate_server_id(&server_id)?.to_string();
    let client = load_vpspay_client(&state).await?;
    let data = client.rename_server(&sid, &body.name).await?;
    audit::spawn(
        &state.db,
        AuditEntry::new("RENAME", "vpspay_server")
            .user(&user.id)
            .resource_id(&sid)
            .details(json!({ "name": body.name.trim() }))
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(Json(data))
}

async fn reinstall_os(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
    Path(server_id): Path<String>,
    AppJson(body): AppJson<ReinstallReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let sid = validate_server_id(&server_id)?.to_string();
    if body.confirm_server_id.trim() != sid {
        return Err(AppError::validation(
            "confirmServerId",
            format!("Please type exact server ID '{sid}' to confirm OS reinstall"),
        ));
    }
    let client = load_vpspay_client(&state).await?;
    let data = client.reinstall_os(&sid, body.os).await?;
    audit::spawn(
        &state.db,
        AuditEntry::new("REINSTALL", "vpspay_server")
            .user(&user.id)
            .resource_id(&sid)
            .details(json!({ "os": body.os }))
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(Json(data))
}

async fn renew_server(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
    Path(server_id): Path<String>,
    AppJson(body): AppJson<RenewReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let sid = validate_server_id(&server_id)?.to_string();
    let client = load_vpspay_client(&state).await?;
    let data = client.renew_server(&sid, body.months).await?;
    audit::spawn(
        &state.db,
        AuditEntry::new("RENEW", "vpspay_server")
            .user(&user.id)
            .resource_id(&sid)
            .details(json!({ "months": body.months }))
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(Json(data))
}

async fn set_auto_renew(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
    Path(server_id): Path<String>,
    AppJson(body): AppJson<AutoRenewReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let sid = validate_server_id(&server_id)?.to_string();
    let client = load_vpspay_client(&state).await?;
    let data = client.set_auto_renew(&sid, body.enabled).await?;
    audit::spawn(
        &state.db,
        AuditEntry::new("AUTO_RENEW", "vpspay_server")
            .user(&user.id)
            .resource_id(&sid)
            .details(json!({ "enabled": body.enabled }))
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(Json(data))
}
