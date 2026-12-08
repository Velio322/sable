use crate::api::common::{ok, valid_id, AppJson};
use crate::audit::{self, AuditEntry};
use crate::auth::extract::AuthUser;
use crate::error::{AppError, AppResult};
use crate::net::{user_agent, ClientIp};
use crate::services::{outbox, sni_probe};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_relays).post(create_relay))
        .route("/{id}", get(get_relay).put(update_relay).delete(delete_relay))
        .route("/{id}/probe", post(probe_relay))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateRelayReq {
    name: String,
    entry_node_id: String,
    entry_port: Option<i32>,
    exit_node_id: Option<String>,
    exit_inbound_id: Option<String>,
    exit_host: Option<String>,
    exit_port: Option<i32>,
    sni: String,
    mode: Option<String>,
    auto_host: Option<bool>,
    enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateRelayReq {
    name: Option<String>,
    entry_port: Option<i32>,
    exit_host: Option<String>,
    exit_port: Option<i32>,
    sni: Option<String>,
    mode: Option<String>,
    enabled: Option<bool>,
}

fn clean_mode(m: Option<&str>) -> String {
    if m.map(str::trim).is_some_and(|s| s.eq_ignore_ascii_case("haproxy")) {
        "haproxy".to_string()
    } else {
        "agent".to_string()
    }
}

fn haproxy_snippet(entry_port: i32, sni: &str, exit_host: &str, exit_port: i32, name: &str) -> String {
    let backend = format!(
        "bk_relay_{}",
        name.chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>()
            .to_ascii_lowercase()
    );
    format!(
        "# Add to frontend (bind :{entry_port})\n\
         use_backend {backend} if {{ req.ssl_sni -i {sni} }}\n\n\
         backend {backend}\n\
             mode tcp\n\
             server relay_exit {exit_host}:{exit_port} check inter 5s"
    )
}

async fn list_relays(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let rows = sqlx::query(
        r#"SELECT r.id, r.name, r."entryNodeId", en.name AS entry_node_name, en.host AS entry_node_host,
                  r."entryPort", r."exitNodeId", xn.name AS exit_node_name,
                  r."exitHost", r."exitPort", r.sni, r."hostId", r."autoHost", r.mode,
                  r.enabled, r.status, r."lastLatencyMs", r."createdAt", r."updatedAt"
           FROM "SniRelay" r
           JOIN "Node" en ON en.id = r."entryNodeId"
           LEFT JOIN "Node" xn ON xn.id = r."exitNodeId"
           ORDER BY r."createdAt" DESC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let name: String = r.try_get("name")?;
        let entry_port: i32 = r.try_get("entryPort")?;
        let sni: String = r.try_get("sni")?;
        let exit_host: String = r.try_get("exitHost")?;
        let exit_port: i32 = r.try_get("exitPort")?;
        let created: chrono::NaiveDateTime = r.try_get("createdAt")?;
        let updated: chrono::NaiveDateTime = r.try_get("updatedAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "name": name,
            "entryNodeId": r.try_get::<String, _>("entryNodeId")?,
            "entryNodeName": r.try_get::<String, _>("entry_node_name")?,
            "entryNodeHost": r.try_get::<String, _>("entry_node_host")?,
            "entryPort": entry_port,
            "exitNodeId": r.try_get::<Option<String>, _>("exitNodeId")?,
            "exitNodeName": r.try_get::<Option<String>, _>("exit_node_name")?,
            "exitHost": exit_host,
            "exitPort": exit_port,
            "sni": sni,
            "hostId": r.try_get::<Option<String>, _>("hostId")?,
            "autoHost": r.try_get::<bool, _>("autoHost")?,
            "mode": r.try_get::<String, _>("mode")?,
            "enabled": r.try_get::<bool, _>("enabled")?,
            "status": r.try_get::<String, _>("status")?,
            "lastLatencyMs": r.try_get::<Option<i32>, _>("lastLatencyMs")?,
            "haproxySnippet": haproxy_snippet(entry_port, &sni, &exit_host, exit_port, &name),
            "createdAt": crate::db::ts::format_iso(&created),
            "updatedAt": crate::db::ts::format_iso(&updated),
        }));
    }
    Ok(Json(out))
}

async fn get_relay(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let r = sqlx::query(
        r#"SELECT r.id, r.name, r."entryNodeId", en.name AS entry_node_name, en.host AS entry_node_host,
                  r."entryPort", r."exitNodeId", xn.name AS exit_node_name,
                  r."exitHost", r."exitPort", r.sni, r."hostId", r."autoHost", r.mode,
                  r.enabled, r.status, r."lastLatencyMs", r."createdAt", r."updatedAt"
           FROM "SniRelay" r
           JOIN "Node" en ON en.id = r."entryNodeId"
           LEFT JOIN "Node" xn ON xn.id = r."exitNodeId"
           WHERE r.id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("SNI relay not found"))?;

    let name: String = r.try_get("name")?;
    let entry_port: i32 = r.try_get("entryPort")?;
    let sni: String = r.try_get("sni")?;
    let exit_host: String = r.try_get("exitHost")?;
    let exit_port: i32 = r.try_get("exitPort")?;
    Ok(Json(json!({
        "id": r.try_get::<String, _>("id")?,
        "name": name,
        "entryNodeId": r.try_get::<String, _>("entryNodeId")?,
        "entryNodeName": r.try_get::<String, _>("entry_node_name")?,
        "entryNodeHost": r.try_get::<String, _>("entry_node_host")?,
        "entryPort": entry_port,
        "exitNodeId": r.try_get::<Option<String>, _>("exitNodeId")?,
        "exitNodeName": r.try_get::<Option<String>, _>("exit_node_name")?,
        "exitHost": exit_host,
        "exitPort": exit_port,
        "sni": sni,
        "hostId": r.try_get::<Option<String>, _>("hostId")?,
        "autoHost": r.try_get::<bool, _>("autoHost")?,
        "mode": r.try_get::<String, _>("mode")?,
        "enabled": r.try_get::<bool, _>("enabled")?,
        "status": r.try_get::<String, _>("status")?,
        "lastLatencyMs": r.try_get::<Option<i32>, _>("lastLatencyMs")?,
        "haproxySnippet": haproxy_snippet(entry_port, &sni, &exit_host, exit_port, &name),
    })))
}

async fn create_relay(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    AppJson(body): AppJson<CreateRelayReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&body.entry_node_id)?;
    let name = body.name.trim().to_string();
    if name.is_empty() || name.len() > 80 {
        return Err(AppError::validation("name", "Relay name must be 1..=80 chars"));
    }
    let sni = body.sni.trim().to_string();
    if sni.is_empty() {
        return Err(AppError::validation("sni", "SNI hostname is required"));
    }

    let entry_row = sqlx::query(r#"SELECT id, name, host FROM "Node" WHERE id = $1"#)
        .bind(&body.entry_node_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::not_found("Entry node not found"))?;
    let entry_node_host: String = entry_row.try_get("host")?;

    let mut exit_node_id = body
        .exit_node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if let Some(ref xid) = exit_node_id {
        valid_id(xid)?;
    }

    let mut exit_host = body
        .exit_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let mut exit_port = body.exit_port.unwrap_or(443).clamp(1, 65535);
    let mut target_inbound_id = body
        .exit_inbound_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if let Some(ref ibid) = target_inbound_id {
        valid_id(ibid)?;
        let ib = sqlx::query(
            r#"SELECT i."nodeId", i.port, n.host FROM "Inbound" i JOIN "Node" n ON n.id = i."nodeId" WHERE i.id = $1"#,
        )
        .bind(ibid)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::not_found("Exit inbound not found"))?;
        if exit_node_id.is_none() {
            exit_node_id = Some(ib.try_get("nodeId")?);
        }
        if exit_host.is_none() {
            exit_host = Some(ib.try_get("host")?);
        }
        if body.exit_port.is_none() {
            exit_port = ib.try_get("port")?;
        }
    } else if let Some(ref xid) = exit_node_id {
        let xn = sqlx::query(r#"SELECT host FROM "Node" WHERE id = $1"#)
            .bind(xid)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| AppError::not_found("Exit node not found"))?;
        if exit_host.is_none() {
            exit_host = Some(xn.try_get("host")?);
        }
        if body.auto_host.unwrap_or(true) {
            target_inbound_id = sqlx::query_scalar::<_, String>(
                r#"SELECT id FROM "Inbound" WHERE "nodeId" = $1 AND enable = true ORDER BY port ASC LIMIT 1"#,
            )
            .bind(xid)
            .fetch_optional(&state.db)
            .await?;
        }
    }

    let exit_host = exit_host
        .ok_or_else(|| AppError::validation("exitHost", "Exit host or Exit node is required"))?;
    let entry_port = body.entry_port.unwrap_or(443).clamp(1, 65535);
    let mode = clean_mode(body.mode.as_deref());
    let auto_host = body.auto_host.unwrap_or(true);
    let enabled = body.enabled.unwrap_or(true);
    let now = crate::db::now();

    let mut created_host_id: Option<String> = None;
    if auto_host {
        if let Some(ref ibid) = target_inbound_id {
            let hid = crate::db::new_id();
            let remark = format!("{name} [Relay]");
            let tags = vec!["relay".to_string(), format!("relay:{name}")];
            sqlx::query(
                r#"INSERT INTO "Host"
                   (id, "inboundId", remark, address, port, sni, "sortOrder", enable, tags, "createdAt", "updatedAt")
                   VALUES ($1, $2, $3, $4, $5, $6, 5, true, $7, $8, $8)"#,
            )
            .bind(&hid)
            .bind(ibid)
            .bind(&remark)
            .bind(&entry_node_host)
            .bind(entry_port)
            .bind(&sni)
            .bind(&tags)
            .bind(now)
            .execute(&state.db)
            .await?;
            created_host_id = Some(hid);
        }
    }

    let id = crate::db::new_id();
    sqlx::query(
        r#"INSERT INTO "SniRelay"
           (id, name, "entryNodeId", "entryPort", "exitNodeId", "exitHost", "exitPort",
            sni, "hostId", "autoHost", mode, enabled, status, "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'ACTIVE', $13, $13)"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(&body.entry_node_id)
    .bind(entry_port)
    .bind(&exit_node_id)
    .bind(&exit_host)
    .bind(exit_port)
    .bind(&sni)
    .bind(&created_host_id)
    .bind(auto_host)
    .bind(&mode)
    .bind(enabled)
    .bind(now)
    .execute(&state.db)
    .await?;

    if mode == "agent" {
        outbox::spawn_push_config(state.clone(), body.entry_node_id.clone());
    }
    state.invalidate_derived();

    audit::spawn(
        &state.db,
        AuditEntry::new("CREATE", "sniRelay")
            .user(&user.id)
            .resource_id(&id)
            .details(json!({ "name": name, "sni": sni, "mode": mode }))
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );

    Ok(Json(json!({
        "id": id,
        "name": name,
        "entryNodeId": body.entry_node_id,
        "entryPort": entry_port,
        "exitHost": exit_host,
        "exitPort": exit_port,
        "sni": sni,
        "hostId": created_host_id,
        "mode": mode,
        "enabled": enabled,
        "haproxySnippet": haproxy_snippet(entry_port, &sni, &exit_host, exit_port, &name),
    })))
}

async fn update_relay(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    AppJson(body): AppJson<UpdateRelayReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let row = sqlx::query(
        r#"SELECT id, name, "entryNodeId", "entryPort", "exitHost", "exitPort", sni, mode, enabled
           FROM "SniRelay" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("SNI relay not found"))?;

    let entry_node_id: String = row.try_get("entryNodeId")?;
    let name = body
        .name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(row.try_get("name")?);
    let entry_port = body
        .entry_port
        .map(|p| p.clamp(1, 65535))
        .unwrap_or(row.try_get("entryPort")?);
    let exit_host = body
        .exit_host
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(row.try_get("exitHost")?);
    let exit_port = body
        .exit_port
        .map(|p| p.clamp(1, 65535))
        .unwrap_or(row.try_get("exitPort")?);
    let sni = body
        .sni
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(row.try_get("sni")?);
    let mode = body
        .mode
        .as_deref()
        .map(|m| clean_mode(Some(m)))
        .unwrap_or(row.try_get("mode")?);
    let enabled = body.enabled.unwrap_or(row.try_get("enabled")?);

    sqlx::query(
        r#"UPDATE "SniRelay"
           SET name = $1, "entryPort" = $2, "exitHost" = $3, "exitPort" = $4,
               sni = $5, mode = $6, enabled = $7, "updatedAt" = $8
           WHERE id = $9"#,
    )
    .bind(&name)
    .bind(entry_port)
    .bind(&exit_host)
    .bind(exit_port)
    .bind(&sni)
    .bind(&mode)
    .bind(enabled)
    .bind(crate::db::now())
    .bind(&id)
    .execute(&state.db)
    .await?;

    outbox::spawn_push_config(state.clone(), entry_node_id);
    state.invalidate_derived();
    Ok(ok())
}

async fn delete_relay(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let row = sqlx::query(r#"SELECT "entryNodeId", "hostId" FROM "SniRelay" WHERE id = $1"#)
        .bind(&id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::not_found("SNI relay not found"))?;
    let entry_node_id: String = row.try_get("entryNodeId")?;
    let host_id: Option<String> = row.try_get("hostId")?;

    sqlx::query(r#"DELETE FROM "SniRelay" WHERE id = $1"#)
        .bind(&id)
        .execute(&state.db)
        .await?;
    if let Some(hid) = host_id {
        let _ = sqlx::query(r#"DELETE FROM "Host" WHERE id = $1"#)
            .bind(hid)
            .execute(&state.db)
            .await;
    }
    outbox::spawn_push_config(state.clone(), entry_node_id);
    state.invalidate_derived();

    audit::spawn(
        &state.db,
        AuditEntry::new("DELETE", "sniRelay")
            .user(&user.id)
            .resource_id(&id)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(ok())
}

async fn probe_relay(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let r = sqlx::query(
        r#"SELECT r."entryPort", r.sni, en.host AS entry_host
           FROM "SniRelay" r JOIN "Node" en ON en.id = r."entryNodeId"
           WHERE r.id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("SNI relay not found"))?;

    let entry_host: String = r.try_get("entry_host")?;
    let entry_port: i32 = r.try_get("entryPort")?;
    let sni: String = r.try_get("sni")?;

    let target = format!("{sni}:{entry_port}");
    let probe = sni_probe::probe_reality_target(&target, Some(&sni)).await.ok();
    let tcp_direct = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        tokio::net::TcpStream::connect((entry_host.as_str(), u16::try_from(entry_port).unwrap_or(443))),
    )
    .await
    .map(|res| res.is_ok())
    .unwrap_or(false);

    let sni_ok = probe.as_ref().is_some_and(|p| p.reachable);
    let status = if tcp_direct && sni_ok {
        "ACTIVE"
    } else if tcp_direct {
        "DEGRADED"
    } else {
        "ERROR"
    };
    let rtt = probe.as_ref().and_then(|p| i32::try_from(p.latency_ms).ok());
    sqlx::query(
        r#"UPDATE "SniRelay" SET status = $1, "lastLatencyMs" = $2, "updatedAt" = $3 WHERE id = $4"#,
    )
    .bind(status)
    .bind(rtt)
    .bind(crate::db::now())
    .bind(&id)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "status": status,
        "entryReachable": tcp_direct,
        "sniProbe": probe,
        "latencyMs": rtt,
    })))
}
