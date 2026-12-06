use crate::api::common::{ok, valid_id, AppJson};
use crate::auth::extract::AuthUser;
use crate::error::{AppError, AppResult};
use crate::services::outbox;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderName, HeaderValue};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{HashMap, HashSet};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/internal", get(list_internal).post(create_internal))
        .route(
            "/internal/{id}",
            put(update_internal).delete(delete_internal),
        )
        .route("/internal/{id}/clients", post(assign_internal_clients))
        .route("/external", get(list_external).post(create_external))
        .route(
            "/external/{id}",
            put(update_external).delete(delete_external),
        )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InternalSquadReq {
    name: Option<String>,
    description: Option<Option<String>>,
    inbound_ids: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssignSquadClientsReq {
    client_ids: Vec<String>,
    mode: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExternalSquadReq {
    name: Option<String>,
    description: Option<Option<String>>,
    profile_title: Option<Option<String>>,
    update_interval: Option<Option<i32>>,
    support_url: Option<Option<String>>,
    announce: Option<Option<String>>,
    routing_url: Option<Option<String>>,
    template_id: Option<Option<String>>,
    custom_headers: Option<Value>,
    host_tags: Option<Vec<String>>,
}

const BLOCKED_CUSTOM_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "set-cookie",
    "cookie",
    "authorization",
    "proxy-authorization",
    "cache-control",
    "etag",
    "content-type",
    "access-control-allow-origin",
];

/// Filters a JSON object of custom response headers down to valid, safe HTTP header pairs.
pub(crate) fn sanitize_custom_headers(raw: &Value) -> Vec<(String, String)> {
    let Some(obj) = raw.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in obj {
        let name = k.trim();
        let Some(val_raw) = v.as_str() else {
            continue;
        };
        let val = val_raw.trim();
        if name.is_empty()
            || val.is_empty()
            || name.len() > 100
            || val.len() > 2048
            || name.contains('\r')
            || name.contains('\n')
            || val.contains('\r')
            || val.contains('\n')
        {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if BLOCKED_CUSTOM_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if HeaderName::from_bytes(name.as_bytes()).is_ok() && HeaderValue::from_str(val).is_ok() {
            out.push((name.to_string(), val.to_string()));
        }
    }
    out
}

fn validate_custom_headers_map(raw: Option<Value>) -> AppResult<Value> {
    let Some(val) = raw else {
        return Ok(Value::Object(Map::new()));
    };
    let obj = val
        .as_object()
        .ok_or_else(|| AppError::validation("customHeaders", "customHeaders must be an object"))?;
    let mut clean = Map::new();
    for (k, v) in obj {
        let name = k.trim();
        let vs = v
            .as_str()
            .ok_or_else(|| AppError::validation("customHeaders", "Header values must be strings"))?
            .trim();
        if name.is_empty() || vs.is_empty() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if BLOCKED_CUSTOM_HEADERS.contains(&lower.as_str()) {
            return Err(AppError::validation(
                "customHeaders",
                format!("Forbidden header name: {name}"),
            ));
        }
        if HeaderName::from_bytes(name.as_bytes()).is_err() || HeaderValue::from_str(vs).is_err() {
            return Err(AppError::validation(
                "customHeaders",
                format!("Invalid HTTP header '{name}'"),
            ));
        }
        clean.insert(name.to_string(), Value::String(vs.to_string()));
    }
    Ok(Value::Object(clean))
}

fn normalize_host_tags(raw: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        let t = item.trim();
        if !t.is_empty() && t.len() <= 64 && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    }
    out
}

async fn validate_inbound_ids(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    raw: &[String],
) -> AppResult<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for id in raw {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            continue;
        }
        valid_id(trimmed)?;
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    if !out.is_empty() {
        let count: i64 =
            sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Inbound" WHERE id = ANY($1::text[])"#)
                .bind(&out)
                .fetch_one(&mut **tx)
                .await?;
        if count != i64::try_from(out.len()).unwrap_or(i64::MAX) {
            return Err(AppError::bad_request("One or more inboundIds do not exist"));
        }
    }
    Ok(out)
}

async fn list_internal(State(state): State<AppState>, user: AuthUser) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let squads = sqlx::query(
        r#"SELECT s.id, s.name, s.description, s."createdAt", s."updatedAt",
                  (SELECT COUNT(*) FROM "ClientInternalSquad" cis WHERE cis."squadId" = s.id) AS client_count
           FROM "InternalSquad" s
           ORDER BY s.name ASC, s."createdAt" ASC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let ib_rows = sqlx::query(
        r#"SELECT isi."squadId" AS squad_id, i.id, i.tag, i.protocol::text AS protocol,
                  i.port, i."nodeId" AS node_id, n.name AS node_name
           FROM "InternalSquadInbound" isi
           JOIN "Inbound" i ON i.id = isi."inboundId"
           JOIN "Node" n ON n.id = i."nodeId"
           ORDER BY n.name ASC, i.port ASC, i.tag ASC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut ib_map: HashMap<String, (Vec<String>, Vec<Value>)> = HashMap::new();
    for r in ib_rows {
        let sid: String = r.try_get("squad_id")?;
        let iid: String = r.try_get("id")?;
        let entry = ib_map.entry(sid).or_default();
        entry.0.push(iid.clone());
        entry.1.push(json!({
            "id": iid,
            "tag": r.try_get::<String, _>("tag")?,
            "protocol": r.try_get::<String, _>("protocol")?,
            "port": r.try_get::<i32, _>("port")?,
            "nodeId": r.try_get::<String, _>("node_id")?,
            "nodeName": r.try_get::<String, _>("node_name")?,
        }));
    }

    let mut out = Vec::with_capacity(squads.len());
    for s in squads {
        let id: String = s.try_get("id")?;
        let created_at: chrono::NaiveDateTime = s.try_get("createdAt")?;
        let updated_at: chrono::NaiveDateTime = s.try_get("updatedAt")?;
        let (inbound_ids, inbounds) = ib_map.remove(&id).unwrap_or_default();
        out.push(json!({
            "id": id,
            "name": s.try_get::<String, _>("name")?,
            "description": s.try_get::<Option<String>, _>("description")?,
            "inboundIds": inbound_ids,
            "inbounds": inbounds,
            "clientCount": s.try_get::<i64, _>("client_count")?,
            "createdAt": crate::db::ts::format_iso(&created_at),
            "updatedAt": crate::db::ts::format_iso(&updated_at),
        }));
    }
    Ok(Json(out))
}

async fn create_internal(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<InternalSquadReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 100)
        .ok_or_else(|| AppError::validation("name", "Squad name is required (1..=100 chars)"))?
        .to_string();
    let desc = body.description.flatten().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    let mut tx = state.db.begin().await?;
    let dup: i64 =
        sqlx::query_scalar(r#"SELECT COUNT(*) FROM "InternalSquad" WHERE LOWER(name) = LOWER($1)"#)
            .bind(&name)
            .fetch_one(&mut *tx)
            .await?;
    if dup > 0 {
        return Err(AppError::conflict("Internal squad with this name already exists"));
    }

    let id = crate::db::new_id();
    let now = crate::db::now();
    sqlx::query(
        r#"INSERT INTO "InternalSquad" (id, name, description, "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $4)"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(&desc)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let inbound_ids = validate_inbound_ids(&mut tx, body.inbound_ids.as_deref().unwrap_or(&[])).await?;
    for iid in &inbound_ids {
        sqlx::query(
            r#"INSERT INTO "InternalSquadInbound" ("squadId", "inboundId", "createdAt")
               VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"#,
        )
        .bind(&id)
        .bind(iid)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    state.cache.del_prefix("sub:");
    state.invalidate_derived();
    outbox::spawn_broadcast_config_update(&state);

    Ok(Json(json!({
        "id": id,
        "name": name,
        "description": desc,
        "inboundIds": inbound_ids,
        "clientCount": 0,
        "createdAt": crate::db::ts::format_iso(&now),
        "updatedAt": crate::db::ts::format_iso(&now),
    })))
}

async fn update_internal(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    AppJson(body): AppJson<InternalSquadReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;

    let mut tx = state.db.begin().await?;
    let ex = sqlx::query(r#"SELECT name, description FROM "InternalSquad" WHERE id = $1"#)
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::not_found("Internal squad not found"))?;

    let name = match body.name.as_deref() {
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty() || t.len() > 100 {
                return Err(AppError::validation("name", "Squad name must be 1..=100 chars"));
            }
            let dup: i64 = sqlx::query_scalar(
                r#"SELECT COUNT(*) FROM "InternalSquad" WHERE LOWER(name) = LOWER($1) AND id <> $2"#,
            )
            .bind(t)
            .bind(&id)
            .fetch_one(&mut *tx)
            .await?;
            if dup > 0 {
                return Err(AppError::conflict("Internal squad with this name already exists"));
            }
            t.to_string()
        }
        None => ex.try_get("name")?,
    };
    let desc = match body.description {
        Some(opt) => opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        None => ex.try_get("description")?,
    };
    let now = crate::db::now();

    sqlx::query(
        r#"UPDATE "InternalSquad" SET name = $2, description = $3, "updatedAt" = $4 WHERE id = $1"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(&desc)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    if let Some(ref raw_inbounds) = body.inbound_ids {
        let inbound_ids = validate_inbound_ids(&mut tx, raw_inbounds).await?;
        sqlx::query(r#"DELETE FROM "InternalSquadInbound" WHERE "squadId" = $1"#)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        for iid in &inbound_ids {
            sqlx::query(
                r#"INSERT INTO "InternalSquadInbound" ("squadId", "inboundId", "createdAt")
                   VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"#,
            )
            .bind(&id)
            .bind(iid)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;

    state.cache.del_prefix("sub:");
    state.invalidate_derived();
    outbox::spawn_broadcast_config_update(&state);
    Ok(ok())
}

async fn delete_internal(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let res = sqlx::query(r#"DELETE FROM "InternalSquad" WHERE id = $1"#)
        .bind(&id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("Internal squad not found"));
    }
    state.cache.del_prefix("sub:");
    state.invalidate_derived();
    outbox::spawn_broadcast_config_update(&state);
    Ok(ok())
}

async fn assign_internal_clients(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    AppJson(body): AppJson<AssignSquadClientsReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    if body.client_ids.len() > 5000 {
        return Err(AppError::bad_request("Max 5000 clients per request"));
    }
    for cid in &body.client_ids {
        valid_id(cid)?;
    }
    let mode = body.mode.as_deref().unwrap_or("add");
    if !matches!(mode, "add" | "remove" | "replace") {
        return Err(AppError::validation("mode", "mode must be add, remove, or replace"));
    }

    let mut tx = state.db.begin().await?;
    let exists: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "InternalSquad" WHERE id = $1"#)
        .bind(&id)
        .fetch_one(&mut *tx)
        .await?;
    if exists == 0 {
        return Err(AppError::not_found("Internal squad not found"));
    }
    let now = crate::db::now();

    match mode {
        "replace" => {
            sqlx::query(r#"DELETE FROM "ClientInternalSquad" WHERE "squadId" = $1"#)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            for cid in &body.client_ids {
                sqlx::query(
                    r#"INSERT INTO "ClientInternalSquad" ("clientId", "squadId", "createdAt")
                       VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"#,
                )
                .bind(cid)
                .bind(&id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
        }
        "remove" => {
            if !body.client_ids.is_empty() {
                sqlx::query(
                    r#"DELETE FROM "ClientInternalSquad"
                       WHERE "squadId" = $1 AND "clientId" = ANY($2::text[])"#,
                )
                .bind(&id)
                .bind(&body.client_ids)
                .execute(&mut *tx)
                .await?;
            }
        }
        _ => {
            for cid in &body.client_ids {
                sqlx::query(
                    r#"INSERT INTO "ClientInternalSquad" ("clientId", "squadId", "createdAt")
                       VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"#,
                )
                .bind(cid)
                .bind(&id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
        }
    }
    tx.commit().await?;

    state.cache.del_prefix("sub:");
    state.invalidate_derived();
    outbox::spawn_broadcast_config_update(&state);
    Ok(json!({ "ok": true, "updated": body.client_ids.len() }).into())
}

async fn list_external(State(state): State<AppState>, user: AuthUser) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let rows = sqlx::query(
        r#"SELECT e.id, e.name, e.description, e."profileTitle", e."updateInterval",
                  e."supportUrl", e.announce, e."routingUrl", e."templateId",
                  e."customHeaders", COALESCE(e."hostTags", ARRAY[]::TEXT[]) AS host_tags,
                  e."createdAt", e."updatedAt",
                  (SELECT COUNT(*) FROM "Client" c WHERE c."externalSquadId" = e.id) AS client_count
           FROM "ExternalSquad" e
           ORDER BY e.name ASC, e."createdAt" ASC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let created_at: chrono::NaiveDateTime = r.try_get("createdAt")?;
        let updated_at: chrono::NaiveDateTime = r.try_get("updatedAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "name": r.try_get::<String, _>("name")?,
            "description": r.try_get::<Option<String>, _>("description")?,
            "profileTitle": r.try_get::<Option<String>, _>("profileTitle")?,
            "updateInterval": r.try_get::<Option<i32>, _>("updateInterval")?,
            "supportUrl": r.try_get::<Option<String>, _>("supportUrl")?,
            "announce": r.try_get::<Option<String>, _>("announce")?,
            "routingUrl": r.try_get::<Option<String>, _>("routingUrl")?,
            "templateId": r.try_get::<Option<String>, _>("templateId")?,
            "customHeaders": r.try_get::<Value, _>("customHeaders")?,
            "hostTags": r.try_get::<Vec<String>, _>("host_tags")?,
            "clientCount": r.try_get::<i64, _>("client_count")?,
            "createdAt": crate::db::ts::format_iso(&created_at),
            "updatedAt": crate::db::ts::format_iso(&updated_at),
        }));
    }
    Ok(Json(out))
}

async fn create_external(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<ExternalSquadReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 100)
        .ok_or_else(|| AppError::validation("name", "Squad name is required (1..=100 chars)"))?
        .to_string();
    let update_interval = body.update_interval.flatten().map(|v| v.clamp(1, 168));
    let custom_headers = validate_custom_headers_map(body.custom_headers)?;
    let host_tags = normalize_host_tags(body.host_tags.unwrap_or_default());

    let trim_opt = |v: Option<Option<String>>| {
        v.flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let desc = trim_opt(body.description);
    let profile_title = trim_opt(body.profile_title);
    let support_url = trim_opt(body.support_url);
    let announce = trim_opt(body.announce);
    let routing_url = trim_opt(body.routing_url);
    let template_id = trim_opt(body.template_id);
    if let Some(ref tid) = template_id {
        valid_id(tid)?;
    }

    let dup: i64 =
        sqlx::query_scalar(r#"SELECT COUNT(*) FROM "ExternalSquad" WHERE LOWER(name) = LOWER($1)"#)
            .bind(&name)
            .fetch_one(&state.db)
            .await?;
    if dup > 0 {
        return Err(AppError::conflict("External squad with this name already exists"));
    }

    let id = crate::db::new_id();
    let now = crate::db::now();
    sqlx::query(
        r#"INSERT INTO "ExternalSquad"
           (id, name, description, "profileTitle", "updateInterval", "supportUrl", announce,
            "routingUrl", "templateId", "customHeaders", "hostTags", "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(&desc)
    .bind(&profile_title)
    .bind(update_interval)
    .bind(&support_url)
    .bind(&announce)
    .bind(&routing_url)
    .bind(&template_id)
    .bind(&custom_headers)
    .bind(&host_tags)
    .bind(now)
    .execute(&state.db)
    .await?;

    state.cache.del_prefix("sub:");
    Ok(Json(json!({
        "id": id,
        "name": name,
        "description": desc,
        "profileTitle": profile_title,
        "updateInterval": update_interval,
        "supportUrl": support_url,
        "announce": announce,
        "routingUrl": routing_url,
        "templateId": template_id,
        "customHeaders": custom_headers,
        "hostTags": host_tags,
        "clientCount": 0,
        "createdAt": crate::db::ts::format_iso(&now),
        "updatedAt": crate::db::ts::format_iso(&now),
    })))
}

async fn update_external(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    AppJson(body): AppJson<ExternalSquadReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;

    let ex = sqlx::query(
        r#"SELECT name, description, "profileTitle", "updateInterval", "supportUrl", announce,
                  "routingUrl", "templateId", "customHeaders", COALESCE("hostTags", ARRAY[]::TEXT[]) AS host_tags
           FROM "ExternalSquad" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("External squad not found"))?;

    let name = match body.name.as_deref() {
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty() || t.len() > 100 {
                return Err(AppError::validation("name", "Squad name must be 1..=100 chars"));
            }
            let dup: i64 = sqlx::query_scalar(
                r#"SELECT COUNT(*) FROM "ExternalSquad" WHERE LOWER(name) = LOWER($1) AND id <> $2"#,
            )
            .bind(t)
            .bind(&id)
            .fetch_one(&state.db)
            .await?;
            if dup > 0 {
                return Err(AppError::conflict("External squad with this name already exists"));
            }
            t.to_string()
        }
        None => ex.try_get("name")?,
    };

    let merge_opt_str = |incoming: Option<Option<String>>, col: &str| -> Option<String> {
        match incoming {
            Some(v) => v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            None => ex.try_get(col).ok().flatten(),
        }
    };
    let desc = merge_opt_str(body.description, "description");
    let profile_title = merge_opt_str(body.profile_title, "profileTitle");
    let support_url = merge_opt_str(body.support_url, "supportUrl");
    let announce = merge_opt_str(body.announce, "announce");
    let routing_url = merge_opt_str(body.routing_url, "routingUrl");
    let template_id = merge_opt_str(body.template_id, "templateId");
    if let Some(ref tid) = template_id {
        valid_id(tid)?;
    }

    let update_interval: Option<i32> = match body.update_interval {
        Some(v) => v.map(|n| n.clamp(1, 168)),
        None => ex.try_get("updateInterval")?,
    };
    let custom_headers = match body.custom_headers {
        Some(val) => validate_custom_headers_map(Some(val))?,
        None => ex.try_get("customHeaders")?,
    };
    let host_tags = match body.host_tags {
        Some(tags) => normalize_host_tags(tags),
        None => ex.try_get("host_tags")?,
    };
    let now = crate::db::now();

    sqlx::query(
        r#"UPDATE "ExternalSquad"
           SET name = $2, description = $3, "profileTitle" = $4, "updateInterval" = $5,
               "supportUrl" = $6, announce = $7, "routingUrl" = $8, "templateId" = $9,
               "customHeaders" = $10, "hostTags" = $11, "updatedAt" = $12
           WHERE id = $1"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(&desc)
    .bind(&profile_title)
    .bind(update_interval)
    .bind(&support_url)
    .bind(&announce)
    .bind(&routing_url)
    .bind(&template_id)
    .bind(&custom_headers)
    .bind(&host_tags)
    .bind(now)
    .execute(&state.db)
    .await?;

    state.cache.del_prefix("sub:");
    Ok(ok())
}

async fn delete_external(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let res = sqlx::query(r#"DELETE FROM "ExternalSquad" WHERE id = $1"#)
        .bind(&id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("External squad not found"));
    }
    state.cache.del_prefix("sub:");
    Ok(ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_custom_headers_filters_forbidden_and_crlf() {
        let input = json!({
            "Set-Cookie": "evil=1",
            "Content-Length": "999",
            "X-Evil": "foo\r\nInjected: bar",
            "X-Empty": "   ",
            "profile-web-page-url": "https://billing.example.com",
            "x-custom-plan": "VIP"
        });
        let pairs = sanitize_custom_headers(&input);
        let keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
        assert!(!keys.contains(&"Set-Cookie"));
        assert!(!keys.contains(&"Content-Length"));
        assert!(!keys.contains(&"X-Evil"));
        assert!(!keys.contains(&"X-Empty"));
        assert!(pairs.contains(&("profile-web-page-url".to_string(), "https://billing.example.com".to_string())));
        assert!(pairs.contains(&("x-custom-plan".to_string(), "VIP".to_string())));
    }
}
