use crate::api::common::{ok, valid_id, AppJson};
use crate::api::sub_page::encode_incy_crypt1;
use crate::auth::crypto::ct_eq;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use hmac::{Hmac, Mac};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use sqlx::Row;

type HmacSha256 = Hmac<Sha256>;
const TMA_AUDIENCE: &str = "sable-tma";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth", post(tma_auth))
        .route("/me", get(tma_me))
        .route("/devices/{device_id}", delete(tma_delete_device))
        .route("/diagnose", post(tma_diagnose))
        .route("/report-isp", post(tma_report_isp))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TmaAuthReq {
    init_data: Option<String>,
    sub_token: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct TmaClaims {
    sub: String,
    aud: String,
    exp: usize,
    iat: usize,
}

/// Verifies Telegram Mini App `window.Telegram.WebApp.initData` using HMAC-SHA256("WebAppData", bot_token).
pub fn verify_webapp_init_data(init_data: &str, bot_token: &str, max_age_secs: i64) -> Option<i64> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut provided_hash = String::new();

    for (k, v) in url::form_urlencoded::parse(init_data.as_bytes()) {
        if k == "hash" {
            provided_hash = v.to_string();
        } else {
            pairs.push((k.to_string(), v.to_string()));
        }
    }
    if provided_hash.len() != 64 {
        return None;
    }

    let now_ts = chrono::Utc::now().timestamp();
    let auth_date: i64 = pairs
        .iter()
        .find(|(k, _)| k == "auth_date")
        .and_then(|(_, v)| v.parse().ok())?;
    if now_ts - auth_date > max_age_secs || auth_date - now_ts > 60 {
        return None;
    }

    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let data_check_string = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n");

    let mut secret_mac = HmacSha256::new_from_slice(b"WebAppData").ok()?;
    secret_mac.update(bot_token.as_bytes());
    let secret_key = secret_mac.finalize().into_bytes();

    let mut check_mac = HmacSha256::new_from_slice(&secret_key).ok()?;
    check_mac.update(data_check_string.as_bytes());
    let expected_hex = hex::encode(check_mac.finalize().into_bytes());

    if !ct_eq(&expected_hex, &provided_hash.to_ascii_lowercase()) {
        return None;
    }

    let user_json = pairs.iter().find(|(k, _)| k == "user")?.1.as_str();
    let user_val: Value = serde_json::from_str(user_json).ok()?;
    user_val.get("id").and_then(Value::as_i64)
}

fn issue_tma_token(client_id: &str, jwt_secret: &str) -> AppResult<String> {
    let now = chrono::Utc::now().timestamp() as usize;
    let claims = TmaClaims {
        sub: client_id.to_string(),
        aud: TMA_AUDIENCE.to_string(),
        iat: now,
        exp: now + 86_400,
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(jwt_secret.as_bytes()),
    )
    .map_err(|e| AppError::internal(format!("TMA token encode failed: {e}")))
}

fn extract_tma_client_id(headers: &HeaderMap, jwt_secret: &str) -> AppResult<String> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::unauthorized("Missing TMA Bearer token"))?;

    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_audience(&[TMA_AUDIENCE]);
    let data = decode::<TmaClaims>(
        raw,
        &DecodingKey::from_secret(jwt_secret.as_bytes()),
        &validation,
    )
    .map_err(|_| AppError::unauthorized("Invalid or expired TMA token"))?;

    Ok(data.claims.sub)
}

async fn tma_auth(
    State(state): State<AppState>,
    AppJson(body): AppJson<TmaAuthReq>,
) -> AppResult<Json<Value>> {
    let client_id: String = if let Some(ref init_data) = body.init_data.filter(|s| !s.trim().is_empty()) {
        let bot_token = state
            .cfg
            .telegram_bot_token
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| AppError::bad_request("TELEGRAM_BOT_TOKEN is not configured on panel"))?;
        let tg_id = verify_webapp_init_data(init_data, bot_token, 86_400)
            .ok_or_else(|| AppError::unauthorized("Invalid Telegram WebApp initData signature"))?;

        sqlx::query_scalar::<_, String>(
            r#"SELECT id FROM "Client" WHERE "telegramId" = $1 AND banned = false LIMIT 1"#,
        )
        .bind(tg_id.to_string())
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::not_found("No active VPN account linked to your Telegram ID"))?
    } else if let Some(ref tok) = body.sub_token.filter(|s| !s.trim().is_empty()) {
        sqlx::query_scalar::<_, String>(
            r#"SELECT id FROM "Client" WHERE "subToken" = $1 AND banned = false LIMIT 1"#,
        )
        .bind(tok.trim())
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::not_found("Invalid or revoked subscription token"))?
    } else {
        return Err(AppError::bad_request("Either initData or subToken is required"));
    };

    let token = issue_tma_token(&client_id, &state.cfg.jwt_secret)?;
    Ok(Json(json!({ "token": token, "clientId": client_id })))
}

async fn tma_me(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let client_id = extract_tma_client_id(&headers, &state.cfg.jwt_secret)?;
    let r = sqlx::query(
        r#"SELECT c.id, c.username, c."subToken", c."usedTraffic", c."trafficLimit",
                  c."expireAt", c."deviceLimit", c."onHold", c.banned, c."allNodes",
                  p."hwidLimit" AS plan_hwid_limit
           FROM "Client" c
           LEFT JOIN "Plan" p ON p.id = c."planId"
           WHERE c.id = $1"#,
    )
    .bind(&client_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let username: String = r.try_get("username")?;
    let sub_token: String = r.try_get("subToken")?;
    let base_sub = state.cfg.sub_url.trim_end_matches('/');
    let sub_url = format!("{base_sub}/sub/{sub_token}");

    let expire_at: Option<chrono::NaiveDateTime> = r.try_get("expireAt")?;
    let dev_limit = r
        .try_get::<Option<i32>, _>("deviceLimit")?
        .or_else(|| r.try_get::<Option<i32>, _>("plan_hwid_limit").ok().flatten());

    let devices_rows = sqlx::query(
        r#"SELECT id, hwid, os, "osVersion", model, ip, "lastSeenAt"
           FROM "Device" WHERE "clientId" = $1 ORDER BY "lastSeenAt" DESC"#,
    )
    .bind(&client_id)
    .fetch_all(&state.db)
    .await?;

    let devices: Vec<Value> = devices_rows
        .into_iter()
        .filter_map(|d| {
            let ls: chrono::NaiveDateTime = d.try_get("lastSeenAt").ok()?;
            Some(json!({
                "id": d.try_get::<String, _>("id").ok()?,
                "hwid": d.try_get::<String, _>("hwid").ok()?,
                "os": d.try_get::<Option<String>, _>("os").ok().flatten(),
                "osVersion": d.try_get::<Option<String>, _>("osVersion").ok().flatten(),
                "model": d.try_get::<Option<String>, _>("model").ok().flatten(),
                "ip": d.try_get::<Option<String>, _>("ip").ok().flatten(),
                "lastSeenAt": crate::db::ts::format_iso(&ls),
            }))
        })
        .collect();

    let node_rows = sqlx::query(
        r#"SELECT DISTINCT n.id, n.name, n.country, n.status::text AS status, n."lastPingMs"
           FROM "Node" n
           WHERE n.active = true
             AND EXISTS (
               SELECT 1 FROM "Inbound" i
               WHERE i."nodeId" = n.id AND i.enable = true
                 AND (
                   EXISTS (SELECT 1 FROM "ClientInbound" ci WHERE ci."inboundId" = i.id AND ci."clientId" = $1 AND ci.enable = true)
                   OR EXISTS (
                     SELECT 1 FROM "ClientInternalSquad" cis
                     JOIN "InternalSquadInbound" isi ON isi."squadId" = cis."squadId"
                     WHERE isi."inboundId" = i.id AND cis."clientId" = $1
                   )
                 )
             )
           ORDER BY n.name ASC"#,
    )
    .bind(&client_id)
    .fetch_all(&state.db)
    .await?;

    let nodes: Vec<Value> = node_rows
        .into_iter()
        .filter_map(|n| {
            Some(json!({
                "id": n.try_get::<String, _>("id").ok()?,
                "name": n.try_get::<String, _>("name").ok()?,
                "country": n.try_get::<Option<String>, _>("country").ok().flatten(),
                "status": n.try_get::<String, _>("status").ok()?,
                "pingMs": n.try_get::<Option<i32>, _>("lastPingMs").ok().flatten(),
            }))
        })
        .collect();

    let encoded_url = url::form_urlencoded::byte_serialize(sub_url.as_bytes()).collect::<String>();
    let incy_link = encode_incy_crypt1(&sub_url, Some(&username));

    Ok(Json(json!({
        "client": {
            "id": client_id,
            "username": username,
            "usedTraffic": r.try_get::<i64, _>("usedTraffic")?,
            "trafficLimit": r.try_get::<i64, _>("trafficLimit")?,
            "expireAt": expire_at.map(|d| crate::db::ts::format_iso(&d)),
            "deviceLimit": dev_limit,
            "onHold": r.try_get::<Option<bool>, _>("onHold")?.unwrap_or(false),
            "banned": r.try_get::<bool, _>("banned")?,
        },
        "subUrl": sub_url,
        "deepLinks": {
            "happ": format!("happ://add/{sub_url}"),
            "incy": incy_link,
            "hiddify": format!("hiddify://import/{sub_url}"),
            "v2raytun": format!("v2raytun://import/{encoded_url}"),
            "singbox": format!("{sub_url}?format=singbox"),
        },
        "devices": devices,
        "nodes": nodes,
    })))
}

async fn tma_delete_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> AppResult<Json<Value>> {
    let client_id = extract_tma_client_id(&headers, &state.cfg.jwt_secret)?;
    valid_id(&device_id)?;

    // Strict tenant isolation: only delete if device belongs to this TMA client
    let res = sqlx::query(r#"DELETE FROM "Device" WHERE id = $1 AND "clientId" = $2"#)
        .bind(&device_id)
        .bind(&client_id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("Device not found for this account"));
    }
    state.invalidate_derived();
    Ok(ok())
}

async fn tma_diagnose(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let client_id = extract_tma_client_id(&headers, &state.cfg.jwt_secret)?;
    let rows = sqlx::query(
        r#"SELECT DISTINCT n.id, n.name, n.host, n.status::text AS status, n."lastPingMs"
           FROM "Node" n
           WHERE n.active = true
             AND EXISTS (
               SELECT 1 FROM "Inbound" i
               WHERE i."nodeId" = n.id AND i.enable = true
                 AND (
                   EXISTS (SELECT 1 FROM "ClientInbound" ci WHERE ci."inboundId" = i.id AND ci."clientId" = $1 AND ci.enable = true)
                   OR EXISTS (
                     SELECT 1 FROM "ClientInternalSquad" cis
                     JOIN "InternalSquadInbound" isi ON isi."squadId" = cis."squadId"
                     WHERE isi."inboundId" = i.id AND cis."clientId" = $1
                   )
                 )
             )"#,
    )
    .bind(&client_id)
    .fetch_all(&state.db)
    .await?;

    let mut checks = Vec::new();
    let mut best_node: Option<String> = None;
    let mut best_ms = u64::MAX;

    for r in rows {
        let name: String = r.try_get("name")?;
        let host: String = r.try_get("host")?;
        let status: String = r.try_get("status")?;
        let started = std::time::Instant::now();
        let tcp_ok = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::net::TcpStream::connect((host.as_str(), 443)),
        )
        .await
        .map(|res| res.is_ok())
        .unwrap_or(false);
        let rtt = u64::try_from(started.elapsed().as_millis()).unwrap_or(999);
        if tcp_ok && status == "ONLINE" && rtt < best_ms {
            best_ms = rtt;
            best_node = Some(name.clone());
        }
        checks.push(json!({
            "name": name,
            "panelStatus": status,
            "tcp443Ok": tcp_ok,
            "rttMs": rtt,
        }));
    }

    let summary = if let Some(ref best) = best_node {
        format!("Recommended server right now: {best} ({best_ms} ms). If your ISP blocks direct access, update your subscription inside the app.")
    } else {
        "No reachable servers detected by panel right now. Please contact support or try refreshing your subscription.".to_string()
    };

    Ok(Json(json!({
        "summary": summary,
        "recommendedNode": best_node,
        "checks": checks,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TmaIspReportReq {
    isp: String,
    node_id: Option<String>,
    symptom: Option<String>,
}

async fn tma_report_isp(
    State(state): State<AppState>,
    headers: HeaderMap,
    AppJson(body): AppJson<TmaIspReportReq>,
) -> AppResult<Json<Value>> {
    let client_id = extract_tma_client_id(&headers, &state.cfg.jwt_secret)?;
    let isp = body.isp.trim().to_string();
    if isp.is_empty() || isp.len() > 64 {
        return Err(AppError::validation("isp", "ISP name must be 1..=64 chars"));
    }
    if let Some(ref nid) = body.node_id {
        if !nid.trim().is_empty() {
            valid_id(nid.trim())?;
        }
    }

    let c_row = sqlx::query(r#"SELECT username, "subToken" FROM "Client" WHERE id = $1"#)
        .bind(&client_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::not_found("Client not found"))?;
    let username: String = c_row.try_get("username")?;
    let sub_token: String = c_row.try_get("subToken")?;

    let target_node = if let Some(ref nid) = body.node_id.filter(|s| !s.trim().is_empty()) {
        sqlx::query(r#"SELECT id, name, host FROM "Node" WHERE id = $1"#)
            .bind(nid.trim())
            .fetch_optional(&state.db)
            .await?
    } else {
        sqlx::query(
            r#"SELECT DISTINCT n.id, n.name, n.host
               FROM "Node" n
               WHERE n.active = true
                 AND EXISTS (
                   SELECT 1 FROM "Inbound" i
                   WHERE i."nodeId" = n.id AND i.enable = true
                     AND (
                       EXISTS (SELECT 1 FROM "ClientInbound" ci WHERE ci."inboundId" = i.id AND ci."clientId" = $1 AND ci.enable = true)
                       OR EXISTS (
                         SELECT 1 FROM "ClientInternalSquad" cis
                         JOIN "InternalSquadInbound" isi ON isi."squadId" = cis."squadId"
                         WHERE isi."inboundId" = i.id AND cis."clientId" = $1
                       )
                     )
                 )
               ORDER BY n.name ASC LIMIT 1"#,
        )
        .bind(&client_id)
        .fetch_optional(&state.db)
        .await?
    };

    let (node_id, node_name, node_host) = if let Some(nr) = target_node {
        (
            Some(nr.try_get::<String, _>("id")?),
            Some(nr.try_get::<String, _>("name")?),
            nr.try_get::<String, _>("host")?,
        )
    } else {
        (None, None, "unknown".to_string())
    };

    let symptom = body
        .symptom
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("cant_connect");
    let status = if symptom == "slow" { "DEGRADED" } else { "L3_DROP" };
    let now = crate::db::now();
    let report_id = crate::db::new_id();

    let _ = sqlx::query(
        r#"INSERT INTO "ProbeReport"
           (id, "probeSource", asn, isp, country, regime, "targetNodeId", "targetHost", status, "rttMs", "viableCarriers", "rawReport", "createdAt")
           VALUES ($1, 'tma-user', NULL, $2, 'RU', 'L3_BLOCK', $3, $4, $5, NULL, '[]'::jsonb, $6, $7)"#,
    )
    .bind(&report_id)
    .bind(&isp)
    .bind(&node_id)
    .bind(&node_host)
    .bind(status)
    .bind(json!({ "clientId": client_id, "username": username, "symptom": symptom }))
    .bind(now)
    .execute(&state.db)
    .await;

    if let Some(ref nid) = node_id {
        let _ = sqlx::query(
            r#"UPDATE "ProbeFailoverRule"
               SET active = true, "autoTriggered" = true, "lastTriggeredAt" = $1, "updatedAt" = $1
               WHERE enabled = true AND "blockedNodeId" = $2
                 AND ("matchIsp" IS NULL OR "matchIsp" = '' OR lower($3) LIKE '%' || lower("matchIsp") || '%')"#,
        )
        .bind(now)
        .bind(nid)
        .bind(&isp)
        .execute(&state.db)
        .await;
    }
    state.invalidate_derived();

    let _ = crate::services::notification_service::push(
        &state,
        crate::db::enums::NotificationType::Warning,
        "Client ISP Block Report",
        &format!(
            "User '{username}' reported {symptom} on ISP '{isp}' (node: {})",
            node_name.as_deref().unwrap_or("-")
        ),
        true,
    )
    .await;

    let base_sub = state.cfg.sub_url.trim_end_matches('/');
    let encoded_isp: String = url::form_urlencoded::byte_serialize(isp.as_bytes()).collect();
    let isp_sub_url = format!("{base_sub}/sub/{sub_token}?isp={encoded_isp}");

    Ok(Json(json!({
        "recorded": true,
        "isp": isp,
        "ispSubUrl": isp_sub_url,
        "happUrl": format!("happ://add/{isp_sub_url}"),
        "recommendedServer": node_name,
        "message": format!("Отчёт по оператору {isp} записан. Обновите подписку по новой ссылке — резервные релей-профили автоматически подняты вверх."),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webapp_init_data_hmac_verifies_valid_payload_and_rejects_tamper() {
        let bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11";
        let now = chrono::Utc::now().timestamp();
        let user_json = r#"{"id":99887766,"first_name":"Alice"}"#;

        let mut pairs = vec![
            ("auth_date".to_string(), now.to_string()),
            ("user".to_string(), user_json.to_string()),
        ];
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let dcs = pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n");

        let mut sec = HmacSha256::new_from_slice(b"WebAppData").unwrap();
        sec.update(bot_token.as_bytes());
        let key = sec.finalize().into_bytes();

        let mut mac = HmacSha256::new_from_slice(&key).unwrap();
        mac.update(dcs.as_bytes());
        let hash = hex::encode(mac.finalize().into_bytes());

        let init_data = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("auth_date", &now.to_string())
            .append_pair("user", user_json)
            .append_pair("hash", &hash)
            .finish();

        assert_eq!(verify_webapp_init_data(&init_data, bot_token, 86_400), Some(99887766));
        assert_eq!(verify_webapp_init_data(&init_data, "wrong-token", 86_400), None);
    }
}
