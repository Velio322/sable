use crate::api::common::{ok, valid_id, AppJson};
use crate::auth::crypto::ct_eq;
use crate::auth::extract::AuthUser;
use crate::db::enums::NotificationType;
use crate::error::{AppError, AppResult};
use crate::services::notification_service;
use crate::state::AppState;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::{request::Parts, HeaderMap};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ingest", post(ingest_probe))
        .route("/matrix", get(get_matrix))
        .route("/token", get(get_probe_token).post(rotate_probe_token))
        .route(
            "/failover-rules",
            get(list_failover_rules).post(create_failover_rule),
        )
        .route("/failover-rules/{id}", delete(delete_failover_rule))
        .route("/failover-rules/{id}/toggle", post(toggle_failover_rule))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProbeResultInput {
    group: Option<String>,
    target: String,
    status: String,
    rtt_ms: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProbeVerdictInput {
    regime: Option<String>,
    viable_carriers: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProbeIngestReq {
    probe_source: Option<String>,
    asn: Option<String>,
    isp: Option<String>,
    country: Option<String>,
    target_node_id: Option<String>,
    verdict: Option<ProbeVerdictInput>,
    results: Option<Vec<ProbeResultInput>>,
    #[serde(flatten)]
    extra: Value,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateFailoverRuleReq {
    name: String,
    match_asn: Option<String>,
    match_isp: Option<String>,
    blocked_node_id: String,
    fallback_relay_id: Option<String>,
    fallback_host_tag: Option<String>,
    enabled: Option<bool>,
}

fn random_probe_token() -> String {
    format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
}

struct MaybeAuthUser(Option<AuthUser>);

impl FromRequestParts<AppState> for MaybeAuthUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        Ok(Self(AuthUser::from_request_parts(parts, state).await.ok()))
    }
}

async fn ensure_probe_token(state: &AppState) -> AppResult<String> {
    if let Some(val) = sqlx::query_scalar::<_, Value>(
        r#"SELECT value FROM "SystemSetting" WHERE key = 'probe_ingest_token'"#,
    )
    .fetch_optional(&state.db)
    .await?
    {
        if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(s.to_string());
        }
    }
    let tok = random_probe_token();
    sqlx::query(
        r#"INSERT INTO "SystemSetting" (key, value, "updatedAt")
           VALUES ('probe_ingest_token', $1, $2)
           ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, "updatedAt" = EXCLUDED."updatedAt""#,
    )
    .bind(json!(tok))
    .bind(crate::db::now())
    .execute(&state.db)
    .await?;
    Ok(tok)
}

async fn get_probe_token(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let token = ensure_probe_token(&state).await?;
    let panel_url = state.cfg.api_url.trim_end_matches('/');
    let cli_example = format!(
        "python3 sable_probe.py --exit-host <NODE_IP>:443 --json /tmp/probe.json && curl -sS -X POST \"{panel_url}/api/v1/probes/ingest\" -H \"x-probe-token: {token}\" -H \"Content-Type: application/json\" --data-binary @/tmp/probe.json"
    );
    Ok(Json(json!({
        "token": token,
        "ingestUrl": format!("{panel_url}/api/v1/probes/ingest"),
        "cliExample": cli_example,
    })))
}

async fn rotate_probe_token(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let token = random_probe_token();
    sqlx::query(
        r#"INSERT INTO "SystemSetting" (key, value, "updatedAt")
           VALUES ('probe_ingest_token', $1, $2)
           ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, "updatedAt" = EXCLUDED."updatedAt""#,
    )
    .bind(json!(token))
    .bind(crate::db::now())
    .execute(&state.db)
    .await?;
    let panel_url = state.cfg.api_url.trim_end_matches('/');
    Ok(Json(json!({
        "token": token,
        "ingestUrl": format!("{panel_url}/api/v1/probes/ingest"),
    })))
}

fn is_blocking_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_uppercase().as_str(),
        "L3_DROP" | "L7_FREEZE" | "L7_RST" | "TCP_REFUSED" | "UDP_DROP" | "TLS_ERR"
    ) || status.to_ascii_uppercase().starts_with("L7_FREEZE")
}

async fn ingest_probe(
    State(state): State<AppState>,
    headers: HeaderMap,
    MaybeAuthUser(maybe_user): MaybeAuthUser,
    AppJson(body): AppJson<ProbeIngestReq>,
) -> AppResult<Json<Value>> {
    let mut authorized = maybe_user.is_some_and(|u| u.is_admin());
    if !authorized {
        if let Some(hdr) = headers.get("x-probe-token").and_then(|v| v.to_str().ok()) {
            let expected = ensure_probe_token(&state).await?;
            if ct_eq(hdr.trim(), &expected) {
                authorized = true;
            }
        }
    }
    if !authorized {
        return Err(AppError::unauthorized("Admin auth or valid x-probe-token required"));
    }

    let source = body
        .probe_source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("sable-probe")
        .to_string();
    let asn = body.asn.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string);
    let isp = body.isp.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string);
    let country = body
        .country
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let regime = body
        .verdict
        .as_ref()
        .and_then(|v| v.regime.as_deref())
        .unwrap_or("UNKNOWN")
        .to_string();
    let carriers = body
        .verdict
        .as_ref()
        .and_then(|v| v.viable_carriers.as_ref())
        .cloned()
        .unwrap_or_default();

    let nodes = sqlx::query(r#"SELECT id, name, host FROM "Node" WHERE active = true"#)
        .fetch_all(&state.db)
        .await?;
    let node_list: Vec<(String, String, String)> = nodes
        .into_iter()
        .filter_map(|r| {
            Some((
                r.try_get::<String, _>("id").ok()?,
                r.try_get::<String, _>("name").ok()?,
                r.try_get::<String, _>("host").ok()?,
            ))
        })
        .collect();

    let results = body.results.unwrap_or_default();
    let mut inserted = 0usize;
    let mut triggered_rules = 0usize;
    let now = crate::db::now();

    for res in &results {
        let host_only = res
            .target
            .split(':')
            .next()
            .unwrap_or(&res.target)
            .trim()
            .to_string();
        let matched_node_id = body.target_node_id.clone().or_else(|| {
            node_list
                .iter()
                .find(|(_, name, host)| host.eq_ignore_ascii_case(&host_only) || name.eq_ignore_ascii_case(&host_only))
                .map(|(id, _, _)| id.clone())
        });
        if matched_node_id.is_none() && res.group.as_deref() == Some("baseline") && !is_blocking_status(&res.status) {
            // Avoid flooding DB with unrelated baseline targets unless node-matched or explicitly failing
            continue;
        }

        let report_id = crate::db::new_id();
        sqlx::query(
            r#"INSERT INTO "ProbeReport"
               (id, "probeSource", asn, isp, country, regime, "targetNodeId", "targetHost", status, "rttMs", "viableCarriers", "rawReport", "createdAt")
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"#,
        )
        .bind(&report_id)
        .bind(&source)
        .bind(&asn)
        .bind(&isp)
        .bind(&country)
        .bind(&regime)
        .bind(&matched_node_id)
        .bind(&res.target)
        .bind(&res.status)
        .bind(res.rtt_ms)
        .bind(json!(carriers))
        .bind(&body.extra)
        .bind(now)
        .execute(&state.db)
        .await?;
        inserted += 1;

        if let Some(ref node_id) = matched_node_id {
            if is_blocking_status(&res.status) {
                let updated = sqlx::query(
                    r#"UPDATE "ProbeFailoverRule"
                       SET active = true, "autoTriggered" = true, "lastTriggeredAt" = $1, "updatedAt" = $1
                       WHERE enabled = true AND "blockedNodeId" = $2
                         AND ("matchAsn" IS NULL OR "matchAsn" = '' OR lower("matchAsn") = lower(COALESCE($3, '')))
                         AND ("matchIsp" IS NULL OR "matchIsp" = '' OR lower(COALESCE($4, '')) LIKE '%' || lower("matchIsp") || '%')"#,
                )
                .bind(now)
                .bind(node_id)
                .bind(&asn)
                .bind(&isp)
                .execute(&state.db)
                .await?;
                if updated.rows_affected() > 0 {
                    triggered_rules += usize::try_from(updated.rows_affected()).unwrap_or(0);
                    state.invalidate_derived();
                }

                notification_service::push(
                    &state,
                    NotificationType::Warning,
                    "DPI/ASN Block Detected",
                    &format!(
                        "Probe '{source}' ({}/{}) reported {} for {}",
                        asn.as_deref().unwrap_or("-"),
                        isp.as_deref().unwrap_or("-"),
                        res.status,
                        res.target
                    ),
                    true,
                )
                .await;
            }
        }
    }

    Ok(Json(json!({
        "ingested": inserted,
        "triggeredFailoverRules": triggered_rules,
    })))
}

async fn get_matrix(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let reports = sqlx::query(
        r#"SELECT p.id, p."probeSource", p.asn, p.isp, p.country, p.regime,
                  p."targetNodeId", n.name AS node_name, p."targetHost", p.status,
                  p."rttMs", p."viableCarriers", p."createdAt"
           FROM "ProbeReport" p
           LEFT JOIN "Node" n ON n.id = p."targetNodeId"
           ORDER BY p."createdAt" DESC
           LIMIT 100"#,
    )
    .fetch_all(&state.db)
    .await?;

    let matrix_rows = sqlx::query(
        r#"SELECT DISTINCT ON (COALESCE(p.asn, p."probeSource"), COALESCE(p."targetNodeId", p."targetHost"))
                  COALESCE(p.asn, p."probeSource") AS source_key,
                  p."probeSource", p.asn, p.isp, p."targetNodeId", n.name AS node_name,
                  p."targetHost", p.status, p."rttMs", p.regime, p."createdAt"
           FROM "ProbeReport" p
           LEFT JOIN "Node" n ON n.id = p."targetNodeId"
           ORDER BY COALESCE(p.asn, p."probeSource"), COALESCE(p."targetNodeId", p."targetHost"), p."createdAt" DESC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let recent: Vec<Value> = reports
        .into_iter()
        .filter_map(|r| {
            let created: chrono::NaiveDateTime = r.try_get("createdAt").ok()?;
            Some(json!({
                "id": r.try_get::<String, _>("id").ok()?,
                "probeSource": r.try_get::<String, _>("probeSource").ok()?,
                "asn": r.try_get::<Option<String>, _>("asn").ok().flatten(),
                "isp": r.try_get::<Option<String>, _>("isp").ok().flatten(),
                "country": r.try_get::<Option<String>, _>("country").ok().flatten(),
                "regime": r.try_get::<String, _>("regime").ok()?,
                "targetNodeId": r.try_get::<Option<String>, _>("targetNodeId").ok().flatten(),
                "nodeName": r.try_get::<Option<String>, _>("node_name").ok().flatten(),
                "targetHost": r.try_get::<String, _>("targetHost").ok()?,
                "status": r.try_get::<String, _>("status").ok()?,
                "rttMs": r.try_get::<Option<f64>, _>("rttMs").ok().flatten(),
                "createdAt": crate::db::ts::format_iso(&created),
            }))
        })
        .collect();

    let matrix: Vec<Value> = matrix_rows
        .into_iter()
        .filter_map(|r| {
            let status: String = r.try_get("status").ok()?;
            let created: chrono::NaiveDateTime = r.try_get("createdAt").ok()?;
            Some(json!({
                "sourceKey": r.try_get::<String, _>("source_key").ok()?,
                "probeSource": r.try_get::<String, _>("probeSource").ok()?,
                "asn": r.try_get::<Option<String>, _>("asn").ok().flatten(),
                "isp": r.try_get::<Option<String>, _>("isp").ok().flatten(),
                "targetNodeId": r.try_get::<Option<String>, _>("targetNodeId").ok().flatten(),
                "nodeName": r.try_get::<Option<String>, _>("node_name").ok().flatten(),
                "targetHost": r.try_get::<String, _>("targetHost").ok()?,
                "status": status,
                "blocked": is_blocking_status(&status),
                "rttMs": r.try_get::<Option<f64>, _>("rttMs").ok().flatten(),
                "regime": r.try_get::<String, _>("regime").ok()?,
                "lastSeenAt": crate::db::ts::format_iso(&created),
            }))
        })
        .collect();

    Ok(Json(json!({
        "matrix": matrix,
        "recentReports": recent,
    })))
}

async fn list_failover_rules(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let rows = sqlx::query(
        r#"SELECT f.id, f.name, f."matchAsn", f."matchIsp", f."blockedNodeId",
                  bn.name AS blocked_node_name, f."fallbackRelayId", sr.name AS relay_name,
                  f."fallbackHostTag", f."autoTriggered", f.active, f.enabled, f."lastTriggeredAt"
           FROM "ProbeFailoverRule" f
           JOIN "Node" bn ON bn.id = f."blockedNodeId"
           LEFT JOIN "SniRelay" sr ON sr.id = f."fallbackRelayId"
           ORDER BY f."createdAt" DESC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let last_ts: Option<chrono::NaiveDateTime> = r.try_get("lastTriggeredAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "name": r.try_get::<String, _>("name")?,
            "matchAsn": r.try_get::<Option<String>, _>("matchAsn")?,
            "matchIsp": r.try_get::<Option<String>, _>("matchIsp")?,
            "blockedNodeId": r.try_get::<String, _>("blockedNodeId")?,
            "blockedNodeName": r.try_get::<String, _>("blocked_node_name")?,
            "fallbackRelayId": r.try_get::<Option<String>, _>("fallbackRelayId")?,
            "fallbackRelayName": r.try_get::<Option<String>, _>("relay_name")?,
            "fallbackHostTag": r.try_get::<Option<String>, _>("fallbackHostTag")?,
            "autoTriggered": r.try_get::<bool, _>("autoTriggered")?,
            "active": r.try_get::<bool, _>("active")?,
            "enabled": r.try_get::<bool, _>("enabled")?,
            "lastTriggeredAt": last_ts.map(|t| crate::db::ts::format_iso(&t)),
        }));
    }
    Ok(Json(out))
}

async fn create_failover_rule(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<CreateFailoverRuleReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&body.blocked_node_id)?;
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::validation("name", "Rule name is required"));
    }
    if let Some(ref rid) = body.fallback_relay_id {
        if !rid.trim().is_empty() {
            valid_id(rid.trim())?;
        }
    }
    let id = crate::db::new_id();
    let now = crate::db::now();
    sqlx::query(
        r#"INSERT INTO "ProbeFailoverRule"
           (id, name, "matchAsn", "matchIsp", "blockedNodeId", "fallbackRelayId", "fallbackHostTag", enabled, "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(body.match_asn.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(body.match_isp.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(&body.blocked_node_id)
    .bind(body.fallback_relay_id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(body.fallback_host_tag.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(body.enabled.unwrap_or(true))
    .bind(now)
    .execute(&state.db)
    .await?;

    state.invalidate_derived();
    Ok(Json(json!({ "id": id, "name": name })))
}

async fn delete_failover_rule(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    sqlx::query(r#"DELETE FROM "ProbeFailoverRule" WHERE id = $1"#)
        .bind(&id)
        .execute(&state.db)
        .await?;
    state.invalidate_derived();
    Ok(ok())
}

async fn toggle_failover_rule(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let row = sqlx::query(
        r#"UPDATE "ProbeFailoverRule"
           SET active = NOT active, "updatedAt" = $1
           WHERE id = $2
           RETURNING active"#,
    )
    .bind(crate::db::now())
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Failover rule not found"))?;
    state.invalidate_derived();
    Ok(Json(json!({ "active": row.try_get::<bool, _>("active")? })))
}
