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
        .route("/node-health", get(get_node_health))
        .route("/ru-check", post(run_ru_check))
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

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuCheckReq {
    node_id: Option<String>,
}

const RU_CHECK_NODES: [&str; 5] = [
    "ru1.node.check-host.net",
    "ru2.node.check-host.net",
    "ru3.node.check-host.net",
    "ru4.node.check-host.net",
    "ru5.node.check-host.net",
];

pub(crate) async fn compute_node_ru_health_map(
    db: &sqlx::PgPool,
) -> AppResult<std::collections::HashMap<String, Value>> {
    use std::collections::{HashMap, HashSet};

    let cutoff = crate::db::now() - chrono::Duration::hours(48);
    let rows = sqlx::query(
        r#"SELECT "targetNodeId", "probeSource", isp, status, "createdAt"
           FROM "ProbeReport"
           WHERE "targetNodeId" IS NOT NULL AND "createdAt" >= $1
           ORDER BY "createdAt" DESC"#,
    )
    .bind(cutoff)
    .fetch_all(db)
    .await?;

    struct Agg {
        ok_count: usize,
        blocked_count: usize,
        blocked_isps: Vec<String>,
        last_checked: Option<chrono::NaiveDateTime>,
        seen_vantages: HashSet<String>,
    }

    let mut by_node: HashMap<String, Agg> = HashMap::new();
    for r in rows {
        let Ok(node_id) = r.try_get::<String, _>("targetNodeId") else {
            continue;
        };
        let source: String = r.try_get("probeSource").unwrap_or_default();
        let isp: Option<String> = r.try_get("isp").ok().flatten();
        let status: String = r.try_get("status").unwrap_or_default();
        let created: chrono::NaiveDateTime = match r.try_get("createdAt") {
            Ok(c) => c,
            Err(_) => continue,
        };
        let vantage_label = isp
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&source)
            .to_string();
        let vantage_key = format!("{}|{}", source.to_ascii_lowercase(), vantage_label.to_ascii_lowercase());

        let agg = by_node.entry(node_id).or_insert_with(|| Agg {
            ok_count: 0,
            blocked_count: 0,
            blocked_isps: Vec::new(),
            last_checked: Some(created),
            seen_vantages: HashSet::new(),
        });
        if !agg.seen_vantages.insert(vantage_key) {
            continue;
        }
        if is_blocking_status(&status) {
            agg.blocked_count += 1;
            if !agg.blocked_isps.contains(&vantage_label) {
                agg.blocked_isps.push(vantage_label);
            }
        } else {
            agg.ok_count += 1;
        }
    }

    let mut out = HashMap::new();
    for (node_id, agg) in by_node {
        let total = agg.ok_count + agg.blocked_count;
        let verdict = if total == 0 {
            "UNKNOWN"
        } else if agg.ok_count == 0 && agg.blocked_count > 0 {
            "BLOCKED"
        } else if agg.blocked_count > 0 {
            "DEGRADED"
        } else {
            "OK"
        };
        out.insert(
            node_id,
            json!({
                "okCount": agg.ok_count,
                "blockedCount": agg.blocked_count,
                "totalCount": total,
                "verdict": verdict,
                "blockedIsps": agg.blocked_isps,
                "lastCheckedAt": agg.last_checked.map(|dt| crate::db::ts::format_iso(&dt)),
            }),
        );
    }
    Ok(out)
}

async fn get_node_health(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let health_map = compute_node_ru_health_map(&state.db).await?;
    let node_rows = sqlx::query(
        r#"SELECT id, name, host, status::text AS status
           FROM "Node" WHERE active = true ORDER BY name ASC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut nodes = Vec::with_capacity(node_rows.len());
    for nr in node_rows {
        let id: String = nr.try_get("id")?;
        let name: String = nr.try_get("name")?;
        let host: String = nr.try_get("host")?;
        let panel_status: String = nr.try_get("status")?;
        let h = health_map.get(&id).cloned().unwrap_or_else(|| {
            json!({
                "okCount": 0,
                "blockedCount": 0,
                "totalCount": 0,
                "verdict": "UNKNOWN",
                "blockedIsps": [],
                "lastCheckedAt": Value::Null,
            })
        });
        nodes.push(json!({
            "nodeId": id,
            "nodeName": name,
            "host": host,
            "panelStatus": panel_status,
            "okCount": h["okCount"],
            "blockedCount": h["blockedCount"],
            "totalCount": h["totalCount"],
            "verdict": h["verdict"],
            "blockedIsps": h["blockedIsps"],
            "lastCheckedAt": h["lastCheckedAt"],
        }));
    }

    Ok(Json(json!({ "nodes": nodes })))
}

async fn run_ru_check(
    State(state): State<AppState>,
    user: AuthUser,
    body: axum::body::Bytes,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let req: RuCheckReq = if body.is_empty() {
        RuCheckReq::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| AppError::bad_request(format!("Invalid JSON body: {e}")))?
    };
    let target_node_id = req
        .node_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref nid) = target_node_id {
        valid_id(nid)?;
    }

    let nodes = if let Some(ref nid) = target_node_id {
        sqlx::query(r#"SELECT id, name, host FROM "Node" WHERE id = $1 AND active = true"#)
            .bind(nid)
            .fetch_all(&state.db)
            .await?
    } else {
        sqlx::query(r#"SELECT id, name, host FROM "Node" WHERE active = true ORDER BY name ASC LIMIT 12"#)
            .fetch_all(&state.db)
            .await?
    };

    if nodes.is_empty() {
        return Err(AppError::not_found("No active nodes found to check"));
    }

    struct PendingCheck {
        node_id: String,
        node_name: String,
        host: String,
        request_id: String,
    }

    let node_params = RU_CHECK_NODES
        .iter()
        .map(|n| format!("node={n}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut pending = Vec::new();
    let mut results_summary = Vec::new();

    for nr in &nodes {
        let node_id: String = nr.try_get("id")?;
        let node_name: String = nr.try_get("name")?;
        let host: String = nr.try_get("host")?;
        let clean_host = host.trim().trim_matches(|c| c == '[' || c == ']');
        if clean_host.is_empty() {
            continue;
        }
        let target = format!("{clean_host}:443");
        let url = format!("https://check-host.net/check-tcp?host={target}&{node_params}");
        let req = state
            .http_client
            .get(&url)
            .header("Accept", "application/json")
            .header("User-Agent", "mypanel3-ru-probe/1.0")
            .timeout(std::time::Duration::from_secs(7));
        if let Ok(resp) = req.send().await {
            if let Ok(json_val) = resp.json::<Value>().await {
                if let Some(rid) = json_val.get("request_id").and_then(Value::as_str) {
                    pending.push(PendingCheck {
                        node_id,
                        node_name,
                        host: clean_host.to_string(),
                        request_id: rid.to_string(),
                    });
                    continue;
                }
            }
        }
        results_summary.push(json!({
            "nodeId": node_id,
            "nodeName": node_name,
            "host": clean_host,
            "okCount": 0,
            "blockedCount": 0,
            "totalCount": 0,
            "verdict": "PROBE_ERROR",
        }));
    }

    if !pending.is_empty() {
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    }

    let now = crate::db::now();
    for p in pending {
        let res_url = format!("https://check-host.net/check-result/{}", p.request_id);
        let resp = match state
            .http_client
            .get(&res_url)
            .header("Accept", "application/json")
            .header("User-Agent", "mypanel3-ru-probe/1.0")
            .timeout(std::time::Duration::from_secs(7))
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => {
                results_summary.push(json!({
                    "nodeId": p.node_id,
                    "nodeName": p.node_name,
                    "host": p.host,
                    "okCount": 0,
                    "blockedCount": 0,
                    "totalCount": 0,
                    "verdict": "PROBE_ERROR",
                }));
                continue;
            }
        };

        let map_val = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
        let mut ok_count = 0usize;
        let mut blocked_count = 0usize;
        let mut vantage_details = Vec::new();

        if let Some(obj) = map_val.as_object() {
            for (vantage, val) in obj {
                let first = val.as_array().and_then(|arr| arr.first());
                let is_ok = first.is_some_and(|item| item.get("address").is_some());
                let rtt_ms = first
                    .and_then(|item| item.get("time"))
                    .and_then(Value::as_f64)
                    .map(|secs| (secs * 1000.0 * 10.0).round() / 10.0);
                let status = if is_ok { "OK" } else { "L3_DROP" };
                if is_ok {
                    ok_count += 1;
                } else {
                    blocked_count += 1;
                }

                let isp_label = format!("check-host/{}", vantage.split('.').next().unwrap_or(vantage));
                let report_id = crate::db::new_id();
                let target_host = format!("{}:443", p.host);
                let _ = sqlx::query(
                    r#"INSERT INTO "ProbeReport"
                       (id, "probeSource", asn, isp, country, regime, "targetNodeId", "targetHost", status, "rttMs", "viableCarriers", "rawReport", "createdAt")
                       VALUES ($1, 'check-host-ru', NULL, $2, 'RU', $3, $4, $5, $6, $7, '[]'::jsonb, $8, $9)"#,
                )
                .bind(&report_id)
                .bind(&isp_label)
                .bind(if is_ok { "OPEN" } else { "L3_BLOCK" })
                .bind(&p.node_id)
                .bind(&target_host)
                .bind(status)
                .bind(rtt_ms)
                .bind(val)
                .bind(now)
                .execute(&state.db)
                .await;

                vantage_details.push(json!({
                    "vantage": vantage,
                    "status": status,
                    "rttMs": rtt_ms,
                }));
            }
        }

        if blocked_count >= 2 {
            let _ = sqlx::query(
                r#"UPDATE "ProbeFailoverRule"
                   SET active = true, "autoTriggered" = true, "lastTriggeredAt" = $1, "updatedAt" = $1
                   WHERE enabled = true AND "blockedNodeId" = $2"#,
            )
            .bind(now)
            .bind(&p.node_id)
            .execute(&state.db)
            .await;

            notification_service::push(
                &state,
                NotificationType::Warning,
                "RU Reachability Degraded",
                &format!(
                    "Node '{}' ({}) failed TCP:443 check from {}/{} Russian vantage points.",
                    p.node_name,
                    p.host,
                    blocked_count,
                    ok_count + blocked_count
                ),
                true,
            )
            .await;
        }

        let total = ok_count + blocked_count;
        let verdict = if total == 0 {
            "UNKNOWN"
        } else if ok_count == 0 && blocked_count > 0 {
            "BLOCKED"
        } else if blocked_count > 0 {
            "DEGRADED"
        } else {
            "OK"
        };

        results_summary.push(json!({
            "nodeId": p.node_id,
            "nodeName": p.node_name,
            "host": p.host,
            "okCount": ok_count,
            "blockedCount": blocked_count,
            "totalCount": total,
            "verdict": verdict,
            "vantages": vantage_details,
        }));
    }

    state.invalidate_derived();
    Ok(Json(json!({
        "checkedNodes": results_summary.len(),
        "results": results_summary,
    })))
}
