use crate::api::common::{valid_id, OptionalJson};
use crate::audit::{self, AuditEntry};
use crate::auth::crypto::sha256_hex;
use crate::auth::extract::AuthUser;
use crate::error::{AppError, AppResult};
use crate::net::{user_agent, ClientIp};
use crate::services::{e2e_probe, node_config, outbox};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::{HashMap, HashSet};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/{id}/revisions", get(list_revisions))
        .route("/{id}/revisions/{rev_id}", get(get_revision_diff))
        .route("/{id}/revisions/{rev_id}/rollback", post(rollback_revision))
        .route("/{id}/canary-apply", post(canary_apply))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CanaryApplyReq {
    auto_rollback: Option<bool>,
}

/// Captures an immutable node config snapshot whenever the computed configuration hash changes.
pub async fn record_node_revision(
    state: &AppState,
    node_id: &str,
    actor_id: Option<&str>,
    actor_name: Option<&str>,
    reason: &str,
    canary_status: &str,
    canary_detail: Option<&str>,
) -> AppResult<Option<String>> {
    let inbounds = node_config::build(state, node_id).await?;
    let routing = node_config::build_routing_rules(state, node_id).await?;
    let xray_profile = node_config::build_xray_profile(state, node_id).await?;

    // Store full Inbound table rows (with tags/settings/stream/routing/enable) so rollback restores exact definitions
    let raw_inbounds = sqlx::query(
        r#"SELECT id, protocol::text AS protocol, tag, port, listen, settings, stream, routing, sniffing, remark, enable
           FROM "Inbound" WHERE "nodeId" = $1 ORDER BY port ASC, id ASC"#,
    )
    .bind(node_id)
    .fetch_all(&state.db)
    .await?;

    let mut snap_inbounds = Vec::with_capacity(raw_inbounds.len());
    for r in raw_inbounds {
        snap_inbounds.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "protocol": r.try_get::<String, _>("protocol")?,
            "tag": r.try_get::<String, _>("tag")?,
            "port": r.try_get::<i32, _>("port")?,
            "listen": r.try_get::<String, _>("listen")?,
            "settings": r.try_get::<Value, _>("settings")?,
            "stream": r.try_get::<Value, _>("stream")?,
            "routing": r.try_get::<Value, _>("routing")?,
            "sniffing": r.try_get::<bool, _>("sniffing")?,
            "remark": r.try_get::<Option<String>, _>("remark")?,
            "enable": r.try_get::<bool, _>("enable")?,
        }));
    }

    let hash_input = serde_json::to_string(&(&inbounds, &routing, &xray_profile, &snap_inbounds))
        .unwrap_or_default();
    let config_hash = sha256_hex(&hash_input);

    let latest = sqlx::query(
        r#"SELECT id, "configHash", revision
           FROM "NodeConfigRevision"
           WHERE "nodeId" = $1
           ORDER BY revision DESC LIMIT 1"#,
    )
    .bind(node_id)
    .fetch_optional(&state.db)
    .await?;

    let mut next_rev = 1;
    if let Some(ref l) = latest {
        let prev_hash: String = l.try_get("configHash")?;
        let prev_rev: i32 = l.try_get("revision")?;
        if prev_hash == config_hash {
            return Ok(None);
        }
        next_rev = prev_rev + 1;
    }

    let rev_id = crate::db::new_id();
    sqlx::query(
        r#"INSERT INTO "NodeConfigRevision"
           (id, "nodeId", revision, "actorId", "actorName", reason, "configHash",
            "inboundsSnapshot", "routingSnapshot", "xrayProfileSnapshot", "canaryStatus", "canaryDetail", "createdAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"#,
    )
    .bind(&rev_id)
    .bind(node_id)
    .bind(next_rev)
    .bind(actor_id)
    .bind(actor_name)
    .bind(reason)
    .bind(&config_hash)
    .bind(Value::Array(snap_inbounds))
    .bind(serde_json::to_value(&routing).unwrap_or_else(|_| json!([])))
    .bind(xray_profile)
    .bind(canary_status)
    .bind(canary_detail)
    .bind(crate::db::now())
    .execute(&state.db)
    .await?;

    // Prune keeping newest 50 snapshots per node
    let _ = sqlx::query(
        r#"DELETE FROM "NodeConfigRevision"
           WHERE "nodeId" = $1
             AND id NOT IN (
               SELECT id FROM "NodeConfigRevision"
               WHERE "nodeId" = $1 ORDER BY revision DESC LIMIT 50
             )"#,
    )
    .bind(node_id)
    .execute(&state.db)
    .await;

    Ok(Some(rev_id))
}

async fn list_revisions(
    State(state): State<AppState>,
    user: AuthUser,
    Path(node_id): Path<String>,
) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    valid_id(&node_id)?;
    let rows = sqlx::query(
        r#"SELECT id, revision, "actorId", "actorName", reason, "configHash",
                  "canaryStatus", "canaryDetail", "createdAt",
                  jsonb_array_length("inboundsSnapshot") AS inbound_count
           FROM "NodeConfigRevision"
           WHERE "nodeId" = $1
           ORDER BY revision DESC
           LIMIT 50"#,
    )
    .bind(&node_id)
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let created: chrono::NaiveDateTime = r.try_get("createdAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "revision": r.try_get::<i32, _>("revision")?,
            "actorId": r.try_get::<Option<String>, _>("actorId")?,
            "actorName": r.try_get::<Option<String>, _>("actorName")?,
            "reason": r.try_get::<Option<String>, _>("reason")?,
            "configHash": r.try_get::<String, _>("configHash")?,
            "canaryStatus": r.try_get::<String, _>("canaryStatus")?,
            "canaryDetail": r.try_get::<Option<String>, _>("canaryDetail")?,
            "inboundCount": r.try_get::<i32, _>("inbound_count").unwrap_or(0),
            "createdAt": crate::db::ts::format_iso(&created),
        }));
    }
    Ok(Json(out))
}

fn compute_line_diff(before: &str, after: &str) -> Vec<Value> {
    let a_lines: Vec<&str> = before.lines().collect();
    let b_lines: Vec<&str> = after.lines().collect();
    let n = a_lines.len();
    let m = b_lines.len();

    // Guard DP memory on unusually large snapshots (> 1400 lines on either side)
    if n > 1400 || m > 1400 {
        let b_set: HashSet<&str> = b_lines.iter().copied().collect();
        let a_set: HashSet<&str> = a_lines.iter().copied().collect();
        let mut diff = Vec::new();
        for (idx, line) in a_lines.iter().enumerate() {
            if !b_set.contains(line) {
                diff.push(json!({ "kind": "removed", "oldLine": idx + 1, "newLine": Value::Null, "line": line }));
            }
        }
        for (idx, line) in b_lines.iter().enumerate() {
            if !a_set.contains(line) {
                diff.push(json!({ "kind": "added", "oldLine": Value::Null, "newLine": idx + 1, "line": line }));
            }
        }
        return diff;
    }

    // Standard bottom-up LCS DP
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a_lines[i] == b_lines[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    #[derive(Clone)]
    struct RawOp<'a> {
        kind: &'static str,
        old_line: Option<usize>,
        new_line: Option<usize>,
        line: &'a str,
    }

    let mut ops: Vec<RawOp<'_>> = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if a_lines[i] == b_lines[j] {
            ops.push(RawOp { kind: "context", old_line: Some(i + 1), new_line: Some(j + 1), line: a_lines[i] });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(RawOp { kind: "removed", old_line: Some(i + 1), new_line: None, line: a_lines[i] });
            i += 1;
        } else {
            ops.push(RawOp { kind: "added", old_line: None, new_line: Some(j + 1), line: b_lines[j] });
            j += 1;
        }
    }
    while i < n {
        ops.push(RawOp { kind: "removed", old_line: Some(i + 1), new_line: None, line: a_lines[i] });
        i += 1;
    }
    while j < m {
        ops.push(RawOp { kind: "added", old_line: None, new_line: Some(j + 1), line: b_lines[j] });
        j += 1;
    }

    // Keep only changed lines and +/- 3 lines of context around each change
    let total = ops.len();
    let mut keep = vec![false; total];
    for (idx, op) in ops.iter().enumerate() {
        if op.kind != "context" {
            let start = idx.saturating_sub(3);
            let end = (idx + 3).min(total.saturating_sub(1));
            for slot in &mut keep[start..=end] {
                *slot = true;
            }
        }
    }

    ops.into_iter()
        .enumerate()
        .filter(|(idx, _)| keep[*idx])
        .map(|(_, op)| {
            json!({
                "kind": op.kind,
                "oldLine": op.old_line,
                "newLine": op.new_line,
                "line": op.line,
            })
        })
        .collect()
}

async fn get_revision_diff(
    State(state): State<AppState>,
    user: AuthUser,
    Path((node_id, rev_id)): Path<(String, String)>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&node_id)?;
    valid_id(&rev_id)?;

    let cur = sqlx::query(
        r#"SELECT id, revision, "actorName", reason, "configHash", "inboundsSnapshot", "routingSnapshot", "xrayProfileSnapshot", "canaryStatus", "createdAt"
           FROM "NodeConfigRevision" WHERE id = $1 AND "nodeId" = $2"#,
    )
    .bind(&rev_id)
    .bind(&node_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Config revision not found"))?;

    let cur_rev: i32 = cur.try_get("revision")?;
    let prev = sqlx::query(
        r#"SELECT id, revision, "inboundsSnapshot", "routingSnapshot", "xrayProfileSnapshot"
           FROM "NodeConfigRevision"
           WHERE "nodeId" = $1 AND revision < $2
           ORDER BY revision DESC LIMIT 1"#,
    )
    .bind(&node_id)
    .bind(cur_rev)
    .fetch_optional(&state.db)
    .await?;

    let cur_doc = json!({
        "inbounds": cur.try_get::<Value, _>("inboundsSnapshot")?,
        "routing": cur.try_get::<Value, _>("routingSnapshot")?,
        "xrayProfile": cur.try_get::<Option<Value>, _>("xrayProfileSnapshot")?,
    });
    let prev_doc = if let Some(ref p) = prev {
        json!({
            "inbounds": p.try_get::<Value, _>("inboundsSnapshot")?,
            "routing": p.try_get::<Value, _>("routingSnapshot")?,
            "xrayProfile": p.try_get::<Option<Value>, _>("xrayProfileSnapshot")?,
        })
    } else {
        json!({ "inbounds": [], "routing": [], "xrayProfile": null })
    };

    let cur_pretty = serde_json::to_string_pretty(&cur_doc).unwrap_or_default();
    let prev_pretty = serde_json::to_string_pretty(&prev_doc).unwrap_or_default();
    let line_diff = compute_line_diff(&prev_pretty, &cur_pretty);

    let prev_map: HashMap<String, &Value> = prev_doc["inbounds"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.get("id").and_then(Value::as_str).map(|k| (k.to_string(), v)))
                .collect()
        })
        .unwrap_or_default();
    let cur_map: HashMap<String, &Value> = cur_doc["inbounds"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.get("id").and_then(Value::as_str).map(|k| (k.to_string(), v)))
                .collect()
        })
        .unwrap_or_default();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (id, v) in &cur_map {
        let tag = v.get("tag").and_then(Value::as_str).unwrap_or(id);
        match prev_map.get(id) {
            None => added.push(tag.to_string()),
            Some(pv) if pv != v => changed.push(tag.to_string()),
            _ => {}
        }
    }
    for (id, v) in &prev_map {
        if !cur_map.contains_key(id) {
            removed.push(v.get("tag").and_then(Value::as_str).unwrap_or(id).to_string());
        }
    }

    let created: chrono::NaiveDateTime = cur.try_get("createdAt")?;
    Ok(Json(json!({
        "id": rev_id,
        "revision": cur_rev,
        "previousRevision": prev.and_then(|p| p.try_get::<i32, _>("revision").ok()),
        "actorName": cur.try_get::<Option<String>, _>("actorName")?,
        "reason": cur.try_get::<Option<String>, _>("reason")?,
        "configHash": cur.try_get::<String, _>("configHash")?,
        "canaryStatus": cur.try_get::<String, _>("canaryStatus")?,
        "createdAt": crate::db::ts::format_iso(&created),
        "summary": { "added": added, "removed": removed, "changed": changed },
        "currentPretty": cur_pretty,
        "previousPretty": prev_pretty,
        "diffLines": line_diff,
    })))
}

async fn apply_snapshot_to_db(
    state: &AppState,
    node_id: &str,
    snap_inbounds: &Value,
    xray_profile: Option<&Value>,
) -> AppResult<usize> {
    let now = crate::db::now();
    sqlx::query(r#"UPDATE "Node" SET "xrayProfile" = $1, "updatedAt" = $2 WHERE id = $3"#)
        .bind(xray_profile)
        .bind(now)
        .bind(node_id)
        .execute(&state.db)
        .await?;

    let mut restored = 0usize;
    if let Some(arr) = snap_inbounds.as_array() {
        for item in arr {
            let Some(ib_id) = item.get("id").and_then(Value::as_str) else {
                continue;
            };
            let settings = item.get("settings").cloned().unwrap_or_else(|| json!({}));
            let stream = item.get("stream").cloned().unwrap_or_else(|| json!({}));
            let routing = item.get("routing").cloned().unwrap_or_else(|| json!({}));
            let sniffing = item.get("sniffing").and_then(Value::as_bool).unwrap_or(true);
            let enable = item.get("enable").and_then(Value::as_bool).unwrap_or(true);
            let port = item.get("port").and_then(Value::as_i64).unwrap_or(443) as i32;

            let res = sqlx::query(
                r#"UPDATE "Inbound"
                   SET port = $1, settings = $2, stream = $3, routing = $4, sniffing = $5, enable = $6, "updatedAt" = $7
                   WHERE id = $8 AND "nodeId" = $9"#,
            )
            .bind(port)
            .bind(&settings)
            .bind(&stream)
            .bind(&routing)
            .bind(sniffing)
            .bind(enable)
            .bind(now)
            .bind(ib_id)
            .bind(node_id)
            .execute(&state.db)
            .await?;
            restored += usize::try_from(res.rows_affected()).unwrap_or(0);
        }
    }
    Ok(restored)
}

async fn rollback_revision(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path((node_id, rev_id)): Path<(String, String)>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&node_id)?;
    valid_id(&rev_id)?;

    let row = sqlx::query(
        r#"SELECT revision, "inboundsSnapshot", "xrayProfileSnapshot"
           FROM "NodeConfigRevision" WHERE id = $1 AND "nodeId" = $2"#,
    )
    .bind(&rev_id)
    .bind(&node_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Config revision not found"))?;

    let target_rev: i32 = row.try_get("revision")?;
    let snap_inbounds: Value = row.try_get("inboundsSnapshot")?;
    let snap_profile: Option<Value> = row.try_get("xrayProfileSnapshot")?;

    let restored = apply_snapshot_to_db(&state, &node_id, &snap_inbounds, snap_profile.as_ref()).await?;
    let _ = record_node_revision(
        &state,
        &node_id,
        Some(&user.id),
        Some(&user.username),
        &format!("Rollback to rev #{target_rev}"),
        "ROLLED_BACK",
        None,
    )
    .await;

    outbox::spawn_push_config(state.clone(), node_id.clone());
    state.invalidate_derived();

    audit::spawn(
        &state.db,
        AuditEntry::new("ROLLBACK", "nodeConfigRevision")
            .user(&user.id)
            .resource_id(&node_id)
            .details(json!({ "targetRevision": target_rev, "restoredInbounds": restored }))
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );

    Ok(Json(json!({
        "rolledBackTo": target_rev,
        "restoredInbounds": restored,
    })))
}

async fn canary_apply(
    State(state): State<AppState>,
    user: AuthUser,
    Path(node_id): Path<String>,
    OptionalJson(body): OptionalJson<CanaryApplyReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&node_id)?;
    let auto_rollback = body.auto_rollback.unwrap_or(true);

    // Capture previous revision before pushing
    let prev = sqlx::query(
        r#"SELECT id, revision, "inboundsSnapshot", "xrayProfileSnapshot"
           FROM "NodeConfigRevision" WHERE "nodeId" = $1 ORDER BY revision DESC LIMIT 1"#,
    )
    .bind(&node_id)
    .fetch_optional(&state.db)
    .await?;

    outbox::push_config(&state, &node_id).await?;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

    let inbound_ids: Vec<String> = sqlx::query_scalar(
        r#"SELECT id FROM "Inbound" WHERE "nodeId" = $1 AND enable = true ORDER BY port ASC LIMIT 3"#,
    )
    .bind(&node_id)
    .fetch_all(&state.db)
    .await?;

    let mut tests = Vec::new();
    let mut tested_modes = 0usize;
    let mut failed_modes = 0usize;
    for ib_id in &inbound_ids {
        match e2e_probe::run_e2e_handshake_test(&state, ib_id, None).await {
            Ok(report) => {
                for m in &report.modes {
                    tested_modes += 1;
                    if !m.ok {
                        failed_modes += 1;
                    }
                }
                tests.push(serde_json::to_value(report).unwrap_or_else(|_| json!({})));
            }
            Err(e) => tests.push(json!({ "inboundId": ib_id, "error": e.to_string() })),
        }
    }

    let all_failed = tested_modes > 0 && failed_modes == tested_modes;
    let mut status = "VERIFIED";
    let mut rolled_back_to: Option<i32> = None;

    if all_failed && auto_rollback {
        if let Some(ref p) = prev {
            let rev_num: i32 = p.try_get("revision")?;
            let snap_ib: Value = p.try_get("inboundsSnapshot")?;
            let snap_prof: Option<Value> = p.try_get("xrayProfileSnapshot")?;
            let _ = apply_snapshot_to_db(&state, &node_id, &snap_ib, snap_prof.as_ref()).await;
            let _ = outbox::push_config(&state, &node_id).await;
            let _ = record_node_revision(
                &state,
                &node_id,
                Some(&user.id),
                Some(&user.username),
                &format!("Canary failed; auto-rollback to rev #{rev_num}"),
                "ROLLED_BACK",
                Some("All E2E handshake modes failed during canary apply"),
            )
            .await;
            status = "ROLLED_BACK";
            rolled_back_to = Some(rev_num);
        }
    } else {
        let _ = record_node_revision(
            &state,
            &node_id,
            Some(&user.id),
            Some(&user.username),
            "Canary Apply verified",
            status,
            None,
        )
        .await;
    }

    Ok(Json(json!({
        "status": status,
        "testedModes": tested_modes,
        "failedModes": failed_modes,
        "rolledBackTo": rolled_back_to,
        "tests": tests,
    })))
}

#[cfg(test)]
mod tests {
    use super::compute_line_diff;
    use serde_json::json;

    #[test]
    fn ordered_lcs_diff_includes_context_and_line_numbers() {
        let before = "line1\nline2\nport: 443\nline4\nline5";
        let after = "line1\nline2\nport: 8443\nline4\nline5";
        let diff = compute_line_diff(before, after);
        assert!(diff.iter().any(|d| d["kind"] == "context" && d["line"] == "line2" && d["oldLine"] == json!(2) && d["newLine"] == json!(2)));
        assert!(diff.iter().any(|d| d["kind"] == "removed" && d["line"] == "port: 443" && d["oldLine"] == json!(3)));
        assert!(diff.iter().any(|d| d["kind"] == "added" && d["line"] == "port: 8443" && d["newLine"] == json!(3)));
    }
}
