use super::ensure_client_access;
use crate::api::common::valid_id;
use crate::auth::extract::AuthUser;
use crate::db::enums::{DbProtocol, Protocol};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use chrono::{Duration as ChronoDuration, NaiveDateTime};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::{HashMap, HashSet};

fn app_cell(supported: bool, reason: Option<&str>) -> Value {
    match reason {
        Some(r) if !supported => json!({ "supported": false, "reason": r }),
        _ => json!({ "supported": supported }),
    }
}

/// Computes per-client-app compatibility for a bound inbound.
pub(crate) fn compute_client_app_matrix(
    protocol: mypanel_proto::Protocol,
    has_vless_pq: bool,
    included: bool,
    primary_reason: Option<&str>,
) -> Value {
    use mypanel_proto::Protocol as Proto;
    if !included {
        let r = primary_reason;
        return json!({
            "xray": app_cell(false, r),
            "singbox": app_cell(false, r),
            "mihomo": app_cell(false, r),
            "happ": app_cell(false, r),
            "throne": app_cell(false, r),
            "hiddify": app_cell(false, r),
            "karing": app_cell(false, r),
        });
    }

    match protocol {
        Proto::Vless if has_vless_pq => json!({
            "xray": app_cell(true, None),
            "singbox": app_cell(false, Some("vless_pq_unsupported_in_singbox")),
            "mihomo": app_cell(true, None),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(false, Some("vless_pq_unsupported_in_singbox")),
            "karing": app_cell(false, Some("vless_pq_unsupported_in_singbox")),
        }),
        Proto::Vless | Proto::Vmess | Proto::Trojan | Proto::Shadowsocks => json!({
            "xray": app_cell(true, None),
            "singbox": app_cell(true, None),
            "mihomo": app_cell(true, None),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(true, None),
            "karing": app_cell(true, None),
        }),
        Proto::Naiveproxy => json!({
            "xray": app_cell(false, Some("naive_not_in_xray")),
            "singbox": app_cell(true, None),
            "mihomo": app_cell(true, None),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(true, None),
            "karing": app_cell(true, None),
        }),
        Proto::Mieru => json!({
            "xray": app_cell(false, Some("mieru_requires_mihomo_or_native")),
            "singbox": app_cell(false, Some("mieru_requires_mihomo_or_native")),
            "mihomo": app_cell(true, None),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(false, Some("mieru_requires_mihomo_or_native")),
            "karing": app_cell(true, None),
        }),
        Proto::Hysteria2 | Proto::Tuic | Proto::Anytls => json!({
            "xray": app_cell(false, Some("singbox_protocol_not_in_xray")),
            "singbox": app_cell(true, None),
            "mihomo": app_cell(true, None),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(true, None),
            "karing": app_cell(true, None),
        }),
        Proto::Shadowtls => json!({
            "xray": app_cell(false, Some("shadowtls_requires_singbox")),
            "singbox": app_cell(true, None),
            "mihomo": app_cell(false, Some("shadowtls_requires_singbox")),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(true, None),
            "karing": app_cell(true, None),
        }),
        Proto::Tgweb => json!({
            "xray": app_cell(false, Some("telegram_web_only")),
            "singbox": app_cell(false, Some("telegram_web_only")),
            "mihomo": app_cell(false, Some("telegram_web_only")),
            "happ": app_cell(false, Some("telegram_web_only")),
            "throne": app_cell(false, Some("telegram_web_only")),
            "hiddify": app_cell(false, Some("telegram_web_only")),
            "karing": app_cell(false, Some("telegram_web_only")),
        }),
        Proto::Sable => json!({
            "xray": app_cell(false, Some("requires_sable_client")),
            "singbox": app_cell(false, Some("requires_sable_client")),
            "mihomo": app_cell(false, Some("requires_sable_client")),
            "happ": app_cell(false, Some("requires_sable_client")),
            "throne": app_cell(false, Some("requires_sable_client")),
            "hiddify": app_cell(false, Some("requires_sable_client")),
            "karing": app_cell(false, Some("requires_sable_client")),
        }),
    }
}

pub(super) async fn subscription_diagnostics(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;

    let c_row = sqlx::query(
        r#"SELECT banned, "restrictionReason", "expireAt", "trafficLimit", "usedTraffic",
                  protocols, "allNodes"
           FROM "Client" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let banned: bool = c_row.try_get::<Option<bool>, _>("banned")?.unwrap_or(false);
    let restriction: Option<String> = c_row.try_get("restrictionReason")?;
    let expire_at: Option<NaiveDateTime> = c_row.try_get("expireAt").ok().flatten();
    let traffic_limit: i64 = c_row.try_get("trafficLimit")?;
    let used_traffic: i64 = c_row.try_get("usedTraffic")?;
    let protocols_val: Value = c_row.try_get("protocols")?;
    let all_nodes: bool = c_row.try_get::<Option<bool>, _>("allNodes")?.unwrap_or(true);
    let now = crate::db::now();

    let mut client_reasons: Vec<&'static str> = Vec::new();
    if banned {
        client_reasons.push("client_banned");
    }
    if restriction.is_some() {
        client_reasons.push("client_restricted");
    }
    if expire_at.is_some_and(|e| e <= now) {
        client_reasons.push("client_expired");
    }
    if traffic_limit > 0 && used_traffic >= traffic_limit {
        client_reasons.push("traffic_limit_exceeded");
    }

    let allowed_protocols: HashSet<String> = protocols_val
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.to_ascii_uppercase())
                .collect()
        })
        .unwrap_or_else(|| HashSet::from(["VLESS".into(), "HYSTERIA2".into()]));

    let node_scope_ids: HashSet<String> = if all_nodes {
        HashSet::new()
    } else {
        sqlx::query_scalar::<_, String>(r#"SELECT "nodeId" FROM "ClientNode" WHERE "clientId" = $1"#)
            .bind(&id)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .collect()
    };

    let bound_rows = sqlx::query(
        r#"SELECT ci.enable AS "ciEnable",
                  i.id AS "inboundId", i.tag, i.protocol, i.port, i.enable AS "ibEnable", i.settings,
                  n.id AS "nodeId", n.name AS "nodeName", n.active AS "nodeActive",
                  n.status::text AS "nodeStatus", n."lastOnlineAt" AS "nodeLastOnlineAt"
           FROM "ClientInbound" ci
           JOIN "Inbound" i ON i.id = ci."inboundId"
           JOIN "Node" n ON n.id = i."nodeId"
           WHERE ci."clientId" = $1
           ORDER BY i."createdAt" ASC, i.id ASC"#,
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let inbound_ids: Vec<String> = bound_rows
        .iter()
        .filter_map(|r| r.try_get::<String, _>("inboundId").ok())
        .collect();
    let mut host_counts: HashMap<String, i64> = HashMap::new();
    if !inbound_ids.is_empty() {
        if let Ok(hrows) = sqlx::query(
            r#"SELECT "inboundId", COUNT(*) AS cnt
               FROM "Host"
               WHERE "inboundId" = ANY($1::text[]) AND enable = true
               GROUP BY "inboundId""#,
        )
        .bind(&inbound_ids)
        .fetch_all(&state.db)
        .await
        {
            for hr in hrows {
                if let (Ok(iid), Ok(cnt)) = (
                    hr.try_get::<String, _>("inboundId"),
                    hr.try_get::<i64, _>("cnt"),
                ) {
                    host_counts.insert(iid, cnt);
                }
            }
        }
    }

    let grace_cutoff = now - ChronoDuration::minutes(15);
    let mut items = Vec::with_capacity(bound_rows.len());
    let mut included_count = 0usize;
    let mut excluded_count = 0usize;

    for row in bound_rows {
        let inbound_id: String = row.try_get("inboundId")?;
        let tag: String = row.try_get("tag")?;
        let db_proto: DbProtocol = row.try_get("protocol")?;
        let proto: Protocol = db_proto.into();
        let port: i32 = row.try_get("port")?;
        let settings: Value = row.try_get("settings")?;
        let node_id: String = row.try_get("nodeId")?;
        let node_name: String = row.try_get("nodeName")?;
        let ci_enable: bool = row.try_get("ciEnable")?;
        let ib_enable: bool = row.try_get("ibEnable")?;
        let node_active: bool = row.try_get("nodeActive")?;
        let node_status: String = row.try_get("nodeStatus")?;
        let last_online: Option<NaiveDateTime> = row.try_get("nodeLastOnlineAt").ok().flatten();

        let has_vless_pq = settings
            .get("encryption")
            .or_else(|| settings.get("vlessEnc"))
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));

        let mut reasons: Vec<&'static str> = Vec::new();
        if !ci_enable {
            reasons.push("inbound_binding_disabled");
        }
        if !ib_enable {
            reasons.push("inbound_disabled");
        }
        if !allowed_protocols.contains(proto.as_str()) {
            reasons.push("protocol_disabled_for_client");
        }
        if !all_nodes && !node_scope_ids.contains(&node_id) {
            reasons.push("node_scope_excluded");
        }
        if !node_active {
            reasons.push("node_inactive");
        } else if node_status == "MAINTENANCE" {
            reasons.push("node_maintenance");
        } else if node_status != "ONLINE" && !last_online.is_some_and(|dt| dt >= grace_cutoff) {
            reasons.push("node_offline");
        }

        let included = reasons.is_empty();
        if included {
            included_count += 1;
        } else {
            excluded_count += 1;
        }
        let primary_reason = reasons.first().copied();
        let apps = compute_client_app_matrix(
            mypanel_proto::Protocol::from(db_proto),
            has_vless_pq,
            included,
            primary_reason,
        );

        items.push(json!({
            "inboundId": inbound_id,
            "tag": tag,
            "protocol": proto.as_str(),
            "port": port,
            "nodeId": node_id,
            "nodeName": node_name,
            "hostOverrideCount": host_counts.get(&inbound_id).copied().unwrap_or(0),
            "included": included,
            "reasons": reasons,
            "hasVlessPq": has_vless_pq,
            "apps": apps,
        }));
    }

    Ok(Json(json!({
        "clientStatus": {
            "active": client_reasons.is_empty(),
            "reasons": client_reasons,
        },
        "summary": {
            "totalBound": included_count + excluded_count,
            "includedCount": included_count,
            "excludedCount": excluded_count,
        },
        "items": items,
    })))
}

pub(super) async fn client_triage(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;

    let c_row = sqlx::query(
        r#"SELECT id, username, uuid, "subToken", banned, "restrictionReason",
                  "expireAt", "trafficLimit", "usedTraffic", "allNodes"
           FROM "Client" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let sub_token: String = c_row.try_get("subToken")?;
    let base_sub = state.cfg.sub_url.trim_end_matches('/');
    let sub_url = format!("{base_sub}/sub/{sub_token}");
    let expire_at: Option<NaiveDateTime> = c_row.try_get("expireAt").ok().flatten();
    let all_nodes: bool = c_row.try_get::<Option<bool>, _>("allNodes")?.unwrap_or(true);

    let ru_health_map = crate::api::probes::compute_node_ru_health_map(&state.db)
        .await
        .unwrap_or_default();

    let all_active_nodes = sqlx::query(
        r#"SELECT id, name, host, status::text AS status, "lastPingMs"
           FROM "Node" WHERE active = true ORDER BY name ASC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let inbound_rows = sqlx::query(
        r#"SELECT DISTINCT i.id, i."nodeId" AS node_id, i.tag, i.protocol::text AS protocol,
                  i.port, i.listen, i.settings, i.stream
           FROM "Inbound" i
           JOIN "Node" n ON n.id = i."nodeId"
           WHERE n.active = true AND i.enable = true
             AND (
               EXISTS (SELECT 1 FROM "ClientInbound" ci WHERE ci."inboundId" = i.id AND ci."clientId" = $1 AND ci.enable = true)
               OR EXISTS (
                 SELECT 1 FROM "ClientInternalSquad" cis
                 JOIN "InternalSquadInbound" isi ON isi."squadId" = cis."squadId"
                 WHERE isi."inboundId" = i.id AND cis."clientId" = $1
               )
             )
             AND (
               $2 = true
               OR EXISTS (SELECT 1 FROM "ClientNode" cn WHERE cn."clientId" = $1 AND cn."nodeId" = i."nodeId")
             )
           ORDER BY i.port ASC, i.tag ASC"#,
    )
    .bind(&id)
    .bind(all_nodes)
    .fetch_all(&state.db)
    .await?;

    let inbound_ids: Vec<String> = inbound_rows
        .iter()
        .filter_map(|r| r.try_get::<String, _>("id").ok())
        .collect();
    let mut hosts_by_inbound: HashMap<String, Vec<Value>> = HashMap::new();
    if !inbound_ids.is_empty() {
        if let Ok(hrows) = sqlx::query(
            r#"SELECT id, "inboundId", remark, address, port, sni, enable, tags
               FROM "Host" WHERE "inboundId" = ANY($1::text[]) AND enable = true
               ORDER BY "sortOrder" ASC, "createdAt" ASC"#,
        )
        .bind(&inbound_ids)
        .fetch_all(&state.db)
        .await
        {
            for hr in hrows {
                if let Ok(Some(iid)) = hr.try_get::<Option<String>, _>("inboundId") {
                    hosts_by_inbound.entry(iid).or_default().push(json!({
                        "id": hr.try_get::<String, _>("id").ok(),
                        "remark": hr.try_get::<String, _>("remark").ok(),
                        "address": hr.try_get::<String, _>("address").ok(),
                        "port": hr.try_get::<Option<i32>, _>("port").ok().flatten(),
                        "sni": hr.try_get::<Option<String>, _>("sni").ok().flatten(),
                        "tags": hr.try_get::<Option<Vec<String>>, _>("tags").ok().flatten().unwrap_or_default(),
                    }));
                }
            }
        }
    }

    let relay_rows = sqlx::query(
        r#"SELECT id, name, "entryNodeId", "entryPort", "exitNodeId", "exitHost", "exitPort", sni, mode, status, enabled
           FROM "SniRelay" WHERE enabled = true ORDER BY "createdAt" DESC"#,
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut inbounds_by_node: HashMap<String, Vec<Value>> = HashMap::new();
    for ir in inbound_rows {
        let iid: String = ir.try_get("id")?;
        let nid: String = ir.try_get("node_id")?;
        let settings: Value = ir.try_get("settings")?;
        let stream: Value = ir.try_get("stream")?;
        let sni = stream
            .pointer("/realitySettings/serverNames/0")
            .and_then(Value::as_str)
            .or_else(|| stream.pointer("/tlsSettings/serverName").and_then(Value::as_str))
            .or_else(|| stream.get("sni").and_then(Value::as_str))
            .or_else(|| settings.get("domain").and_then(Value::as_str))
            .or_else(|| settings.get("sni").and_then(Value::as_str))
            .map(ToString::to_string);

        inbounds_by_node.entry(nid).or_default().push(json!({
            "id": iid,
            "tag": ir.try_get::<String, _>("tag")?,
            "protocol": ir.try_get::<String, _>("protocol")?,
            "port": ir.try_get::<i32, _>("port")?,
            "listen": ir.try_get::<String, _>("listen")?,
            "sni": sni,
            "hosts": hosts_by_inbound.get(&iid).cloned().unwrap_or_default(),
        }));
    }

    let mut nodes_out = Vec::new();
    let mut best_entry: Option<(String, String, String)> = None;
    let mut blocked_exit_candidate: Option<(String, String, String, String, i32, String)> = None;

    for nr in &all_active_nodes {
        let nid: String = nr.try_get("id")?;
        let nname: String = nr.try_get("name")?;
        let nhost: String = nr.try_get("host")?;
        let nstatus: String = nr.try_get("status")?;
        let nping: Option<i32> = nr.try_get("lastPingMs").ok().flatten();
        let ru_h = ru_health_map.get(&nid).cloned().unwrap_or_else(|| {
            json!({
                "okCount": 0,
                "blockedCount": 0,
                "totalCount": 0,
                "verdict": "UNKNOWN",
                "blockedIsps": [],
                "lastCheckedAt": Value::Null,
            })
        });
        let verdict = ru_h["verdict"].as_str().unwrap_or("UNKNOWN");
        if nstatus == "ONLINE" && (verdict == "OK" || best_entry.is_none()) && verdict != "BLOCKED" && verdict != "DEGRADED" {
            if verdict == "OK" || best_entry.is_none() {
                best_entry = Some((nid.clone(), nname.clone(), nhost.clone()));
            }
        }

        if let Some(node_ibs) = inbounds_by_node.get(&nid) {
            let node_relays: Vec<Value> = relay_rows
                .iter()
                .filter(|rr| {
                    rr.try_get::<Option<String>, _>("exitNodeId")
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some(nid.as_str())
                        || rr.try_get::<String, _>("exitHost").ok().as_deref() == Some(nhost.as_str())
                })
                .filter_map(|rr| {
                    Some(json!({
                        "id": rr.try_get::<String, _>("id").ok()?,
                        "name": rr.try_get::<String, _>("name").ok()?,
                        "entryNodeId": rr.try_get::<String, _>("entryNodeId").ok()?,
                        "entryPort": rr.try_get::<i32, _>("entryPort").ok()?,
                        "sni": rr.try_get::<String, _>("sni").ok()?,
                        "status": rr.try_get::<String, _>("status").ok()?,
                    }))
                })
                .collect();

            if (verdict == "BLOCKED" || verdict == "DEGRADED")
                && node_relays.is_empty()
                && blocked_exit_candidate.is_none()
            {
                if let Some(ib) = node_ibs.first() {
                    if let (Some(ib_id), Some(ib_port), Some(ib_sni)) = (
                        ib.get("id").and_then(Value::as_str),
                        ib.get("port").and_then(Value::as_i64),
                        ib.get("sni").and_then(Value::as_str),
                    ) {
                        blocked_exit_candidate = Some((
                            nid.clone(),
                            nname.clone(),
                            nhost.clone(),
                            ib_id.to_string(),
                            i32::try_from(ib_port).unwrap_or(443),
                            ib_sni.to_string(),
                        ));
                    }
                }
            }

            nodes_out.push(json!({
                "id": nid,
                "name": nname,
                "host": nhost,
                "status": nstatus,
                "lastPingMs": nping,
                "ruHealth": ru_h,
                "inbounds": node_ibs,
                "relays": node_relays,
            }));
        }
    }

    let suggested_relay = match (best_entry, blocked_exit_candidate) {
        (Some((entry_id, entry_name, entry_host)), Some((exit_id, exit_name, exit_host, exit_ib_id, exit_port, sni)))
            if entry_id != exit_id =>
        {
            Some(json!({
                "name": format!("{exit_name}-via-{entry_name}").to_ascii_lowercase().replace(' ', "-"),
                "entryNodeId": entry_id,
                "entryNodeName": entry_name,
                "entryNodeHost": entry_host,
                "entryPort": 443,
                "exitNodeId": exit_id,
                "exitNodeName": exit_name,
                "exitInboundId": exit_ib_id,
                "exitHost": exit_host,
                "exitPort": exit_port,
                "sni": sni,
            }))
        }
        _ => None,
    };

    let device_rows = sqlx::query(
        r#"SELECT id, hwid, os, model, ip, "lastSeenAt"
           FROM "Device" WHERE "clientId" = $1 ORDER BY "lastSeenAt" DESC LIMIT 6"#,
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let devices: Vec<Value> = device_rows
        .into_iter()
        .filter_map(|d| {
            let ls: NaiveDateTime = d.try_get("lastSeenAt").ok()?;
            Some(json!({
                "id": d.try_get::<String, _>("id").ok()?,
                "hwid": d.try_get::<String, _>("hwid").ok()?,
                "os": d.try_get::<Option<String>, _>("os").ok().flatten(),
                "model": d.try_get::<Option<String>, _>("model").ok().flatten(),
                "ip": d.try_get::<Option<String>, _>("ip").ok().flatten(),
                "lastSeenAt": crate::db::ts::format_iso(&ls),
            }))
        })
        .collect();

    let srh_rows = sqlx::query(
        r#"SELECT "userAgent", "clientIp", format, status, "createdAt"
           FROM "SubRequestHistory" WHERE "clientId" = $1 ORDER BY "createdAt" DESC LIMIT 5"#,
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let recent_sub_requests: Vec<Value> = srh_rows
        .into_iter()
        .filter_map(|s| {
            let ca: NaiveDateTime = s.try_get("createdAt").ok()?;
            Some(json!({
                "userAgent": s.try_get::<Option<String>, _>("userAgent").ok().flatten(),
                "clientIp": s.try_get::<Option<String>, _>("clientIp").ok().flatten(),
                "format": s.try_get::<Option<String>, _>("format").ok().flatten(),
                "status": s.try_get::<i32, _>("status").ok(),
                "createdAt": crate::db::ts::format_iso(&ca),
            }))
        })
        .collect();

    Ok(Json(json!({
        "client": {
            "id": id,
            "username": c_row.try_get::<String, _>("username")?,
            "uuid": c_row.try_get::<String, _>("uuid")?,
            "subUrl": sub_url,
            "banned": c_row.try_get::<Option<bool>, _>("banned")?.unwrap_or(false),
            "restrictionReason": c_row.try_get::<Option<String>, _>("restrictionReason")?,
            "trafficLimit": c_row.try_get::<i64, _>("trafficLimit")?,
            "usedTraffic": c_row.try_get::<i64, _>("usedTraffic")?,
            "expireAt": expire_at.map(|d| crate::db::ts::format_iso(&d)),
        },
        "nodes": nodes_out,
        "suggestedRelay": suggested_relay,
        "devices": devices,
        "recentSubRequests": recent_sub_requests,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mypanel_proto::Protocol as Proto;

    #[test]
    fn app_matrix_reflects_protocol_and_exclusion_state() {
        let excluded = compute_client_app_matrix(Proto::Vless, false, false, Some("node_offline"));
        assert_eq!(excluded["xray"]["supported"], json!(false));
        assert_eq!(excluded["xray"]["reason"], json!("node_offline"));
        assert_eq!(excluded["singbox"]["supported"], json!(false));

        let vless_pq = compute_client_app_matrix(Proto::Vless, true, true, None);
        assert_eq!(vless_pq["xray"]["supported"], json!(true));
        assert_eq!(vless_pq["mihomo"]["supported"], json!(true));
        assert_eq!(vless_pq["singbox"]["supported"], json!(false));
        assert_eq!(vless_pq["singbox"]["reason"], json!("vless_pq_unsupported_in_singbox"));

        let naive = compute_client_app_matrix(Proto::Naiveproxy, false, true, None);
        assert_eq!(naive["singbox"]["supported"], json!(true));
        assert_eq!(naive["mihomo"]["supported"], json!(true));
        assert_eq!(naive["xray"]["supported"], json!(false));

        let mieru = compute_client_app_matrix(Proto::Mieru, false, true, None);
        assert_eq!(mieru["mihomo"]["supported"], json!(true));
        assert_eq!(mieru["throne"]["supported"], json!(true));
        assert_eq!(mieru["singbox"]["supported"], json!(false));
    }
}
