use crate::api::common::valid_id;
use crate::api::nodes::run_node_doctor;
use crate::auth::extract::AuthUser;
use crate::services::{enforcement, node_client, outbox, sni_probe};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use mypanel_proto::DropSessionCmd;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

#[derive(Debug, Deserialize)]
pub struct JsonRpcReq {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

pub(crate) fn mcp_tools_catalog() -> Vec<Value> {
    vec![
        json!({
            "name": "panel_overview",
            "description": "Get live Sable control plane overview: client counts, online nodes, total traffic, and active session count.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "list_clients",
            "description": "Search and filter proxy clients.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "search": { "type": "string" },
                    "statusFilter": { "type": "string", "enum": ["expired", "expiring", "over_quota", "on_hold"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }
        }),
        json!({
            "name": "get_client",
            "description": "Inspect one proxy client by username or ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "username": { "type": "string" },
                    "id": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "extend_client",
            "description": "Extend a client's expiration date by N days and trigger policy enforcement.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "username": { "type": "string" },
                    "days": { "type": "integer", "minimum": 1, "maximum": 3650 }
                },
                "required": ["username", "days"]
            }
        }),
        json!({
            "name": "list_nodes",
            "description": "List all proxy nodes with status, CPU/RAM load, latency, and core versions.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "diagnose_node",
            "description": "Run Integrated Node Doctor diagnostics on a node and return health score, grade, and per-check recommendations.",
            "inputSchema": {
                "type": "object",
                "properties": { "nodeId": { "type": "string" } },
                "required": ["nodeId"]
            }
        }),
        json!({
            "name": "list_sessions",
            "description": "List real-time Xray & Sing-box active user/IP sessions across nodes.",
            "inputSchema": {
                "type": "object",
                "properties": { "nodeId": { "type": "string" } }
            }
        }),
        json!({
            "name": "drop_session",
            "description": "Evict an active proxy session on a node by clientId, sessionId, or sourceIp.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "nodeId": { "type": "string" },
                    "sessionId": { "type": "string" },
                    "clientId": { "type": "string" },
                    "sourceIp": { "type": "string" }
                },
                "required": ["nodeId"]
            }
        }),
        json!({
            "name": "list_squads",
            "description": "List Internal Squads and External Squads configured on the panel.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "scan_sni",
            "description": "Probe candidate Reality SNI domains for TLS 1.3 + HTTP/2 compatibility and RTT latency.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targets": { "type": "array", "items": { "type": "string" } }
                }
            }
        }),
        json!({
            "name": "e2e_test_inbound",
            "description": "Run live compatibility analysis and synthetic E2E Xray handshake test against an inbound.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "inboundId": { "type": "string" }
                },
                "required": ["inboundId"]
            }
        }),
        json!({
            "name": "sub_xray_client",
            "description": "Dry-run a client's subscription pipeline for a simulated User-Agent/HWID and inspect SRR trace & compatibility warnings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "clientId": { "type": "string" },
                    "userAgent": { "type": "string" }
                },
                "required": ["clientId"]
            }
        }),
        json!({
            "name": "list_sni_relays",
            "description": "List configured SNI-passthrough Entry->Exit relays and their status/latency.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "list_probe_blocks",
            "description": "List recent ISP/ASN DPI probe reports and active autonomous failover rules.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "list_node_revisions",
            "description": "List config snapshots/revisions for a node.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "nodeId": { "type": "string" }
                },
                "required": ["nodeId"]
            }
        }),
    ]
}

pub(crate) fn build_initialize_result() -> Value {
    json!({
        "protocolVersion": "2024-11-05",
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": "sable-panel",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

fn rpc_ok(id: Option<Value>, result: Value) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": result
        })),
    )
}

fn rpc_err(id: Option<Value>, code: i32, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": {
                "code": code,
                "message": message.into()
            }
        })),
    )
}

pub async fn handle_mcp(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<JsonRpcReq>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = user.require_admin() {
        return rpc_err(req.id, -32001, e.to_string());
    }
    let _ = req.jsonrpc.as_deref();

    match req.method.as_str() {
        "initialize" => rpc_ok(req.id, build_initialize_result()),
        "notifications/initialized" | "ping" => rpc_ok(req.id, json!({})),
        "tools/list" => rpc_ok(req.id, json!({ "tools": mcp_tools_catalog() })),
        "tools/call" => {
            let name = req
                .params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match execute_tool(&state, name, &args).await {
                Ok(val) => rpc_ok(
                    req.id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
                        }],
                        "isError": false
                    }),
                ),
                Err(msg) => rpc_ok(
                    req.id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    }),
                ),
            }
        }
        other => rpc_err(req.id, -32601, format!("Method not found: {other}")),
    }
}

pub(crate) async fn execute_tool(state: &AppState, name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "panel_overview" => {
            let total_clients: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Client""#)
                .fetch_one(&state.db)
                .await
                .map_err(|e| e.to_string())?;
            let active_clients: i64 =
                sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Client" WHERE banned = false"#)
                    .fetch_one(&state.db)
                    .await
                    .map_err(|e| e.to_string())?;
            let total_nodes: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Node""#)
                .fetch_one(&state.db)
                .await
                .map_err(|e| e.to_string())?;
            let online_nodes: i64 =
                sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Node" WHERE status = 'ONLINE'"#)
                    .fetch_one(&state.db)
                    .await
                    .map_err(|e| e.to_string())?;
            let total_traffic: i64 = sqlx::query_scalar(
                r#"SELECT COALESCE(SUM("usedTraffic"), 0)::bigint FROM "Client""#,
            )
            .fetch_one(&state.db)
            .await
            .map_err(|e| e.to_string())?;
            Ok(json!({
                "clients": { "total": total_clients, "active": active_clients },
                "nodes": { "total": total_nodes, "online": online_nodes },
                "totalTrafficBytes": total_traffic,
                "activeSessions": state.hub.get_sessions(None).len()
            }))
        }
        "list_clients" => {
            let search = args.get("search").and_then(Value::as_str).unwrap_or("").trim();
            let limit = args
                .get("limit")
                .and_then(Value::as_i64)
                .unwrap_or(20)
                .clamp(1, 100);
            let sf = args.get("statusFilter").and_then(Value::as_str).unwrap_or("");
            let now = crate::db::now();
            let soon = now + chrono::Duration::days(7);
            let pattern = format!("%{search}%");
            let rows = sqlx::query(
                r#"SELECT id, username, email, banned, "usedTraffic", "trafficLimit", "expireAt", "lastActiveAt", "ipLimit"
                   FROM "Client"
                   WHERE ($1 = '' OR username ILIKE $2 OR COALESCE(email, '') ILIKE $2)
                     AND ($3 = '' OR ($3 = 'expired' AND "expireAt" IS NOT NULL AND "expireAt" < $4)
                                   OR ($3 = 'expiring' AND "expireAt" IS NOT NULL AND "expireAt" >= $4 AND "expireAt" <= $5)
                                   OR ($3 = 'over_quota' AND "trafficLimit" > 0 AND "usedTraffic" >= "trafficLimit")
                                   OR ($3 = 'on_hold' AND COALESCE("onHold", false) = true))
                   ORDER BY "createdAt" DESC
                   LIMIT $6"#,
            )
            .bind(search)
            .bind(&pattern)
            .bind(sf)
            .bind(now)
            .bind(soon)
            .bind(limit)
            .fetch_all(&state.db)
            .await
            .map_err(|e| e.to_string())?;
            let list: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    let exp: Option<chrono::NaiveDateTime> = r.try_get("expireAt").ok().flatten();
                    let last: Option<chrono::NaiveDateTime> = r.try_get("lastActiveAt").ok().flatten();
                    json!({
                        "id": r.try_get::<String, _>("id").unwrap_or_default(),
                        "username": r.try_get::<String, _>("username").unwrap_or_default(),
                        "email": r.try_get::<Option<String>, _>("email").ok().flatten(),
                        "banned": r.try_get::<bool, _>("banned").unwrap_or(false),
                        "usedTraffic": r.try_get::<i64, _>("usedTraffic").unwrap_or(0),
                        "trafficLimit": r.try_get::<i64, _>("trafficLimit").unwrap_or(0),
                        "ipLimit": r.try_get::<Option<i32>, _>("ipLimit").ok().flatten(),
                        "expireAt": exp.map(|d| crate::db::ts::format_iso(&d)),
                        "lastActiveAt": last.map(|d| crate::db::ts::format_iso(&d)),
                    })
                })
                .collect();
            Ok(json!({ "clients": list }))
        }
        "get_client" => {
            let key = args
                .get("id")
                .and_then(Value::as_str)
                .or_else(|| args.get("username").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Provide 'username' or 'id'".to_string())?;
            let r = sqlx::query(
                r#"SELECT id, uuid, username, email, banned, "usedTraffic", "trafficLimit", "expireAt", "subToken", "ipLimit", "externalSquadId"
                   FROM "Client" WHERE id = $1 OR LOWER(username) = LOWER($1) LIMIT 1"#,
            )
            .bind(key)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Client not found".to_string())?;
            let exp: Option<chrono::NaiveDateTime> = r.try_get("expireAt").ok().flatten();
            let sub_token: String = r.try_get("subToken").unwrap_or_default();
            Ok(json!({
                "id": r.try_get::<String, _>("id").unwrap_or_default(),
                "uuid": r.try_get::<String, _>("uuid").unwrap_or_default(),
                "username": r.try_get::<String, _>("username").unwrap_or_default(),
                "email": r.try_get::<Option<String>, _>("email").ok().flatten(),
                "banned": r.try_get::<bool, _>("banned").unwrap_or(false),
                "usedTraffic": r.try_get::<i64, _>("usedTraffic").unwrap_or(0),
                "trafficLimit": r.try_get::<i64, _>("trafficLimit").unwrap_or(0),
                "ipLimit": r.try_get::<Option<i32>, _>("ipLimit").ok().flatten(),
                "externalSquadId": r.try_get::<Option<String>, _>("externalSquadId").ok().flatten(),
                "expireAt": exp.map(|d| crate::db::ts::format_iso(&d)),
                "subUrl": format!("{}/sub/{sub_token}", state.cfg.sub_url.trim_end_matches('/'))
            }))
        }
        "extend_client" => {
            let username = args
                .get("username")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "username is required".to_string())?;
            let days = args
                .get("days")
                .and_then(Value::as_i64)
                .ok_or_else(|| "days is required".to_string())?
                .clamp(1, 3650);
            let r = sqlx::query(
                r#"SELECT id, "expireAt", "subToken" FROM "Client" WHERE LOWER(username) = LOWER($1) LIMIT 1"#,
            )
            .bind(username)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Client not found".to_string())?;
            let cid: String = r.try_get("id").map_err(|e| e.to_string())?;
            let cur: Option<chrono::NaiveDateTime> = r.try_get("expireAt").ok().flatten();
            let tok: String = r.try_get("subToken").map_err(|e| e.to_string())?;
            let now = crate::db::now();
            let next_exp = cur.filter(|d| *d > now).unwrap_or(now) + chrono::Duration::days(days);
            sqlx::query(r#"UPDATE "Client" SET "expireAt" = $2, "updatedAt" = $3 WHERE id = $1"#)
                .bind(&cid)
                .bind(next_exp)
                .bind(now)
                .execute(&state.db)
                .await
                .map_err(|e| e.to_string())?;
            let _ = enforcement::enforce_client_policies(state, &cid).await;
            state.cache.del_sub_token(&tok);
            state.invalidate_derived();
            outbox::spawn_broadcast_config_update(state);
            Ok(json!({ "ok": true, "clientId": cid, "expireAt": crate::db::ts::format_iso(&next_exp) }))
        }
        "list_nodes" => {
            let rows = sqlx::query(
                r#"SELECT id, name, host, status::text AS status, "cpuUsage", "memUsage", "lastPingMs", "xrayVersion", "singboxVersion"
                   FROM "Node" ORDER BY name ASC"#,
            )
            .fetch_all(&state.db)
            .await
            .map_err(|e| e.to_string())?;
            let nodes: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    json!({
                        "id": r.try_get::<String, _>("id").unwrap_or_default(),
                        "name": r.try_get::<String, _>("name").unwrap_or_default(),
                        "host": r.try_get::<String, _>("host").unwrap_or_default(),
                        "status": r.try_get::<String, _>("status").unwrap_or_default(),
                        "cpuUsage": r.try_get::<Option<f64>, _>("cpuUsage").ok().flatten(),
                        "memUsage": r.try_get::<Option<f64>, _>("memUsage").ok().flatten(),
                        "lastPingMs": r.try_get::<Option<i32>, _>("lastPingMs").ok().flatten(),
                        "xrayVersion": r.try_get::<Option<String>, _>("xrayVersion").ok().flatten(),
                        "singboxVersion": r.try_get::<Option<String>, _>("singboxVersion").ok().flatten(),
                    })
                })
                .collect();
            Ok(json!({ "nodes": nodes }))
        }
        "diagnose_node" => {
            let node_id = args
                .get("nodeId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "nodeId is required".to_string())?;
            valid_id(node_id).map_err(|e| e.to_string())?;
            run_node_doctor(state, node_id)
                .await
                .map_err(|e| e.to_string())
        }
        "list_sessions" => {
            let nid = args.get("nodeId").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
            let items: Vec<Value> = state
                .hub
                .get_sessions(nid)
                .into_iter()
                .map(|(node_id, s)| {
                    json!({
                        "nodeId": node_id,
                        "sessionId": s.id,
                        "clientId": s.client_id,
                        "username": s.username,
                        "sourceIp": s.source_ip,
                        "protocol": s.protocol,
                        "uptimeSecs": s.uptime_secs
                    })
                })
                .collect();
            Ok(json!({ "sessions": items }))
        }
        "drop_session" => {
            let node_id = args
                .get("nodeId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "nodeId is required".to_string())?;
            valid_id(node_id).map_err(|e| e.to_string())?;
            let sid = args.get("sessionId").and_then(Value::as_str).map(ToString::to_string);
            let cid = args.get("clientId").and_then(Value::as_str).map(ToString::to_string);
            let ip = args.get("sourceIp").and_then(Value::as_str).map(ToString::to_string);
            state
                .hub
                .drop_local_session(node_id, sid.as_deref(), cid.as_deref(), ip.as_deref());
            let _ = node_client::drop_session(
                state,
                node_id,
                DropSessionCmd {
                    command_id: crate::db::new_id(),
                    session_id: sid,
                    client_id: cid,
                    source_ip: ip,
                },
            )
            .await;
            Ok(json!({ "ok": true }))
        }
        "list_squads" => {
            let int_rows = sqlx::query(r#"SELECT id, name, description FROM "InternalSquad" ORDER BY name ASC"#)
                .fetch_all(&state.db)
                .await
                .map_err(|e| e.to_string())?;
            let ext_rows = sqlx::query(r#"SELECT id, name, "profileTitle", "templateId" FROM "ExternalSquad" ORDER BY name ASC"#)
                .fetch_all(&state.db)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "internalSquads": int_rows.into_iter().map(|r| json!({
                    "id": r.try_get::<String, _>("id").unwrap_or_default(),
                    "name": r.try_get::<String, _>("name").unwrap_or_default(),
                    "description": r.try_get::<Option<String>, _>("description").ok().flatten(),
                })).collect::<Vec<_>>(),
                "externalSquads": ext_rows.into_iter().map(|r| json!({
                    "id": r.try_get::<String, _>("id").unwrap_or_default(),
                    "name": r.try_get::<String, _>("name").unwrap_or_default(),
                    "profileTitle": r.try_get::<Option<String>, _>("profileTitle").ok().flatten(),
                    "templateId": r.try_get::<Option<String>, _>("templateId").ok().flatten(),
                })).collect::<Vec<_>>()
            }))
        }
        "scan_sni" => {
            let targets: Vec<String> = args
                .get("targets")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let results = sni_probe::scan_sni_candidates(&targets).await;
            serde_json::to_value(json!({ "results": results })).map_err(|e| e.to_string())
        }
        "e2e_test_inbound" => {
            let inbound_id = args
                .get("inboundId")
                .and_then(Value::as_str)
                .ok_or_else(|| "inboundId is required".to_string())?;
            valid_id(inbound_id).map_err(|e| e.to_string())?;
            let report = crate::services::e2e_probe::run_e2e_handshake_test(state, inbound_id, None)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "sub_xray_client" => {
            let client_id = args
                .get("clientId")
                .and_then(Value::as_str)
                .ok_or_else(|| "clientId is required".to_string())?;
            let ua = args
                .get("userAgent")
                .and_then(Value::as_str)
                .unwrap_or("tachyon-core/0.6.9");
            valid_id(client_id).map_err(|e| e.to_string())?;
            let ib_rows = sqlx::query(
                r#"SELECT DISTINCT i.id, i.protocol, i.tag, i.settings, i.stream
                   FROM "Inbound" i
                   WHERE i.enable = true
                     AND (
                       EXISTS (SELECT 1 FROM "ClientInbound" ci WHERE ci."inboundId" = i.id AND ci."clientId" = $1 AND ci.enable = true)
                       OR EXISTS (
                         SELECT 1 FROM "ClientInternalSquad" cis
                         JOIN "InternalSquadInbound" isi ON isi."squadId" = cis."squadId"
                         WHERE isi."inboundId" = i.id AND cis."clientId" = $1
                       )
                     )"#,
            )
            .bind(client_id)
            .fetch_all(&state.db)
            .await
            .map_err(|e| e.to_string())?;
            let mut compat = Vec::new();
            for ir in ib_rows {
                let db_p: crate::db::enums::DbProtocol = ir.try_get("protocol").map_err(|e| e.to_string())?;
                let p = crate::db::enums::Protocol::from(db_p);
                let st: Value = ir.try_get("settings").map_err(|e| e.to_string())?;
                let sr: Value = ir.try_get("stream").map_err(|e| e.to_string())?;
                let rep = crate::services::e2e_probe::analyze_inbound_compatibility(p, &st, &sr);
                compat.push(json!({
                    "inboundId": ir.try_get::<String, _>("id").unwrap_or_default(),
                    "tag": ir.try_get::<String, _>("tag").unwrap_or_default(),
                    "issues": rep.issues,
                }));
            }
            Ok(json!({
                "clientId": client_id,
                "simulatedUserAgent": ua,
                "inboundCompatibility": compat,
            }))
        }
        "list_sni_relays" => {
            let rows = sqlx::query(
                r#"SELECT r.id, r.name, en.name AS entry_name, r."entryPort", r."exitHost", r."exitPort", r.sni, r.mode, r.status, r."lastLatencyMs"
                   FROM "SniRelay" r JOIN "Node" en ON en.id = r."entryNodeId"
                   ORDER BY r."createdAt" DESC"#,
            )
            .fetch_all(&state.db)
            .await
            .map_err(|e| e.to_string())?;
            let list: Vec<Value> = rows
                .into_iter()
                .filter_map(|r| {
                    Some(json!({
                        "id": r.try_get::<String, _>("id").ok()?,
                        "name": r.try_get::<String, _>("name").ok()?,
                        "entryNode": r.try_get::<String, _>("entry_name").ok()?,
                        "entryPort": r.try_get::<i32, _>("entryPort").ok()?,
                        "exitHost": r.try_get::<String, _>("exitHost").ok()?,
                        "exitPort": r.try_get::<i32, _>("exitPort").ok()?,
                        "sni": r.try_get::<String, _>("sni").ok()?,
                        "mode": r.try_get::<String, _>("mode").ok()?,
                        "status": r.try_get::<String, _>("status").ok()?,
                        "lastLatencyMs": r.try_get::<Option<i32>, _>("lastLatencyMs").ok().flatten(),
                    }))
                })
                .collect();
            Ok(json!({ "relays": list }))
        }
        "list_probe_blocks" => {
            let reports = sqlx::query(
                r#"SELECT p."probeSource", p.asn, p.isp, p."targetHost", p.status, p."rttMs", p.regime
                   FROM "ProbeReport" p ORDER BY p."createdAt" DESC LIMIT 25"#,
            )
            .fetch_all(&state.db)
            .await
            .map_err(|e| e.to_string())?;
            let rules = sqlx::query(
                r#"SELECT id, name, "matchAsn", "blockedNodeId", active, "autoTriggered" FROM "ProbeFailoverRule""#,
            )
            .fetch_all(&state.db)
            .await
            .map_err(|e| e.to_string())?;
            Ok(json!({
                "recentReports": reports.into_iter().filter_map(|r| Some(json!({
                    "source": r.try_get::<String, _>("probeSource").ok()?,
                    "asn": r.try_get::<Option<String>, _>("asn").ok().flatten(),
                    "targetHost": r.try_get::<String, _>("targetHost").ok()?,
                    "status": r.try_get::<String, _>("status").ok()?,
                    "rttMs": r.try_get::<Option<f64>, _>("rttMs").ok().flatten(),
                }))).collect::<Vec<_>>(),
                "failoverRules": rules.into_iter().filter_map(|r| Some(json!({
                    "id": r.try_get::<String, _>("id").ok()?,
                    "name": r.try_get::<String, _>("name").ok()?,
                    "matchAsn": r.try_get::<Option<String>, _>("matchAsn").ok().flatten(),
                    "active": r.try_get::<bool, _>("active").ok()?,
                    "autoTriggered": r.try_get::<bool, _>("autoTriggered").ok()?,
                }))).collect::<Vec<_>>(),
            }))
        }
        "list_node_revisions" => {
            let node_id = args
                .get("nodeId")
                .and_then(Value::as_str)
                .ok_or_else(|| "nodeId is required".to_string())?;
            valid_id(node_id).map_err(|e| e.to_string())?;
            let rows = sqlx::query(
                r#"SELECT id, revision, "actorName", reason, "canaryStatus", "createdAt"
                   FROM "NodeConfigRevision" WHERE "nodeId" = $1 ORDER BY revision DESC LIMIT 20"#,
            )
            .bind(node_id)
            .fetch_all(&state.db)
            .await
            .map_err(|e| e.to_string())?;
            Ok(json!({
                "revisions": rows.into_iter().filter_map(|r| {
                    let ts: chrono::NaiveDateTime = r.try_get("createdAt").ok()?;
                    Some(json!({
                        "id": r.try_get::<String, _>("id").ok()?,
                        "revision": r.try_get::<i32, _>("revision").ok()?,
                        "actorName": r.try_get::<Option<String>, _>("actorName").ok().flatten(),
                        "reason": r.try_get::<Option<String>, _>("reason").ok().flatten(),
                        "canaryStatus": r.try_get::<String, _>("canaryStatus").ok()?,
                        "createdAt": crate::db::ts::format_iso(&ts),
                    }))
                }).collect::<Vec<_>>()
            }))
        }
        other => Err(format!("Unknown MCP tool: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_catalog_exposes_15_valid_tools_and_initialize() {
        let tools = mcp_tools_catalog();
        assert_eq!(tools.len(), 15);
        for t in &tools {
            assert!(t.get("name").and_then(Value::as_str).is_some());
            assert!(t.get("inputSchema").is_some());
        }
        let init = build_initialize_result();
        assert_eq!(init["protocolVersion"], "2024-11-05");
        assert_eq!(init["serverInfo"]["name"], "sable-panel");
    }
}
