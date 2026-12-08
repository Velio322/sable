use crate::api::common::{ok, valid_id, AppJson};
use crate::api::mcp::{execute_tool, mcp_tools_catalog};
use crate::audit::{self, AuditEntry};
use crate::auth::crypto::{open_if_encrypted, seal_if_key};
use crate::auth::extract::AuthUser;
use crate::db::enums::{DbProtocol, Protocol};
use crate::error::{AppError, AppResult};
use crate::net::{user_agent, ClientIp};
use crate::services::{e2e_probe, outbox};
use crate::state::AppState;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

const COPILOT_AAD: &str = "copilot:api_key";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/config", get(get_config).put(save_config))
        .route("/chat", post(chat))
        .route("/execute-action", post(execute_action))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveConfigReq {
    provider: Option<String>,
    api_url: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChatMessage {
    role: String,
    content: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChatReq {
    messages: Vec<ChatMessage>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExecuteActionReq {
    action_type: String,
    args: Value,
}

async fn load_setting_str(state: &AppState, key: &str) -> String {
    sqlx::query_scalar::<_, Value>(r#"SELECT value FROM "SystemSetting" WHERE key = $1"#)
        .bind(key)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .and_then(|v| v.as_str().map(ToString::to_string))
        .unwrap_or_default()
}

async fn upsert_setting(state: &AppState, key: &str, val: Value) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO "SystemSetting" (key, value, "updatedAt")
           VALUES ($1, $2, $3)
           ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, "updatedAt" = EXCLUDED."updatedAt""#,
    )
    .bind(key)
    .bind(val)
    .bind(crate::db::now())
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn get_config(State(state): State<AppState>, user: AuthUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let provider = {
        let p = load_setting_str(&state, "copilot_provider").await;
        if p.is_empty() { "local".to_string() } else { p }
    };
    let api_url = load_setting_str(&state, "copilot_api_url").await;
    let model = load_setting_str(&state, "copilot_model").await;
    let sealed_key = load_setting_str(&state, "copilot_api_key").await;

    Ok(Json(json!({
        "provider": provider,
        "apiUrl": api_url,
        "model": model,
        "hasApiKey": !sealed_key.is_empty(),
    })))
}

async fn save_config(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<SaveConfigReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if let Some(p) = body.provider {
        upsert_setting(&state, "copilot_provider", json!(p.trim().to_ascii_lowercase())).await?;
    }
    if let Some(u) = body.api_url {
        upsert_setting(&state, "copilot_api_url", json!(u.trim())).await?;
    }
    if let Some(m) = body.model {
        upsert_setting(&state, "copilot_model", json!(m.trim())).await?;
    }
    if let Some(k) = body.api_key {
        let trimmed = k.trim();
        if trimmed.is_empty() {
            upsert_setting(&state, "copilot_api_key", json!("")).await?;
        } else {
            let sealed = seal_if_key(state.encryption_key(), trimmed, COPILOT_AAD)?;
            upsert_setting(&state, "copilot_api_key", json!(sealed)).await?;
        }
    }
    Ok(ok())
}

fn is_read_only_tool(name: &str) -> bool {
    !matches!(name, "extend_client" | "drop_session")
}

async fn run_local_diagnostic_engine(
    state: &AppState,
    query: &str,
) -> Value {
    let q = query.to_ascii_lowercase();
    let mut tool_calls = Vec::new();
    let mut proposed_actions = Vec::new();
    let mut lines = Vec::new();

    // Always gather overview unless purely scoped
    if let Ok(ov) = execute_tool(state, "panel_overview", &json!({})).await {
        tool_calls.push(json!({ "name": "panel_overview", "summary": "Fetched fleet & client summary" }));
        lines.push(format!(
            "**Сводка кластера:** узлов онлайн `{}/{}` · клиентов `{}` · активных сессий `{}`",
            ov["onlineNodes"], ov["totalNodes"], ov["totalClients"], ov["activeSessions"]
        ));
    }

    if q.contains("compat")
        || q.contains("openwrt")
        || q.contains("tachyon")
        || q.contains("sing")
        || q.contains("не работа")
        || q.contains("mldsa")
        || q.contains("несовмест")
        || q.contains("провер")
    {
        if let Ok(inbounds) = sqlx::query(
            r#"SELECT id, tag, protocol, settings, stream FROM "Inbound" WHERE enable = true ORDER BY tag ASC"#,
        )
        .fetch_all(&state.db)
        .await
        {
            let mut found = 0usize;
            for r in inbounds {
                let ib_id: String = r.try_get("id").unwrap_or_default();
                let tag: String = r.try_get("tag").unwrap_or_default();
                let db_p: DbProtocol = match r.try_get("protocol") {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let proto: Protocol = db_p.into();
                let st: Value = r.try_get("settings").unwrap_or_else(|_| json!({}));
                let sr: Value = r.try_get("stream").unwrap_or_else(|_| json!({}));
                let rep = e2e_probe::analyze_inbound_compatibility(proto, &st, &sr);
                for iss in rep.issues {
                    found += 1;
                    lines.push(format!("- ⚠️ **{}** (`{}`): {}", tag, iss.code, iss.message));
                    if let Some(af) = iss.autofix_action {
                        proposed_actions.push(json!({
                            "id": format!("{ib_id}:{af}"),
                            "label": format!("Autofix {tag}: {af}"),
                            "actionType": "autofix_inbound",
                            "args": { "inboundId": ib_id, "action": af }
                        }));
                    }
                }
            }
            tool_calls.push(json!({ "name": "analyze_inbound_compatibility", "summary": format!("Scanned all enabled inbounds ({found} issues)") }));
            if found == 0 {
                lines.push("✅ **Совместимость:** все активные инбаунды совместимы с OpenWrt/tachyon-core, sing-box, Happ и Xray.".to_string());
            }
        }
    }

    if q.contains("нод") || q.contains("node") || q.contains("пинг") || q.contains("оффлайн") || q.contains("провер") {
        if let Ok(nodes) = execute_tool(state, "list_nodes", &json!({})).await {
            tool_calls.push(json!({ "name": "list_nodes", "summary": "Listed all nodes" }));
            if let Some(arr) = nodes.as_array() {
                let offline: Vec<String> = arr
                    .iter()
                    .filter(|n| n["status"].as_str() != Some("ONLINE"))
                    .filter_map(|n| n["name"].as_str().map(ToString::to_string))
                    .collect();
                if offline.is_empty() {
                    lines.push(format!("✅ **Ноды:** все `{}` нод(ы) в статусе `ONLINE`.", arr.len()));
                } else {
                    lines.push(format!("🔴 **Оффлайн ноды:** {}", offline.join(", ")));
                }
            }
        }
    }

    if q.contains("asn") || q.contains("блок") || q.contains("block") || q.contains("dpi") || q.contains("probe") || q.contains("hetzner") {
        if let Ok(pb) = execute_tool(state, "list_probe_blocks", &json!({})).await {
            tool_calls.push(json!({ "name": "list_probe_blocks", "summary": "Checked probe reports & failover rules" }));
            let active_rules = pb["failoverRules"]
                .as_array()
                .map(|a| a.iter().filter(|r| r["active"].as_bool() == Some(true)).count())
                .unwrap_or(0);
            let total_reports = pb["recentReports"].as_array().map(|a| a.len()).unwrap_or(0);
            lines.push(format!(
                "📡 **DPI / Probe Mesh:** последних отчётов `{total_reports}`, активных failover-правил `{active_rules}`."
            ));
        }
    }

    if q.contains("relay") || q.contains("реле") {
        if let Ok(rl) = execute_tool(state, "list_sni_relays", &json!({})).await {
            tool_calls.push(json!({ "name": "list_sni_relays", "summary": "Listed SNI relays" }));
            let cnt = rl["relays"].as_array().map(|a| a.len()).unwrap_or(0);
            lines.push(format!("🔀 **SNI Relays:** настроено `{cnt}` релеев."));
        }
    }

    if q.contains("сесс") || q.contains("session") {
        if let Ok(sess) = execute_tool(state, "list_sessions", &json!({})).await {
            tool_calls.push(json!({ "name": "list_sessions", "summary": "Listed live sessions" }));
            let cnt = sess.as_array().map(|a| a.len()).unwrap_or(0);
            lines.push(format!("🌐 **Активные сессии:** `{cnt}` туннелей онлайн."));
        }
    }

    if lines.len() <= 1 {
        lines.push("💡 Подсказка: спроси про **ноды**, **совместимость OpenWrt/sing-box**, **блокировки ASN/probe**, **релеи** или подключи внешний LLM API в настройках Copilot для свободного диалога.".to_string());
    }

    json!({
        "provider": "local",
        "reply": lines.join("\n\n"),
        "toolCalls": tool_calls,
        "proposedActions": proposed_actions,
    })
}

async fn call_openai_compatible(
    state: &AppState,
    api_url: &str,
    api_key: &str,
    model: &str,
    messages: &[ChatMessage],
) -> AppResult<Value> {
    let endpoint = if api_url.trim_end_matches('/').ends_with("/chat/completions") {
        api_url.trim().to_string()
    } else {
        format!("{}/chat/completions", api_url.trim_end_matches('/'))
    };
    let tools: Vec<Value> = mcp_tools_catalog()
        .into_iter()
        .filter(|t| is_read_only_tool(t["name"].as_str().unwrap_or("")))
        .map(|t| {
            json!({
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["inputSchema"],
                }
            })
        })
        .collect();

    let mut conv: Vec<Value> = vec![json!({
        "role": "system",
        "content": "You are Sable Ops Copilot inside a multi-protocol VPN management panel. Use MCP tools to diagnose real state concisely in the user's language. Never invent metrics."
    })];
    for m in messages {
        conv.push(json!({ "role": m.role, "content": m.content }));
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| AppError::internal(e.to_string()))?;

    let mut tool_log = Vec::new();
    for _ in 0..5 {
        let mut req = client.post(&endpoint).json(&json!({
            "model": model,
            "messages": conv,
            "tools": tools,
        }));
        if !api_key.is_empty() {
            req = req.bearer_auth(api_key);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::service_unavailable(format!("Copilot LLM request failed: {e}")))?;
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(AppError::service_unavailable(format!("Copilot LLM HTTP error: {txt}")));
        }
        let data: Value = resp
            .json()
            .await
            .map_err(|e| AppError::service_unavailable(e.to_string()))?;
        let msg = &data["choices"][0]["message"];
        if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array).filter(|c| !c.is_empty()) {
            conv.push(msg.clone());
            for call in calls {
                let call_id = call["id"].as_str().unwrap_or("call_1");
                let name = call["function"]["name"].as_str().unwrap_or("");
                let raw_args = call["function"]["arguments"].as_str().unwrap_or("{}");
                let args: Value = serde_json::from_str(raw_args).unwrap_or_else(|_| json!({}));
                let res = if is_read_only_tool(name) {
                    execute_tool(state, name, &args)
                        .await
                        .unwrap_or_else(|e| json!({ "error": e }))
                } else {
                    json!({ "error": "Mutating tool requires explicit user approval" })
                };
                tool_log.push(json!({ "name": name, "summary": "Executed via LLM tool call" }));
                conv.push(json!({
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": serde_json::to_string(&res).unwrap_or_default(),
                }));
            }
            continue;
        }
        let reply = msg["content"].as_str().unwrap_or("No response").to_string();
        return Ok(json!({
            "provider": "openai-compatible",
            "reply": reply,
            "toolCalls": tool_log,
            "proposedActions": [],
        }));
    }

    Ok(json!({
        "provider": "openai-compatible",
        "reply": "Reached max tool-calling rounds.",
        "toolCalls": tool_log,
        "proposedActions": [],
    }))
}

async fn chat(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<ChatReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let provider = load_setting_str(&state, "copilot_provider").await;
    let api_url = load_setting_str(&state, "copilot_api_url").await;
    let model = load_setting_str(&state, "copilot_model").await;
    let sealed_key = load_setting_str(&state, "copilot_api_key").await;
    let api_key = if sealed_key.is_empty() {
        String::new()
    } else {
        open_if_encrypted(state.encryption_key(), &sealed_key, COPILOT_AAD).unwrap_or_default()
    };

    if matches!(provider.as_str(), "openai" | "ollama") && (!api_url.is_empty() || provider == "openai") {
        let base_url = if api_url.is_empty() {
            "https://api.openai.com/v1"
        } else {
            api_url.as_str()
        };
        let eff_model = if model.is_empty() { "gpt-4o-mini" } else { model.as_str() };
        if let Ok(out) = call_openai_compatible(&state, base_url, &api_key, eff_model, &body.messages).await {
            return Ok(Json(out));
        }
    }

    let last_msg = body
        .messages
        .last()
        .map(|m| m.content.as_str())
        .unwrap_or("status");
    Ok(Json(run_local_diagnostic_engine(&state, last_msg).await))
}

async fn execute_action(
    State(state): State<AppState>,
    user: AuthUser,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    AppJson(body): AppJson<ExecuteActionReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let res = match body.action_type.as_str() {
        "autofix_inbound" => {
            let ib_id = body
                .args
                .get("inboundId")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::bad_request("inboundId required"))?;
            let action = body
                .args
                .get("action")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::bad_request("action required"))?;
            valid_id(ib_id)?;

            let row = sqlx::query(r#"SELECT "nodeId", stream FROM "Inbound" WHERE id = $1"#)
                .bind(ib_id)
                .fetch_optional(&state.db)
                .await?
                .ok_or_else(|| AppError::not_found("Inbound not found"))?;
            let node_id: String = row.try_get("nodeId")?;
            let mut stream: Value = row.try_get("stream")?;
            let obj = stream
                .as_object_mut()
                .ok_or_else(|| AppError::bad_request("Invalid stream JSON"))?;
            match action {
                "remove_mldsa65" => {
                    obj.remove("mldsa65Seed");
                    obj.remove("mldsa65Verify");
                    if let Some(r) = obj.get_mut("realitySettings").and_then(Value::as_object_mut) {
                        r.remove("mldsa65Seed");
                        r.remove("mldsa65Verify");
                    }
                }
                "set_xhttp_mode_auto" => {
                    if let Some(x) = obj.get_mut("xhttpSettings").and_then(Value::as_object_mut) {
                        x.insert("mode".to_string(), json!("auto"));
                    }
                }
                "set_h2_alpn" => {
                    obj.insert("alpn".to_string(), json!(["h2", "http/1.1"]));
                }
                _ => return Err(AppError::bad_request("Unsupported autofix action")),
            }
            sqlx::query(r#"UPDATE "Inbound" SET stream = $1, "updatedAt" = $2 WHERE id = $3"#)
                .bind(&stream)
                .bind(crate::db::now())
                .bind(ib_id)
                .execute(&state.db)
                .await?;
            outbox::spawn_push_config(state.clone(), node_id);
            state.invalidate_derived();
            json!({ "ok": true, "applied": action })
        }
        "extend_client" | "drop_session" => execute_tool(&state, &body.action_type, &body.args)
            .await
            .map_err(AppError::bad_request)?,
        other => return Err(AppError::bad_request(format!("Unknown copilot action: {other}"))),
    };

    audit::spawn(
        &state.db,
        AuditEntry::new("COPILOT_ACTION", "copilot")
            .user(&user.id)
            .details(json!({ "actionType": body.action_type, "args": body.args }))
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );

    Ok(Json(res))
}
