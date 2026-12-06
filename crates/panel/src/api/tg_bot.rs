use crate::api::common::AppJson;
use crate::auth::crypto::{ct_eq, sha256_hex};
use crate::auth::extract::AuthUser;
use crate::error::AppResult;
use crate::services::{enforcement, node_client, outbox, telegram};
use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use mypanel_proto::DropSessionCmd;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/webhook", post(webhook))
        .route("/set-webhook", post(set_webhook))
}

/// Derives a deterministic 32-char URL-safe secret token for Telegram webhook verification.
pub(crate) fn derive_webhook_secret(bot_token: &str) -> String {
    let input = format!("{bot_token}:sable-tg-webhook");
    let hex = sha256_hex(&input);
    hex[..32.min(hex.len())].to_string()
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BotCommand<'a> {
    Start,
    Help,
    Status,
    Nodes,
    Client(&'a str),
    Extend(&'a str, i64),
    Ban(&'a str),
    Unban(&'a str),
    Kick(&'a str),
    My,
    Unknown,
}

pub(crate) fn parse_bot_command(raw: &str) -> BotCommand<'_> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split_whitespace();
    let Some(first) = parts.next() else {
        return BotCommand::Unknown;
    };
    let cmd = first.split('@').next().unwrap_or(first);
    match cmd.to_ascii_lowercase().as_str() {
        "/start" => BotCommand::Start,
        "/help" => BotCommand::Help,
        "/status" => BotCommand::Status,
        "/nodes" => BotCommand::Nodes,
        "/my" | "/sub" => BotCommand::My,
        "/client" => match parts.next() {
            Some(u) if !u.is_empty() => BotCommand::Client(u),
            _ => BotCommand::Unknown,
        },
        "/ban" => match parts.next() {
            Some(u) if !u.is_empty() => BotCommand::Ban(u),
            _ => BotCommand::Unknown,
        },
        "/unban" => match parts.next() {
            Some(u) if !u.is_empty() => BotCommand::Unban(u),
            _ => BotCommand::Unknown,
        },
        "/kick" => match parts.next() {
            Some(u) if !u.is_empty() => BotCommand::Kick(u),
            _ => BotCommand::Unknown,
        },
        "/extend" => match (parts.next(), parts.next().and_then(|d| d.parse::<i64>().ok())) {
            (Some(u), Some(days)) if !u.is_empty() => BotCommand::Extend(u, days.clamp(1, 3650)),
            _ => BotCommand::Unknown,
        },
        _ => BotCommand::Unknown,
    }
}

fn format_gb(bytes: i64) -> String {
    if bytes <= 0 {
        return "0 GB".to_string();
    }
    let gb = (bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    format!("{gb:.2} GB")
}

async fn webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(update): Json<Value>,
) -> Response {
    let cfg = telegram::load_telegram_config(&state).await;
    let Some(token) = cfg.bot_token.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return (StatusCode::FORBIDDEN, "Telegram bot token not configured").into_response();
    };
    let expected = derive_webhook_secret(token);
    let provided = headers
        .get("x-telegram-bot-api-secret-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct_eq(provided, &expected) {
        return (StatusCode::FORBIDDEN, "Invalid webhook secret token").into_response();
    }

    let Some(msg) = update.get("message") else {
        return StatusCode::OK.into_response();
    };
    let Some(chat_id) = msg.pointer("/chat/id").and_then(Value::as_i64) else {
        return StatusCode::OK.into_response();
    };
    let from_id = msg
        .pointer("/from/id")
        .and_then(Value::as_i64)
        .unwrap_or(chat_id);
    let text = msg.get("text").and_then(Value::as_str).unwrap_or("");
    if text.trim().is_empty() {
        return StatusCode::OK.into_response();
    }

    let is_admin = cfg.admin_ids.contains(&from_id);
    let reply = if is_admin {
        handle_admin_command(&state, text).await
    } else {
        handle_user_command(&state, from_id, text).await
    };

    let _ = telegram::send_message(&state, chat_id, &reply).await;
    StatusCode::OK.into_response()
}

async fn handle_admin_command(state: &AppState, raw: &str) -> String {
    match parse_bot_command(raw) {
        BotCommand::Start | BotCommand::Help => concat!(
            "<b>Sable Admin Bot Commands</b>\n",
            "• /status — panel summary & active sessions\n",
            "• /nodes — node list & live load\n",
            "• /client &lt;username&gt; — inspect client & sub URL\n",
            "• /extend &lt;username&gt; &lt;days&gt; — extend subscription\n",
            "• /ban &lt;username&gt; | /unban &lt;username&gt;\n",
            "• /kick &lt;username&gt; — terminate active proxy sessions"
        )
        .to_string(),
        BotCommand::Status => {
            let total_clients: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Client""#)
                .fetch_one(&state.db)
                .await
                .unwrap_or(0);
            let active_clients: i64 =
                sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Client" WHERE banned = false"#)
                    .fetch_one(&state.db)
                    .await
                    .unwrap_or(0);
            let total_nodes: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Node""#)
                .fetch_one(&state.db)
                .await
                .unwrap_or(0);
            let online_nodes: i64 =
                sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Node" WHERE status = 'ONLINE'"#)
                    .fetch_one(&state.db)
                    .await
                    .unwrap_or(0);
            let total_used: i64 = sqlx::query_scalar(
                r#"SELECT COALESCE(SUM("usedTraffic"), 0)::bigint FROM "Client""#,
            )
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
            let sessions = state.hub.get_sessions(None).len();
            format!(
                "<b>Sable Status</b>\nNodes: <code>{online_nodes}/{total_nodes}</code> online\nClients: <code>{active_clients}/{total_clients}</code> active\nActive sessions: <code>{sessions}</code>\nTotal traffic: <code>{}</code>",
                format_gb(total_used)
            )
        }
        BotCommand::Nodes => {
            let rows = sqlx::query(
                r#"SELECT name, status::text AS status, "cpuUsage", "memUsage", "lastPingMs"
                   FROM "Node" ORDER BY name ASC LIMIT 25"#,
            )
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
            if rows.is_empty() {
                return "No nodes registered.".to_string();
            }
            let mut lines = vec!["<b>Nodes</b>".to_string()];
            for r in rows {
                let name: String = r.try_get("name").unwrap_or_default();
                let st: String = r.try_get("status").unwrap_or_default();
                let icon = if st == "ONLINE" { "🟢" } else { "🔴" };
                let cpu: f64 = r.try_get::<Option<f64>, _>("cpuUsage").ok().flatten().unwrap_or(0.0);
                let mem: f64 = r.try_get::<Option<f64>, _>("memUsage").ok().flatten().unwrap_or(0.0);
                let ping = r
                    .try_get::<Option<i32>, _>("lastPingMs")
                    .ok()
                    .flatten()
                    .map(|p| format!("{p}ms"))
                    .unwrap_or_else(|| "—".to_string());
                lines.push(format!(
                    "{icon} <b>{}</b> — CPU <code>{cpu:.0}%</code> · RAM <code>{mem:.0}%</code> · {ping}",
                    telegram::esc(&name)
                ));
            }
            lines.join("\n")
        }
        BotCommand::Client(uname) => {
            let row = sqlx::query(
                r#"SELECT username, banned, "usedTraffic", "trafficLimit", "expireAt", "subToken"
                   FROM "Client" WHERE LOWER(username) = LOWER($1) LIMIT 1"#,
            )
            .bind(uname)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
            let Some(r) = row else {
                return format!("Client <code>{}</code> not found.", telegram::esc(uname));
            };
            let username: String = r.try_get("username").unwrap_or_default();
            let banned: bool = r.try_get("banned").unwrap_or(false);
            let used: i64 = r.try_get("usedTraffic").unwrap_or(0);
            let limit: i64 = r.try_get("trafficLimit").unwrap_or(0);
            let exp: Option<chrono::NaiveDateTime> = r.try_get("expireAt").ok().flatten();
            let sub_token: String = r.try_get("subToken").unwrap_or_default();
            let sub_url = format!("{}/sub/{sub_token}", state.cfg.sub_url.trim_end_matches('/'));
            let lim_s = if limit > 0 { format_gb(limit) } else { "∞".to_string() };
            let exp_s = exp.map(|d| crate::db::ts::format_iso(&d)).unwrap_or_else(|| "Never".into());
            format!(
                "<b>Client: {}</b>\nStatus: <code>{}</code>\nTraffic: <code>{} / {lim_s}</code>\nExpires: <code>{exp_s}</code>\nSub: <code>{}</code>",
                telegram::esc(&username),
                if banned { "BANNED" } else { "ACTIVE" },
                format_gb(used),
                telegram::esc(&sub_url)
            )
        }
        BotCommand::Extend(uname, days) => {
            let row = sqlx::query(
                r#"SELECT id, username, "expireAt", "subToken"
                   FROM "Client" WHERE LOWER(username) = LOWER($1) LIMIT 1"#,
            )
            .bind(uname)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
            let Some(r) = row else {
                return format!("Client <code>{}</code> not found.", telegram::esc(uname));
            };
            let cid: String = r.try_get("id").unwrap_or_default();
            let username: String = r.try_get("username").unwrap_or_default();
            let cur: Option<chrono::NaiveDateTime> = r.try_get("expireAt").ok().flatten();
            let sub_token: String = r.try_get("subToken").unwrap_or_default();
            let now = crate::db::now();
            let base = cur.filter(|d| *d > now).unwrap_or(now);
            let next_exp = base + chrono::Duration::days(days);
            let _ = sqlx::query(r#"UPDATE "Client" SET "expireAt" = $2, "updatedAt" = $3 WHERE id = $1"#)
                .bind(&cid)
                .bind(next_exp)
                .bind(now)
                .execute(&state.db)
                .await;
            let _ = enforcement::enforce_client_policies(state, &cid).await;
            state.cache.del_sub_token(&sub_token);
            state.invalidate_derived();
            outbox::spawn_broadcast_config_update(state);
            format!(
                "✅ Extended <b>{}</b> by <code>+{days}d</code> (until <code>{}</code>).",
                telegram::esc(&username),
                crate::db::ts::format_iso(&next_exp)
            )
        }
        BotCommand::Ban(uname) | BotCommand::Unban(uname) => {
            let target_banned = matches!(parse_bot_command(raw), BotCommand::Ban(_));
            let row = sqlx::query(
                r#"UPDATE "Client" SET banned = $2, "updatedAt" = $3
                   WHERE LOWER(username) = LOWER($1)
                   RETURNING id, username, "subToken""#,
            )
            .bind(uname)
            .bind(target_banned)
            .bind(crate::db::now())
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
            let Some(r) = row else {
                return format!("Client <code>{}</code> not found.", telegram::esc(uname));
            };
            let cid: String = r.try_get("id").unwrap_or_default();
            let username: String = r.try_get("username").unwrap_or_default();
            let sub_token: String = r.try_get("subToken").unwrap_or_default();
            let _ = enforcement::enforce_client_policies(state, &cid).await;
            state.cache.del_sub_token(&sub_token);
            state.invalidate_derived();
            outbox::spawn_broadcast_config_update(state);
            format!(
                "{} Client <b>{}</b> is now <code>{}</code>.",
                if target_banned { "🚫" } else { "✅" },
                telegram::esc(&username),
                if target_banned { "BANNED" } else { "ACTIVE" }
            )
        }
        BotCommand::Kick(uname) => {
            let row = sqlx::query(r#"SELECT id, username FROM "Client" WHERE LOWER(username) = LOWER($1) LIMIT 1"#)
                .bind(uname)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
            let Some(r) = row else {
                return format!("Client <code>{}</code> not found.", telegram::esc(uname));
            };
            let cid: String = r.try_get("id").unwrap_or_default();
            let username: String = r.try_get("username").unwrap_or_default();
            let node_ids: Vec<String> = sqlx::query_scalar(
                r#"SELECT id FROM "Node" WHERE active = true AND status = 'ONLINE'"#,
            )
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
            for nid in &node_ids {
                state.hub.drop_local_session(nid, None, Some(&cid), None);
                state.hub.drop_local_session(nid, None, Some(&username), None);
                let _ = node_client::drop_session(
                    state,
                    nid,
                    DropSessionCmd {
                        command_id: crate::db::new_id(),
                        session_id: None,
                        client_id: Some(cid.clone()),
                        source_ip: None,
                    },
                )
                .await;
            }
            format!(
                "⚡ Dropped active sessions for <b>{}</b> across <code>{}</code> online node(s).",
                telegram::esc(&username),
                node_ids.len()
            )
        }
        BotCommand::My | BotCommand::Unknown => {
            "Unknown command or invalid syntax. Send /help for admin commands.".to_string()
        }
    }
}

async fn handle_user_command(state: &AppState, from_id: i64, raw: &str) -> String {
    match parse_bot_command(raw) {
        BotCommand::Start | BotCommand::Help | BotCommand::My => {
            let row = sqlx::query(
                r#"SELECT username, banned, "usedTraffic", "trafficLimit", "expireAt", "subToken"
                   FROM "Client" WHERE "telegramId" = $1 LIMIT 1"#,
            )
            .bind(from_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
            let Some(r) = row else {
                return format!(
                    "Your Telegram ID <code>{from_id}</code> is not linked to a subscription yet.\nShare this ID with your administrator to link your account."
                );
            };
            let username: String = r.try_get("username").unwrap_or_default();
            let banned: bool = r.try_get("banned").unwrap_or(false);
            let used: i64 = r.try_get("usedTraffic").unwrap_or(0);
            let limit: i64 = r.try_get("trafficLimit").unwrap_or(0);
            let exp: Option<chrono::NaiveDateTime> = r.try_get("expireAt").ok().flatten();
            let sub_token: String = r.try_get("subToken").unwrap_or_default();
            let sub_url = format!("{}/sub/{sub_token}", state.cfg.sub_url.trim_end_matches('/'));
            let lim_s = if limit > 0 { format_gb(limit) } else { "∞".to_string() };
            let exp_s = exp.map(|d| crate::db::ts::format_iso(&d)).unwrap_or_else(|| "Never".into());
            format!(
                "<b>Your Subscription ({})</b>\nStatus: <code>{}</code>\nTraffic: <code>{} / {lim_s}</code>\nExpires: <code>{exp_s}</code>\n\nLink:\n<code>{}</code>",
                telegram::esc(&username),
                if banned { "SUSPENDED" } else { "ACTIVE" },
                format_gb(used),
                telegram::esc(&sub_url)
            )
        }
        _ => "Send /my or /sub to view your subscription status and link.".to_string(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetWebhookReq {
    webhook_url: Option<String>,
}

async fn set_webhook(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<SetWebhookReq>,
) -> AppResult<Json<Value>> {
    user.require_super_admin()?;
    let cfg = telegram::load_telegram_config(&state).await;
    let Some(token) = cfg.bot_token.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Json(json!({
            "success": false,
            "error": "Telegram bot token is not configured"
        })));
    };
    let webhook_url = body
        .webhook_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            format!(
                "{}/api/v1/telegram/webhook",
                state.cfg.sub_url.trim_end_matches('/')
            )
        });
    if !webhook_url.starts_with("https://") {
        return Ok(Json(json!({
            "success": false,
            "webhookUrl": webhook_url,
            "error": "Telegram webhooks require an HTTPS URL (set SUB_URL to https://...)"
        })));
    }

    let secret = derive_webhook_secret(token);
    let url = format!("https://api.telegram.org/bot{token}/setWebhook");
    let resp = state
        .http_client
        .post(&url)
        .json(&json!({
            "url": webhook_url,
            "secret_token": secret,
            "allowed_updates": ["message"]
        }))
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => Ok(Json(json!({
            "success": true,
            "webhookUrl": webhook_url,
        }))),
        Ok(r) => {
            let status = r.status();
            let err_desc = r
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| v.get("description").and_then(Value::as_str).map(ToString::to_string))
                .unwrap_or_else(|| format!("HTTP {status}"));
            Ok(Json(json!({
                "success": false,
                "webhookUrl": webhook_url,
                "error": err_desc
            })))
        }
        Err(e) => Ok(Json(json!({
            "success": false,
            "webhookUrl": webhook_url,
            "error": format!("Request error: {e}")
        }))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_secret_is_32_hex_and_deterministic() {
        let s1 = derive_webhook_secret("123:ABC");
        let s2 = derive_webhook_secret("123:ABC");
        let s3 = derive_webhook_secret("456:DEF");
        assert_eq!(s1.len(), 32);
        assert_eq!(s1, s2);
        assert_ne!(s1, s3);
    }

    #[test]
    fn parses_admin_and_user_bot_commands() {
        assert_eq!(parse_bot_command("/status@MyBot"), BotCommand::Status);
        assert_eq!(parse_bot_command("/extend alice 30"), BotCommand::Extend("alice", 30));
        assert_eq!(parse_bot_command("/kick bob"), BotCommand::Kick("bob"));
        assert_eq!(parse_bot_command("/sub"), BotCommand::My);
        assert_eq!(parse_bot_command("/extend alice"), BotCommand::Unknown);
    }
}
