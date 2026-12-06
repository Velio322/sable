use crate::services::{node_client, webhook};
use crate::state::AppState;
use dashmap::DashMap;
use mypanel_proto::{ActiveSession, DropSessionCmd};
use serde_json::json;
use sqlx::Row;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

static IP_LIMIT_ALERT_THROTTLE: OnceLock<DashMap<String, Instant>> = OnceLock::new();
const ALERT_COOLDOWN: Duration = Duration::from_secs(300);

fn normalize_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(v4) = trimmed
        .strip_prefix("::ffff:")
        .or_else(|| trimmed.strip_prefix("::FFFF:"))
    {
        if !v4.trim().is_empty() {
            return Some(v4.trim().to_string());
        }
    }
    Some(trimmed.to_string())
}

/// Keeps the oldest `ip_limit` distinct source IPs (by max `uptime_secs` DESC, IP ASC tiebreak)
/// and returns excess normalized source IPs to evict.
pub fn select_excess_ips(sessions: &[(String, ActiveSession)], ip_limit: usize) -> Vec<String> {
    if ip_limit == 0 || sessions.is_empty() {
        return Vec::new();
    }
    let mut by_ip: HashMap<String, u64> = HashMap::new();
    for (_node_id, sess) in sessions {
        let Some(ip) = normalize_ip(&sess.source_ip) else {
            continue;
        };
        by_ip
            .entry(ip)
            .and_modify(|max_u| {
                if sess.uptime_secs > *max_u {
                    *max_u = sess.uptime_secs;
                }
            })
            .or_insert(sess.uptime_secs);
    }

    if by_ip.len() <= ip_limit {
        return Vec::new();
    }

    let mut ranked: Vec<(String, u64)> = by_ip.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    ranked
        .into_iter()
        .skip(ip_limit)
        .map(|(ip, _)| ip)
        .collect()
}

fn should_emit_alert(client_id: &str) -> bool {
    let map = IP_LIMIT_ALERT_THROTTLE.get_or_init(DashMap::new);
    let now = Instant::now();
    if let Some(prev) = map.get(client_id) {
        if now.duration_since(*prev) < ALERT_COOLDOWN {
            return false;
        }
    }
    if map.len() > 20_000 {
        map.retain(|_, ts| now.duration_since(*ts) < ALERT_COOLDOWN);
    }
    map.insert(client_id.to_string(), now);
    true
}

/// Checks active node sessions against each client's concurrent `ipLimit` and evicts excess IPs.
pub async fn enforce_ip_limits_cycle(state: AppState) {
    let all_sessions = state.hub.get_sessions(None);
    if all_sessions.is_empty() {
        return;
    }

    let Ok(rows) = sqlx::query(
        r#"SELECT id, username, uuid, "ipLimit"
           FROM "Client"
           WHERE banned = false AND "ipLimit" IS NOT NULL AND "ipLimit" > 0"#,
    )
    .fetch_all(&state.db)
    .await
    else {
        return;
    };

    for row in rows {
        let Ok(client_id) = row.try_get::<String, _>("id") else {
            continue;
        };
        let Ok(username) = row.try_get::<String, _>("username") else {
            continue;
        };
        let Ok(uuid) = row.try_get::<String, _>("uuid") else {
            continue;
        };
        let Ok(raw_limit) = row.try_get::<i32, _>("ipLimit") else {
            continue;
        };
        if raw_limit <= 0 {
            continue;
        }
        let limit = raw_limit as usize;

        let client_sessions: Vec<(String, ActiveSession)> = all_sessions
            .iter()
            .filter(|(_, s)| {
                let cid_match = s
                    .client_id
                    .as_deref()
                    .is_some_and(|v| v == client_id || v == username || v == uuid);
                let user_match = s
                    .username
                    .as_deref()
                    .is_some_and(|v| v == username || v == client_id || v == uuid);
                cid_match || user_match
            })
            .cloned()
            .collect();

        let excess_ips = select_excess_ips(&client_sessions, limit);
        if excess_ips.is_empty() {
            continue;
        }

        let mut kicked = 0usize;
        for target_ip in &excess_ips {
            for (node_id, s) in &client_sessions {
                let Some(norm) = normalize_ip(&s.source_ip) else {
                    continue;
                };
                if norm != *target_ip {
                    continue;
                }
                state.hub.drop_local_session(
                    node_id,
                    Some(&s.id),
                    Some(&username),
                    Some(&s.source_ip),
                );
                let _ = node_client::drop_session(
                    &state,
                    node_id,
                    DropSessionCmd {
                        command_id: crate::db::new_id(),
                        session_id: Some(s.id.clone()),
                        client_id: Some(username.clone()),
                        source_ip: Some(s.source_ip.clone()),
                    },
                )
                .await;
                kicked += 1;
            }
        }

        if kicked > 0 && should_emit_alert(&client_id) {
            tracing::warn!(
                client_id = %client_id,
                username = %username,
                ip_limit = limit,
                excess_ips = ?excess_ips,
                kicked,
                "enforced concurrent IP limit"
            );
            let st = state.clone();
            let payload = json!({
                "clientId": client_id,
                "username": username,
                "ipLimit": limit,
                "evictedIps": excess_ips,
                "droppedSessions": kicked
            });
            tokio::spawn(async move {
                webhook::dispatch(&st, "client", "ip_limit.exceeded", payload).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sess(id: &str, ip: &str, uptime: u64) -> (String, ActiveSession) {
        (
            "node-1".to_string(),
            ActiveSession {
                id: id.to_string(),
                client_id: Some("alice".to_string()),
                username: Some("alice".to_string()),
                inbound_tag: "xray".to_string(),
                protocol: None,
                source_ip: ip.to_string(),
                destination: None,
                uptime_secs: uptime,
                upload: 0,
                download: 0,
            },
        )
    }

    #[test]
    fn under_or_at_limit_yields_no_excess_ips() {
        let list = vec![sess("s1", "1.1.1.1", 100), sess("s2", "2.2.2.2", 50)];
        assert!(select_excess_ips(&list, 2).is_empty());
        assert!(select_excess_ips(&list, 3).is_empty());
    }

    #[test]
    fn multiple_connections_same_ip_count_as_one() {
        let list = vec![
            sess("s1", "1.1.1.1", 100),
            sess("s2", "1.1.1.1", 10),
            sess("s3", "::ffff:1.1.1.1", 5),
        ];
        assert!(select_excess_ips(&list, 1).is_empty());
    }

    #[test]
    fn excess_ips_evict_newest_and_keep_oldest() {
        let list = vec![
            sess("s1", "1.1.1.1", 300),
            sess("s2", "2.2.2.2", 200),
            sess("s3", "3.3.3.3", 20),
            sess("s4", "::ffff:2.2.2.2", 40),
        ];
        let excess = select_excess_ips(&list, 2);
        assert_eq!(excess, vec!["3.3.3.3".to_string()]);
    }
}
