use crate::api::common::{ok, valid_id, AppJson};
use crate::auth::extract::AuthUser;
use crate::error::{AppError, AppResult};
use crate::services::outbox;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::Row;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_plugins).post(create_plugin))
        .route("/presets", get(list_presets))
        .route(
            "/{id}",
            put(update_plugin).delete(delete_plugin),
        )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PluginReq {
    name: Option<String>,
    description: Option<Option<String>>,
    node_id: Option<Option<String>>,
    priority: Option<i32>,
    enabled: Option<bool>,
    config_patch: Option<Value>,
}

/// Deep-merges a plugin `configPatch` into a node's Xray profile (`base`), merging `outbounds` by tag
/// and appending non-duplicate `routing.rules`.
pub(crate) fn deep_merge_xray_profile(base: &mut Value, patch: &Value) {
    let Some(patch_obj) = patch.as_object() else {
        return;
    };
    if !base.is_object() {
        *base = Value::Object(Map::new());
    }
    let Some(base_obj) = base.as_object_mut() else {
        return;
    };

    for (k, v) in patch_obj {
        match k.as_str() {
            "outbounds" => {
                if let Some(patch_arr) = v.as_array() {
                    let existing = base_obj
                        .entry("outbounds")
                        .or_insert_with(|| Value::Array(Vec::new()));
                    if !existing.is_array() {
                        *existing = Value::Array(Vec::new());
                    }
                    if let Some(base_arr) = existing.as_array_mut() {
                        for item in patch_arr {
                            let tag = item.get("tag").and_then(Value::as_str);
                            if let Some(t) = tag {
                                if let Some(pos) = base_arr
                                    .iter()
                                    .position(|x| x.get("tag").and_then(Value::as_str) == Some(t))
                                {
                                    base_arr[pos] = item.clone();
                                    continue;
                                }
                            }
                            base_arr.push(item.clone());
                        }
                    }
                }
            }
            "routing" => {
                if let Some(patch_rt) = v.as_object() {
                    let base_rt_val = base_obj
                        .entry("routing")
                        .or_insert_with(|| Value::Object(Map::new()));
                    if !base_rt_val.is_object() {
                        *base_rt_val = Value::Object(Map::new());
                    }
                    if let Some(base_rt) = base_rt_val.as_object_mut() {
                        for (rk, rv) in patch_rt {
                            if rk == "rules" {
                                if let Some(patch_rules) = rv.as_array() {
                                    let existing_rules = base_rt
                                        .entry("rules")
                                        .or_insert_with(|| Value::Array(Vec::new()));
                                    if !existing_rules.is_array() {
                                        *existing_rules = Value::Array(Vec::new());
                                    }
                                    if let Some(arr) = existing_rules.as_array_mut() {
                                        for rule in patch_rules {
                                            if !arr.contains(rule) {
                                                arr.push(rule.clone());
                                            }
                                        }
                                    }
                                }
                            } else {
                                base_rt.insert(rk.clone(), rv.clone());
                            }
                        }
                    }
                }
            }
            _ => {
                if v.is_object() && base_obj.get(k).is_some_and(Value::is_object) {
                    if let Some(target) = base_obj.get_mut(k) {
                        deep_merge_xray_profile(target, v);
                    }
                } else {
                    base_obj.insert(k.clone(), v.clone());
                }
            }
        }
    }
}

async fn push_plugin_scope(state: &AppState, node_id: Option<&str>) {
    state.invalidate_derived();
    if let Some(nid) = node_id {
        outbox::spawn_push_config_many(state, vec![nid.to_string()]);
    } else {
        outbox::spawn_broadcast_config_update(state);
    }
}

async fn list_presets(user: AuthUser) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    Ok(Json(vec![
        json!({
            "id": "doh-dns",
            "name": "DoH DNS (Cloudflare + Quad9)",
            "description": "Forces encrypted DNS-over-HTTPS resolution inside Xray core.",
            "configPatch": {
                "dns": {
                    "servers": [
                        "https+local://1.1.1.1/dns-query",
                        "https+local://9.9.9.9/dns-query"
                    ],
                    "queryStrategy": "UseIPv4"
                }
            }
        }),
        json!({
            "id": "adblock-ru-direct",
            "name": "AdBlock + RU Direct Routing",
            "description": "Blocks known ad/malware categories and bypasses Russian geo domains/IPs.",
            "configPatch": {
                "routing": {
                    "domainStrategy": "IPIfNonMatch",
                    "rules": [
                        { "type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block" },
                        { "type": "field", "domain": ["geosite:ru-available-only-inside", "regexp:\\.ru$"], "outboundTag": "direct" }
                    ]
                }
            }
        }),
        json!({
            "id": "fakedns-sniff",
            "name": "Xray FakeDNS Pool",
            "description": "Enables FakeDNS IP pool allocation for low-latency domain sniffing.",
            "configPatch": {
                "fakedns": [
                    { "ipPool": "198.18.0.0/15", "poolSize": 65535 }
                ]
            }
        }),
        json!({
            "id": "freedom-tfo-fragment",
            "name": "Freedom Direct TFO & Reuse",
            "description": "Applies TCP Fast Open & keepAlive sockopt tuning to direct outbound.",
            "configPatch": {
                "outbounds": [
                    {
                        "tag": "direct",
                        "protocol": "freedom",
                        "streamSettings": {
                            "sockopt": { "tcpFastOpen": true, "tcpKeepAliveInterval": 30 }
                        }
                    }
                ]
            }
        }),
    ]))
}

async fn list_plugins(State(state): State<AppState>, user: AuthUser) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let rows = sqlx::query(
        r#"SELECT p.id, p.name, p.description, p."nodeId", n.name AS node_name,
                  p.priority, p.enabled, p."configPatch", p."createdAt", p."updatedAt"
           FROM "NodePlugin" p
           LEFT JOIN "Node" n ON n.id = p."nodeId"
           ORDER BY p.priority ASC, p."createdAt" ASC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let created: chrono::NaiveDateTime = r.try_get("createdAt")?;
        let updated: chrono::NaiveDateTime = r.try_get("updatedAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "name": r.try_get::<String, _>("name")?,
            "description": r.try_get::<Option<String>, _>("description")?,
            "nodeId": r.try_get::<Option<String>, _>("nodeId")?,
            "nodeName": r.try_get::<Option<String>, _>("node_name")?,
            "priority": r.try_get::<i32, _>("priority")?,
            "enabled": r.try_get::<bool, _>("enabled")?,
            "configPatch": r.try_get::<Value, _>("configPatch")?,
            "createdAt": crate::db::ts::format_iso(&created),
            "updatedAt": crate::db::ts::format_iso(&updated),
        }));
    }
    Ok(Json(out))
}

async fn create_plugin(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<PluginReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 100)
        .ok_or_else(|| AppError::validation("name", "Plugin name is required"))?
        .to_string();
    let patch = body
        .config_patch
        .filter(Value::is_object)
        .ok_or_else(|| AppError::validation("configPatch", "configPatch must be a JSON object"))?;
    let node_id = body
        .node_id
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref nid) = node_id {
        valid_id(nid)?;
    }
    let desc = body
        .description
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let priority = body.priority.unwrap_or(100).clamp(0, 10000);
    let enabled = body.enabled.unwrap_or(true);

    let id = crate::db::new_id();
    let now = crate::db::now();
    sqlx::query(
        r#"INSERT INTO "NodePlugin" (id, name, description, "nodeId", priority, enabled, "configPatch", "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(&desc)
    .bind(&node_id)
    .bind(priority)
    .bind(enabled)
    .bind(&patch)
    .bind(now)
    .execute(&state.db)
    .await?;

    push_plugin_scope(&state, node_id.as_deref()).await;
    Ok(Json(json!({
        "id": id,
        "name": name,
        "nodeId": node_id,
        "priority": priority,
        "enabled": enabled,
        "configPatch": patch,
    })))
}

async fn update_plugin(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    AppJson(body): AppJson<PluginReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let ex = sqlx::query(
        r#"SELECT name, description, "nodeId", priority, enabled, "configPatch"
           FROM "NodePlugin" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Plugin not found"))?;

    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 100)
        .map(ToString::to_string)
        .unwrap_or_else(|| ex.try_get("name").unwrap_or_default());
    let desc = match body.description {
        Some(v) => v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        None => ex.try_get("description")?,
    };
    let old_node: Option<String> = ex.try_get("nodeId")?;
    let node_id = match body.node_id {
        Some(v) => {
            let n = v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if let Some(ref nid) = n {
                valid_id(nid)?;
            }
            n
        }
        None => old_node.clone(),
    };
    let priority = body
        .priority
        .unwrap_or_else(|| ex.try_get("priority").unwrap_or(100))
        .clamp(0, 10000);
    let enabled = body
        .enabled
        .unwrap_or_else(|| ex.try_get("enabled").unwrap_or(true));
    let patch = match body.config_patch {
        Some(v) if v.is_object() => v,
        Some(_) => return Err(AppError::validation("configPatch", "configPatch must be an object")),
        None => ex.try_get("configPatch")?,
    };

    sqlx::query(
        r#"UPDATE "NodePlugin"
           SET name = $2, description = $3, "nodeId" = $4, priority = $5,
               enabled = $6, "configPatch" = $7, "updatedAt" = $8
           WHERE id = $1"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(&desc)
    .bind(&node_id)
    .bind(priority)
    .bind(enabled)
    .bind(&patch)
    .bind(crate::db::now())
    .execute(&state.db)
    .await?;

    let scope = if old_node != node_id { None } else { node_id.as_deref() };
    push_plugin_scope(&state, scope).await;
    Ok(ok())
}

async fn delete_plugin(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let node_id: Option<Option<String>> =
        sqlx::query_scalar(r#"DELETE FROM "NodePlugin" WHERE id = $1 RETURNING "nodeId""#)
            .bind(&id)
            .fetch_optional(&state.db)
            .await?;
    let Some(scope) = node_id else {
        return Err(AppError::not_found("Plugin not found"));
    };
    push_plugin_scope(&state, scope.as_deref()).await;
    Ok(ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_merge_merges_outbounds_by_tag_and_nested_dns() {
        let mut base = json!({
            "dns": { "servers": ["8.8.8.8"], "tag": "dns-in" },
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "block", "protocol": "blackhole" }
            ],
            "routing": {
                "rules": [{ "type": "field", "ip": ["geoip:private"], "outboundTag": "block" }]
            }
        });
        let patch = json!({
            "dns": { "queryStrategy": "UseIPv4" },
            "outbounds": [
                { "tag": "direct", "protocol": "freedom", "settings": { "domainStrategy": "UseIP" } },
                { "tag": "warp", "protocol": "wireguard" }
            ],
            "routing": {
                "rules": [
                    { "type": "field", "ip": ["geoip:private"], "outboundTag": "block" },
                    { "type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block" }
                ]
            }
        });

        deep_merge_xray_profile(&mut base, &patch);
        assert_eq!(base["dns"]["tag"], "dns-in");
        assert_eq!(base["dns"]["queryStrategy"], "UseIPv4");
        assert_eq!(base["outbounds"].as_array().unwrap().len(), 3);
        assert_eq!(base["outbounds"][0]["settings"]["domainStrategy"], "UseIP");
        assert_eq!(base["routing"]["rules"].as_array().unwrap().len(), 2);
    }
}
