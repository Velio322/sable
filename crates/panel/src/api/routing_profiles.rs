use crate::api::common::{ok, valid_id, AppJson};
use crate::auth::extract::AuthUser;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_profiles).post(create_profile))
        .route("/presets", get(list_presets))
        .route("/{id}", get(get_profile).put(update_profile).delete(delete_profile))
        .route("/{id}/compile", post(compile_profile))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpsertRoutingProfileReq {
    name: String,
    description: Option<String>,
    preset: Option<String>,
    direct_domains: Option<Vec<String>>,
    proxy_domains: Option<Vec<String>>,
    block_domains: Option<Vec<String>>,
    direct_ips: Option<Vec<String>>,
    wifi_ssid_direct: Option<Vec<String>>,
    proxy_icmp: Option<bool>,
    external_squad_id: Option<String>,
    enabled: Option<bool>,
}

fn presets_catalog() -> Vec<Value> {
    vec![
        json!({
            "id": "ru-smart",
            "name": "RU Smart Bypass + AI/YouTube Proxy",
            "description": "Direct .ru/.su/banks/gov, Proxy AI & Streaming, Block Ads",
            "directDomains": ["ru", "su", "xn--p1ai", "gosuslugi.ru", "sberbank.ru", "tbank.ru", "vk.com", "yandex.ru"],
            "proxyDomains": ["youtube.com", "googlevideo.com", "openai.com", "chatgpt.com", "anthropic.com", "claude.ai", "discord.com"],
            "blockDomains": ["doubleclick.net", "googlesyndication.com"],
            "directIps": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            "wifiSsidDirect": [],
            "proxyIcmp": true
        }),
        json!({
            "id": "wifi-home-bypass",
            "name": "Home Wi-Fi Direct (OpenWrt Safe)",
            "description": "Automatically bypass VPN on trusted home Wi-Fi SSIDs (Sing-box 1.13+)",
            "directDomains": ["ru", "su", "local", "lan"],
            "proxyDomains": [],
            "blockDomains": ["doubleclick.net"],
            "directIps": ["192.168.0.0/16", "10.0.0.0/8"],
            "wifiSsidDirect": ["HomeWiFi_5G"],
            "proxyIcmp": false
        }),
        json!({
            "id": "gaming",
            "name": "Gaming + ICMP Proxy",
            "description": "Keep local/RU direct, tunnel Discord/Steam + ICMP ping over proxy",
            "directDomains": ["ru", "su"],
            "proxyDomains": ["discord.com", "discordapp.com", "discord.gg"],
            "blockDomains": [],
            "directIps": ["192.168.0.0/16"],
            "wifiSsidDirect": [],
            "proxyIcmp": true
        }),
        json!({
            "id": "paranoid-full",
            "name": "Paranoid Full Tunnel",
            "description": "Route all traffic except LAN & DNS through proxy, block trackers",
            "directDomains": [],
            "proxyDomains": [],
            "blockDomains": ["doubleclick.net", "google-analytics.com", "mc.yandex.ru"],
            "directIps": ["127.0.0.0/8", "192.168.0.0/16"],
            "wifiSsidDirect": [],
            "proxyIcmp": true
        }),
    ]
}

async fn list_presets(user: AuthUser) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    Ok(Json(presets_catalog()))
}

fn clean_str_list(input: Option<Vec<String>>) -> Vec<String> {
    input
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn compile_routing_outputs(
    direct_domains: &[String],
    proxy_domains: &[String],
    block_domains: &[String],
    direct_ips: &[String],
    wifi_ssid_direct: &[String],
    proxy_icmp: bool,
) -> Value {
    // 1. Sing-box 1.13+
    let mut sb_rules = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": "direct" }),
    ];
    if !wifi_ssid_direct.is_empty() {
        sb_rules.push(json!({ "wifi_ssid": wifi_ssid_direct, "outbound": "direct" }));
    }
    if proxy_icmp {
        sb_rules.push(json!({ "network": "icmp", "outbound": "proxy" }));
    }
    if !block_domains.is_empty() {
        sb_rules.push(json!({ "domain_suffix": block_domains, "action": "reject" }));
    }
    if !proxy_domains.is_empty() {
        sb_rules.push(json!({ "domain_suffix": proxy_domains, "outbound": "proxy" }));
    }
    if !direct_domains.is_empty() {
        sb_rules.push(json!({ "domain_suffix": direct_domains, "outbound": "direct" }));
    }
    if !direct_ips.is_empty() {
        sb_rules.push(json!({ "ip_cidr": direct_ips, "outbound": "direct" }));
    }
    let singbox_json = json!({
        "route": {
            "auto_detect_interface": true,
            "rules": sb_rules
        }
    });

    // 2. Xray
    let mut xray_rules = Vec::new();
    if !block_domains.is_empty() {
        xray_rules.push(json!({
            "type": "field",
            "domain": block_domains.iter().map(|d| format!("domain:{d}")).collect::<Vec<_>>(),
            "outboundTag": "block"
        }));
    }
    if !proxy_domains.is_empty() {
        xray_rules.push(json!({
            "type": "field",
            "domain": proxy_domains.iter().map(|d| format!("domain:{d}")).collect::<Vec<_>>(),
            "outboundTag": "proxy"
        }));
    }
    if !direct_domains.is_empty() {
        xray_rules.push(json!({
            "type": "field",
            "domain": direct_domains.iter().map(|d| format!("domain:{d}")).collect::<Vec<_>>(),
            "outboundTag": "direct"
        }));
    }
    if !direct_ips.is_empty() {
        xray_rules.push(json!({
            "type": "field",
            "ip": direct_ips,
            "outboundTag": "direct"
        }));
    }
    let xray_json = json!({ "routing": { "domainStrategy": "IPIfNonMatch", "rules": xray_rules } });

    // 3. Mihomo / Clash rules list
    let mut mihomo_rules = Vec::new();
    for d in block_domains {
        mihomo_rules.push(format!("DOMAIN-SUFFIX,{d},REJECT"));
    }
    for d in proxy_domains {
        mihomo_rules.push(format!("DOMAIN-SUFFIX,{d},PROXY"));
    }
    for d in direct_domains {
        mihomo_rules.push(format!("DOMAIN-SUFFIX,{d},DIRECT"));
    }
    for ip in direct_ips {
        mihomo_rules.push(format!("IP-CIDR,{ip},DIRECT,no-resolve"));
    }
    mihomo_rules.push("MATCH,PROXY".to_string());
    let mihomo_yaml = serde_yaml::to_string(&json!({ "rules": mihomo_rules })).unwrap_or_default();

    // 4. Happ routing JSON
    let happ_json = json!({
        "Name": "Sable Smart Profile",
        "DirectSites": direct_domains,
        "ProxySites": proxy_domains,
        "BlockSites": block_domains,
        "DirectIp": direct_ips
    });

    json!({
        "singbox": serde_json::to_string_pretty(&singbox_json).unwrap_or_default(),
        "xray": serde_json::to_string_pretty(&xray_json).unwrap_or_default(),
        "mihomo": mihomo_yaml,
        "happ": serde_json::to_string_pretty(&happ_json).unwrap_or_default(),
    })
}

async fn list_profiles(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let rows = sqlx::query(
        r#"SELECT p.id, p.name, p.description, p.preset, p."directDomains", p."proxyDomains",
                  p."blockDomains", p."directIps", p."wifiSsidDirect", p."proxyIcmp",
                  p."externalSquadId", es.name AS squad_name, p.enabled, p."createdAt"
           FROM "ClientRoutingProfile" p
           LEFT JOIN "ExternalSquad" es ON es.id = p."externalSquadId"
           ORDER BY p."createdAt" DESC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let created: chrono::NaiveDateTime = r.try_get("createdAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "name": r.try_get::<String, _>("name")?,
            "description": r.try_get::<Option<String>, _>("description")?,
            "preset": r.try_get::<String, _>("preset")?,
            "directDomains": r.try_get::<Vec<String>, _>("directDomains")?,
            "proxyDomains": r.try_get::<Vec<String>, _>("proxyDomains")?,
            "blockDomains": r.try_get::<Vec<String>, _>("blockDomains")?,
            "directIps": r.try_get::<Vec<String>, _>("directIps")?,
            "wifiSsidDirect": r.try_get::<Vec<String>, _>("wifiSsidDirect")?,
            "proxyIcmp": r.try_get::<bool, _>("proxyIcmp")?,
            "externalSquadId": r.try_get::<Option<String>, _>("externalSquadId")?,
            "externalSquadName": r.try_get::<Option<String>, _>("squad_name")?,
            "enabled": r.try_get::<bool, _>("enabled")?,
            "createdAt": crate::db::ts::format_iso(&created),
        }));
    }
    Ok(Json(out))
}

async fn get_profile(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let r = sqlx::query(
        r#"SELECT id, name, description, preset, "directDomains", "proxyDomains",
                  "blockDomains", "directIps", "wifiSsidDirect", "proxyIcmp",
                  "externalSquadId", enabled
           FROM "ClientRoutingProfile" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Routing profile not found"))?;

    Ok(Json(json!({
        "id": r.try_get::<String, _>("id")?,
        "name": r.try_get::<String, _>("name")?,
        "description": r.try_get::<Option<String>, _>("description")?,
        "preset": r.try_get::<String, _>("preset")?,
        "directDomains": r.try_get::<Vec<String>, _>("directDomains")?,
        "proxyDomains": r.try_get::<Vec<String>, _>("proxyDomains")?,
        "blockDomains": r.try_get::<Vec<String>, _>("blockDomains")?,
        "directIps": r.try_get::<Vec<String>, _>("directIps")?,
        "wifiSsidDirect": r.try_get::<Vec<String>, _>("wifiSsidDirect")?,
        "proxyIcmp": r.try_get::<bool, _>("proxyIcmp")?,
        "externalSquadId": r.try_get::<Option<String>, _>("externalSquadId")?,
        "enabled": r.try_get::<bool, _>("enabled")?,
    })))
}

async fn create_profile(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<UpsertRoutingProfileReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::validation("name", "Profile name is required"));
    }
    if let Some(ref sid) = body.external_squad_id {
        if !sid.trim().is_empty() {
            valid_id(sid.trim())?;
        }
    }
    let id = crate::db::new_id();
    let now = crate::db::now();
    sqlx::query(
        r#"INSERT INTO "ClientRoutingProfile"
           (id, name, description, preset, "directDomains", "proxyDomains", "blockDomains",
            "directIps", "wifiSsidDirect", "proxyIcmp", "externalSquadId", enabled, "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(body.description.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(body.preset.as_deref().unwrap_or("custom"))
    .bind(clean_str_list(body.direct_domains))
    .bind(clean_str_list(body.proxy_domains))
    .bind(clean_str_list(body.block_domains))
    .bind(clean_str_list(body.direct_ips))
    .bind(clean_str_list(body.wifi_ssid_direct))
    .bind(body.proxy_icmp.unwrap_or(true))
    .bind(body.external_squad_id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(body.enabled.unwrap_or(true))
    .bind(now)
    .execute(&state.db)
    .await?;

    state.invalidate_derived();
    Ok(Json(json!({ "id": id, "name": name })))
}

async fn update_profile(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    AppJson(body): AppJson<UpsertRoutingProfileReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::validation("name", "Profile name is required"));
    }
    sqlx::query(
        r#"UPDATE "ClientRoutingProfile"
           SET name = $1, description = $2, preset = $3, "directDomains" = $4,
               "proxyDomains" = $5, "blockDomains" = $6, "directIps" = $7,
               "wifiSsidDirect" = $8, "proxyIcmp" = $9, "externalSquadId" = $10,
               enabled = $11, "updatedAt" = $12
           WHERE id = $13"#,
    )
    .bind(&name)
    .bind(body.description.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(body.preset.as_deref().unwrap_or("custom"))
    .bind(clean_str_list(body.direct_domains))
    .bind(clean_str_list(body.proxy_domains))
    .bind(clean_str_list(body.block_domains))
    .bind(clean_str_list(body.direct_ips))
    .bind(clean_str_list(body.wifi_ssid_direct))
    .bind(body.proxy_icmp.unwrap_or(true))
    .bind(body.external_squad_id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(body.enabled.unwrap_or(true))
    .bind(crate::db::now())
    .bind(&id)
    .execute(&state.db)
    .await?;

    state.invalidate_derived();
    Ok(ok())
}

async fn delete_profile(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    sqlx::query(r#"DELETE FROM "ClientRoutingProfile" WHERE id = $1"#)
        .bind(&id)
        .execute(&state.db)
        .await?;
    state.invalidate_derived();
    Ok(ok())
}

async fn compile_profile(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let r = sqlx::query(
        r#"SELECT "directDomains", "proxyDomains", "blockDomains", "directIps", "wifiSsidDirect", "proxyIcmp"
           FROM "ClientRoutingProfile" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Routing profile not found"))?;

    let compiled = compile_routing_outputs(
        &r.try_get::<Vec<String>, _>("directDomains")?,
        &r.try_get::<Vec<String>, _>("proxyDomains")?,
        &r.try_get::<Vec<String>, _>("blockDomains")?,
        &r.try_get::<Vec<String>, _>("directIps")?,
        &r.try_get::<Vec<String>, _>("wifiSsidDirect")?,
        r.try_get::<bool, _>("proxyIcmp")?,
    );
    Ok(Json(compiled))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiler_emits_wifi_ssid_icmp_and_mihomo_rules() {
        let out = compile_routing_outputs(
            &["ru".to_string()],
            &["openai.com".to_string()],
            &["ads.example".to_string()],
            &["192.168.0.0/16".to_string()],
            &["Home5G".to_string()],
            true,
        );
        let sb = out["singbox"].as_str().unwrap();
        assert!(sb.contains("wifi_ssid"));
        assert!(sb.contains("Home5G"));
        assert!(sb.contains("icmp"));
        let mihomo = out["mihomo"].as_str().unwrap();
        assert!(mihomo.contains("DOMAIN-SUFFIX,openai.com,PROXY"));
        assert!(mihomo.contains("DOMAIN-SUFFIX,ru,DIRECT"));
    }
}
