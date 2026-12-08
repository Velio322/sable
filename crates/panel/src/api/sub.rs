use crate::api::common::{valid_id, AppJson};
use crate::audit::{self, AuditEntry};
use crate::auth::extract::AuthUser;
use crate::cache::CachedSubscription;
use crate::db::enums::{DbProtocol, Protocol};
use crate::error::{AppError, AppResult};
use crate::net::{user_agent, ClientIp};
use crate::services::{e2e_probe, enforcement, protocol_credentials};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::NaiveDateTime;
use mypanel_proto::links::{
    build_entry, build_port_share_entry, expand_with_hosts, strip_brackets, EntryContext,
    PortShareInput, SubEntry,
};
use mypanel_proto::subscription::{
    self, build_happ_crypt4, build_happ_crypt5, detect_client_from_ua, AgeEncryptionConfig,
    ClientProfile, SingboxRenderOptions, SrrAction, SrrCondition, SrrContext, SrrOperator, SrrRule,
    SrsRuleSet, SubFormat, SubscriptionRenderer, SubscriptionTemplate, UserInfo,
};
use mypanel_proto::HostOverrideConfig;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/{sub_token}/sub", get(get_subscription))
        .route("/{sub_token}/info", get(get_info))
        .route("/{sub_token}/regenerate", post(regenerate))
        .route("/{sub_token}/happ", get(get_happ_encrypted))
}

#[derive(Debug, Deserialize)]
pub(crate) struct SubQuery {
    flag: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    isp: Option<String>,
}

fn plain_err(status: StatusCode, msg: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        msg.to_string(),
    )
        .into_response()
}

fn apply_sub_headers(
    mut res: Response,
    info: &UserInfo,
    format: SubFormat,
    profile: ClientProfile,
    hwid_headers: Option<(i32, i64)>,
    ext_headers: &[(String, String)],
) -> Response {
    for (k, v) in subscription::headers(info, format, profile) {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            res.headers_mut().insert(name, val);
        }
    }
    for (k, v) in ext_headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            res.headers_mut().insert(name, val);
        }
    }
    if let Some((limit, count)) = hwid_headers {
        if let Ok(v) = HeaderValue::from_str(&limit.to_string()) {
            res.headers_mut().insert("x-hwid-limit", v);
        }
        if let Ok(v) = HeaderValue::from_str(&count.to_string()) {
            res.headers_mut().insert("x-hwid-count", v);
        }
    }
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn build_sub_cache_key(
    sub_token: &str,
    format: SubFormat,
    profile: ClientProfile,
    matched_rule_ids: &[String],
    override_format: Option<SubFormat>,
    template_id: Option<&str>,
    external_squad_id: Option<&str>,
    isp_hint: Option<&str>,
) -> String {
    let rules = if matched_rule_ids.is_empty() {
        "none".to_string()
    } else {
        let mut sorted = matched_rule_ids.to_vec();
        sorted.sort();
        sorted.join(",")
    };
    let ofmt = override_format
        .map(|f| format!("{f:?}"))
        .unwrap_or_else(|| "none".to_string());
    let tpl = template_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let esq = external_squad_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    let isp = isp_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "none".to_string());
    format!("sub:{sub_token}:{format:?}:{profile:?}:srr={rules}:fmt={ofmt}:tpl={tpl}:esq={esq}:isp={isp}")
}

fn compute_sub_etag(body: &str, content_type: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content_type.as_bytes());
    hasher.update(b"\0");
    hasher.update(body.as_bytes());
    let digest = hasher.finalize();
    let short_hex = hex::encode(&digest[..12]);
    format!("W/\"{short_hex}\"")
}

fn etag_matches(if_none_match: Option<&str>, etag: &str) -> bool {
    let Some(header_val) = if_none_match.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let target = etag
        .trim()
        .strip_prefix("W/")
        .or_else(|| etag.trim().strip_prefix("w/"))
        .unwrap_or(etag.trim());
    for raw in header_val.split(',') {
        let cand = raw.trim();
        if cand == "*" {
            return true;
        }
        let norm = cand
            .strip_prefix("W/")
            .or_else(|| cand.strip_prefix("w/"))
            .unwrap_or(cand);
        if norm == target {
            return true;
        }
    }
    false
}

fn attach_rendered_headers(
    res: &mut Response,
    extra: &[(String, String)],
    ext_headers: &[(String, String)],
    hwid_headers: Option<(i32, i64)>,
    etag: &str,
) {
    for (k, v) in extra.iter().chain(ext_headers.iter()) {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            res.headers_mut().insert(name, val);
        }
    }
    if let Some((limit, count)) = hwid_headers {
        if let Ok(v) = HeaderValue::from_str(&limit.to_string()) {
            res.headers_mut().insert("x-hwid-limit", v);
        }
        if let Ok(v) = HeaderValue::from_str(&count.to_string()) {
            res.headers_mut().insert("x-hwid-count", v);
        }
    }
    if let Ok(ev) = HeaderValue::from_str(etag) {
        res.headers_mut().insert(header::ETAG, ev);
    }
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

const MAX_UNLIMITED_DEVICES: i64 = 64;
const MAX_HAPP_PEM_BYTES: usize = 2048;

pub(crate) fn is_valid_hwid(h: &str) -> bool {
    h.len() >= 8
        && h.len() <= 64
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'.'))
}

fn truncate_header_meta(v: Option<&axum::http::HeaderValue>) -> Option<String> {
    v.and_then(|hv| hv.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(128).collect())
}

async fn enforce_hwid_device(
    state: &AppState,
    client_id: &str,
    device_limit: Option<i32>,
    require_hwid: bool,
    headers: &HeaderMap,
    ip: &str,
    ua: Option<&str>,
) -> AppResult<Option<(i32, i64)>> {
    let hwid = headers
        .get("x-hwid")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(hwid) = hwid.filter(|h| is_valid_hwid(h)) else {
        if require_hwid && device_limit.is_some_and(|l| l > 0) {
            return Err(AppError::forbidden("Valid x-hwid header is required"));
        }
        return Ok(None);
    };

    let os = truncate_header_meta(headers.get("x-device-os"));
    let os_ver = truncate_header_meta(headers.get("x-ver-os"));
    let model = truncate_header_meta(headers.get("x-device-model"));

    let now = crate::db::now();
    let mut tx = state.db.begin().await?;
    // Advisory transaction lock keyed on client_id to prevent HWID race conditions
    sqlx::query(r#"SELECT pg_advisory_xact_lock(hashtext($1))"#)
        .bind(client_id)
        .execute(&mut *tx)
        .await?;

    let existing: Option<String> = sqlx::query_scalar(
        r#"SELECT id FROM "Device" WHERE "clientId" = $1 AND hwid = $2"#,
    )
    .bind(client_id)
    .bind(hwid)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some(dev_id) = existing {
        sqlx::query(
            r#"UPDATE "Device" SET os = COALESCE($2, os), "osVersion" = COALESCE($3, "osVersion"),
                      model = COALESCE($4, model), "userAgent" = COALESCE($5, "userAgent"),
                      ip = $6, "lastSeenAt" = $7, "updatedAt" = $7
               WHERE id = $1"#,
        )
        .bind(dev_id)
        .bind(&os)
        .bind(&os_ver)
        .bind(&model)
        .bind(ua)
        .bind(ip)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    } else {
        let count: i64 =
            sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Device" WHERE "clientId" = $1"#)
                .bind(client_id)
                .fetch_one(&mut *tx)
                .await?;
        if let Some(limit) = device_limit.filter(|&l| l > 0) {
            if count >= i64::from(limit) {
                tx.commit().await?;
                return Err(AppError::forbidden("Device HWID limit reached"));
            }
        }
        if device_limit.is_some_and(|l| l > 0) || count < MAX_UNLIMITED_DEVICES {
            sqlx::query(
                r#"INSERT INTO "Device" (id, "clientId", hwid, os, "osVersion", model, "userAgent", ip, "lastSeenAt", "createdAt", "updatedAt")
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $9)"#,
            )
            .bind(crate::db::new_id())
            .bind(client_id)
            .bind(hwid)
            .bind(&os)
            .bind(&os_ver)
            .bind(&model)
            .bind(ua)
            .bind(ip)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
    }

    let final_count: i64 =
        sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Device" WHERE "clientId" = $1"#)
            .bind(client_id)
            .fetch_one(&mut *tx)
            .await?;

    tx.commit().await?;
    Ok(device_limit.map(|l| (l, final_count)))
}

fn map_template_type(raw: &str) -> Option<subscription::TemplateType> {
    use subscription::TemplateType;
    match raw.trim().to_ascii_uppercase().as_str() {
        "XRAY_JSON" | "ORIGINAL" => Some(TemplateType::XrayJson),
        "XRAY_BASE64" | "BASE64" | "HAPP" => Some(TemplateType::XrayBase64),
        "MIHOMO" => Some(TemplateType::Mihomo),
        "CLASH" => Some(TemplateType::Clash),
        "STASH" => Some(TemplateType::Stash),
        "SINGBOX" | "SING_BOX" | "SING-BOX" => Some(TemplateType::Singbox),
        _ => None,
    }
}

async fn load_subscription_template_by_id(
    state: &AppState,
    id: &str,
) -> Option<SubscriptionTemplate> {
    let row = sqlx::query(
        r#"SELECT id, name, "templateType", content FROM "SubscriptionTemplate" WHERE id = $1"#,
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()??;
    let tt_str: String = row.try_get("templateType").ok()?;
    Some(SubscriptionTemplate {
        id: row.try_get("id").ok()?,
        name: row.try_get("name").ok()?,
        template_type: map_template_type(&tt_str)?,
        content: row.try_get("content").ok()?,
    })
}

async fn load_default_subscription_template(
    state: &AppState,
    format: SubFormat,
) -> Option<SubscriptionTemplate> {
    let candidates: &[&str] = match format {
        SubFormat::Original => &["XRAY_JSON"],
        SubFormat::Base64 | SubFormat::Happ => &["XRAY_BASE64"],
        SubFormat::Clash => &["MIHOMO", "CLASH", "STASH"],
        SubFormat::Singbox => &["SINGBOX"],
        SubFormat::Json => return None,
    };
    let rows = sqlx::query(
        r#"SELECT id, name, "templateType", content
           FROM "SubscriptionTemplate"
           WHERE "isDefault" = true
           ORDER BY "updatedAt" DESC"#,
    )
    .fetch_all(&state.db)
    .await
    .ok()?;
    for row in rows {
        let Ok(tt_str) = row.try_get::<String, _>("templateType") else {
            continue;
        };
        let norm = tt_str.trim().to_ascii_uppercase();
        if candidates.iter().any(|c| *c == norm) {
            if let Some(tt) = map_template_type(&norm) {
                return Some(SubscriptionTemplate {
                    id: row.try_get("id").ok()?,
                    name: row.try_get("name").ok()?,
                    template_type: tt,
                    content: row.try_get("content").ok()?,
                });
            }
        }
    }
    None
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SubDeliverySettings {
    happ_encrypt_mode: String,
    happ_rsa_pub_pem: String,
    routing_preset: String,
    remote_dns: String,
    remote_dns_type: String,
    use_panel_srs_proxy: bool,
    #[serde(default)]
    require_hwid: bool,
    #[serde(default)]
    profile_title: String,
    #[serde(default)]
    update_interval: Option<u32>,
    #[serde(default)]
    support_url: String,
    #[serde(default)]
    announce: String,
    #[serde(default)]
    routing_url: String,
}

fn value_as_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn value_as_bool(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
        Value::Number(n) => n.as_i64() == Some(1),
        _ => false,
    }
}

async fn load_sub_delivery_settings(state: &AppState) -> SubDeliverySettings {
    if let Some(cached) = state.cache.get_json("settings:sub_delivery") {
        if let Ok(parsed) = serde_json::from_value::<SubDeliverySettings>(cached) {
            return parsed;
        }
    }

    let mut cfg = SubDeliverySettings::default();
    if let Ok(rows) = sqlx::query(
        r#"SELECT key, value FROM "SystemSetting"
           WHERE key = ANY($1::text[])"#,
    )
    .bind(&[
        "sub_happ_encrypt_mode",
        "sub_happ_rsa_pub_pem",
        "sub_routing_preset",
        "sub_remote_dns",
        "sub_remote_dns_type",
        "sub_use_panel_srs_proxy",
        "sub_require_hwid",
        "sub_profile_title",
        "sub_update_interval",
        "sub_support_url",
        "sub_announce",
        "sub_routing_url",
    ])
    .fetch_all(&state.db)
    .await
    {
        for r in rows {
            let Ok(k) = r.try_get::<String, _>("key") else {
                continue;
            };
            let Ok(v) = r.try_get::<Value, _>("value") else {
                continue;
            };
            match k.as_str() {
                "sub_happ_encrypt_mode" => cfg.happ_encrypt_mode = value_as_string(&v),
                "sub_happ_rsa_pub_pem" => cfg.happ_rsa_pub_pem = value_as_string(&v),
                "sub_routing_preset" => cfg.routing_preset = value_as_string(&v),
                "sub_remote_dns" => cfg.remote_dns = value_as_string(&v),
                "sub_remote_dns_type" => cfg.remote_dns_type = value_as_string(&v),
                "sub_use_panel_srs_proxy" => cfg.use_panel_srs_proxy = value_as_bool(&v),
                "sub_require_hwid" => cfg.require_hwid = value_as_bool(&v),
                "sub_profile_title" => cfg.profile_title = value_as_string(&v),
                "sub_update_interval" => {
                    if let Ok(hours) = value_as_string(&v).parse::<u32>() {
                        cfg.update_interval = Some(hours.clamp(1, 168));
                    }
                }
                "sub_support_url" => cfg.support_url = value_as_string(&v),
                "sub_announce" => cfg.announce = value_as_string(&v),
                "sub_routing_url" => cfg.routing_url = value_as_string(&v),
                _ => {}
            }
        }
    }

    if let Ok(val) = serde_json::to_value(&cfg) {
        state
            .cache
            .set_json("settings:sub_delivery", val, Duration::from_secs(60));
    }
    cfg
}

fn build_singbox_render_options(
    sub_base_url: &str,
    delivery: &SubDeliverySettings,
) -> SingboxRenderOptions {
    let preset = {
        let p = delivery.routing_preset.trim().to_ascii_lowercase();
        if p.is_empty() {
            "default".to_string()
        } else {
            p
        }
    };
    let mut srs_rule_sets = Vec::new();
    if preset == "ru-bypass" {
        let base = sub_base_url.trim_end_matches('/');
        for tag in ["geosite-category-ru", "geoip-ru"] {
            let (url, detour) = if delivery.use_panel_srs_proxy && !base.is_empty() {
                (format!("{base}/assets/rules/{tag}.srs"), Some("direct".to_string()))
            } else {
                let upstream = if tag.starts_with("geoip-") {
                    format!("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{tag}.srs")
                } else {
                    format!("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs")
                };
                (upstream, Some("proxy".to_string()))
            };
            srs_rule_sets.push(SrsRuleSet {
                tag: tag.to_string(),
                url,
                download_detour: detour,
            });
        }
    }
    SingboxRenderOptions {
        srs_rule_sets,
        enable_dns_114: true,
        remote_dns_server: (!delivery.remote_dns.trim().is_empty())
            .then(|| delivery.remote_dns.trim().to_string()),
        remote_dns_type: (!delivery.remote_dns_type.trim().is_empty())
            .then(|| delivery.remote_dns_type.trim().to_string()),
        routing_preset: Some(preset),
        ..SingboxRenderOptions::default()
    }
}

async fn load_singbox_options_with_profile(
    state: &AppState,
    delivery: &SubDeliverySettings,
    external_squad_id: Option<&str>,
) -> SingboxRenderOptions {
    let mut opts = build_singbox_render_options(&state.cfg.sub_url, delivery);
    let row = sqlx::query(
        r#"SELECT "directDomains", "proxyDomains", "blockDomains", "wifiSsidDirect", "proxyIcmp"
           FROM "ClientRoutingProfile"
           WHERE enabled = true AND ("externalSquadId" = $1 OR "externalSquadId" IS NULL)
           ORDER BY CASE WHEN "externalSquadId" = $1 THEN 0 ELSE 1 END, "updatedAt" DESC
           LIMIT 1"#,
    )
    .bind(external_squad_id.unwrap_or(""))
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    if let Some(r) = row {
        opts.extra_direct_domains = r.try_get::<Vec<String>, _>("directDomains").unwrap_or_default();
        opts.extra_proxy_domains = r.try_get::<Vec<String>, _>("proxyDomains").unwrap_or_default();
        opts.extra_block_domains = r.try_get::<Vec<String>, _>("blockDomains").unwrap_or_default();
        opts.wifi_ssid_direct = r.try_get::<Vec<String>, _>("wifiSsidDirect").unwrap_or_default();
        opts.proxy_icmp = r.try_get::<bool, _>("proxyIcmp").unwrap_or(false);
    }
    opts
}

async fn load_srr_rules(state: &AppState) -> Vec<SrrRule> {
    let Ok(rows) = sqlx::query(
        r#"SELECT id, name, enabled, priority, "matchHeader", "matchOperator", "matchPattern",
                  negate, conditions, action, "templateId", "overrideFormat", "customRemarks",
                  "agePublicKey", "ageConfig"
           FROM "SrrRule" WHERE enabled = true ORDER BY priority ASC"#,
    )
    .fetch_all(&state.db)
    .await
    else {
        return Vec::new();
    };

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: String = r.try_get("id").unwrap_or_default();
        let name: String = r.try_get("name").unwrap_or_default();
        let enabled: bool = r.try_get("enabled").unwrap_or(true);
        let priority: i32 = r.try_get("priority").unwrap_or(0);
        let match_header: String = r.try_get("matchHeader").unwrap_or_else(|_| "user-agent".into());
        let match_op_str: String = r.try_get("matchOperator").unwrap_or_else(|_| "CONTAINS".into());
        let match_pattern: String = r.try_get("matchPattern").unwrap_or_default();
        let negate: bool = r.try_get("negate").unwrap_or(false);
        let action_str: String = r.try_get("action").unwrap_or_else(|_| "ALLOW".into());
        let template_id: Option<String> = r.try_get("templateId").ok().flatten();
        let override_fmt: Option<String> = r.try_get("overrideFormat").ok().flatten();
        let custom_remarks: Option<String> = r.try_get("customRemarks").ok().flatten();
        let age_pub: Option<String> = r.try_get("agePublicKey").ok().flatten();
        let age_cfg_val: Option<Value> = r.try_get("ageConfig").ok().flatten();
        let conds_val: Value = r.try_get("conditions").unwrap_or_else(|_| json!([]));

        let op = match match_op_str.to_ascii_uppercase().as_str() {
            "EQUALS" => SrrOperator::Equals,
            "REGEX" => SrrOperator::Regex,
            "EXISTS" => SrrOperator::Exists,
            _ => SrrOperator::Contains,
        };
        let mut conditions: Vec<SrrCondition> = serde_json::from_value(conds_val).unwrap_or_default();
        if conditions.is_empty() && (!match_pattern.is_empty() || matches!(op, SrrOperator::Exists)) {
            conditions.push(SrrCondition {
                header: match_header,
                operator: op,
                pattern: match_pattern,
                negate,
            });
        }

        let action = match action_str.to_ascii_uppercase().as_str() {
            "ALLOW" => continue,
            "SOCKET_DROP" => SrrAction::SocketDrop,
            "REJECT_404" | "BLOCK_404" | "404" => SrrAction::RejectStatus(404),
            "REJECT_451" | "BLOCK_451" | "451" => SrrAction::RejectStatus(451),
            "RESPOND_WITH_REMARKS" => SrrAction::RespondWithRemarks(
                custom_remarks
                    .unwrap_or_default()
                    .lines()
                    .map(ToString::to_string)
                    .collect(),
            ),
            "SELECT_TEMPLATE" | "USE_TEMPLATE" => {
                SrrAction::SelectTemplate(template_id.clone().unwrap_or_default())
            }
            "OVERRIDE_FORMAT" => SrrAction::OverrideFormat(
                override_fmt
                    .as_deref()
                    .and_then(|f| SubFormat::from_flag(f).ok())
                    .unwrap_or(SubFormat::Base64),
            ),
            "AGE_ENCRYPT" | "ENCRYPT_AGE" => SrrAction::AgeEncrypt,
            _ => continue,
        };

        let age_config = age_cfg_val
            .filter(|v| !v.is_null())
            .and_then(|v| serde_json::from_value::<AgeEncryptionConfig>(v).ok())
            .or_else(|| {
                age_pub
                    .filter(|s| !s.is_empty())
                    .map(|pk| AgeEncryptionConfig::Recipients(vec![pk]))
            });

        out.push(SrrRule {
            id,
            name,
            enabled,
            priority,
            conditions,
            action,
            age_config,
        });
    }
    out
}

fn record_srh(
    state: &AppState,
    client_id: Option<String>,
    username: Option<String>,
    ip: String,
    ua: String,
    profile: ClientProfile,
    format: SubFormat,
    status: i32,
    hwid: Option<String>,
) {
    let db = state.db.clone();
    tokio::spawn(async move {
        let _ = sqlx::query(
            r#"INSERT INTO "SubRequestHistory" (id, "clientId", username, ip, "userAgent", "detectedApp", format, status, hwid, "createdAt")
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"#,
        )
        .bind(crate::db::new_id())
        .bind(client_id)
        .bind(username)
        .bind(ip)
        .bind(ua)
        .bind(format!("{profile:?}"))
        .bind(format!("{format:?}"))
        .bind(status)
        .bind(hwid)
        .bind(crate::db::now())
        .execute(&db)
        .await;
    });
}

// HTML subscription landing page is implemented in `crate::api::sub_page`.

/// Resolves a domain host to an IPv4 (preferred) or IPv6 literal with an in-memory TTL cache.
pub(crate) async fn resolve_host_to_ip(state: &AppState, host: &str) -> Option<String> {
    let clean = strip_brackets(host);
    let clean = clean.trim();
    if clean.is_empty() {
        return None;
    }
    if clean.parse::<std::net::IpAddr>().is_ok() {
        return Some(clean.to_string());
    }

    let cache_key = format!("dns_ip:{clean}");
    if let Some(cached) = state.cache.get_json(&cache_key) {
        return cached.as_str().map(ToString::to_string);
    }

    let resolved = match tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((clean, 443)),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            let mut v4 = None;
            let mut v6 = None;
            for sa in addrs {
                match sa.ip() {
                    std::net::IpAddr::V4(ip) if v4.is_none() => v4 = Some(ip.to_string()),
                    std::net::IpAddr::V6(ip) if v6.is_none() => v6 = Some(ip.to_string()),
                    _ => {}
                }
            }
            v4.or(v6)
        }
        _ => None,
    };

    let (cache_val, ttl) = match &resolved {
        Some(ip) => (Value::String(ip.clone()), Duration::from_secs(300)),
        None => (Value::Null, Duration::from_secs(30)),
    };
    state.cache.set_json(cache_key, cache_val, ttl);
    resolved
}

/// How long a node that stopped reporting ONLINE stays in subscriptions.
/// Absorbs health-check flaps and panel restarts so client configs are not rebuilt.
const NODE_ONLINE_GRACE: chrono::Duration = chrono::Duration::minutes(15);

fn node_grace_cutoff() -> NaiveDateTime {
    crate::db::now() - NODE_ONLINE_GRACE
}

pub(crate) fn sort_overrides_for_blocked_node(
    overrides: &mut [HostOverrideConfig],
    node_host: &str,
    pref_tags: &[String],
) {
    let node_host_clean = node_host.trim().to_ascii_lowercase();
    overrides.sort_by_key(|h| {
        let tag_match = h.tags.iter().any(|t| {
            t.eq_ignore_ascii_case("relay")
                || t.eq_ignore_ascii_case("via")
                || pref_tags.iter().any(|pt| pt.eq_ignore_ascii_case(t))
        });
        let remark_match = h
            .remark
            .as_deref()
            .map(|r| {
                let low = r.to_ascii_lowercase();
                low.contains("via ") || low.contains("relay")
            })
            .unwrap_or(false);
        let addr_differs = h
            .address
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .is_some_and(|a| !a.eq_ignore_ascii_case(&node_host_clean));

        if tag_match || remark_match || addr_differs {
            0
        } else {
            1
        }
    });
}

pub(crate) async fn load_client_entries(
    state: &AppState,
    client_id: &str,
    uuid: &str,
    protocols_val: &Value,
) -> AppResult<Vec<SubEntry>> {
    load_client_entries_with_options(state, client_id, uuid, protocols_val, &[], None).await
}

pub(crate) async fn load_client_entries_with_host_tags(
    state: &AppState,
    client_id: &str,
    uuid: &str,
    protocols_val: &Value,
    host_tags_filter: &[String],
) -> AppResult<Vec<SubEntry>> {
    load_client_entries_with_options(state, client_id, uuid, protocols_val, host_tags_filter, None).await
}

pub(crate) async fn load_client_entries_with_options(
    state: &AppState,
    client_id: &str,
    uuid: &str,
    protocols_val: &Value,
    host_tags_filter: &[String],
    isp_hint: Option<&str>,
) -> AppResult<Vec<SubEntry>> {
    let allowed_protocols: Vec<String> = protocols_val
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.to_ascii_uppercase())
                .collect()
        })
        .unwrap_or_else(|| vec!["VLESS".into(), "HYSTERIA2".into()]);

    let inbound_rows = sqlx::query(
        r#"SELECT DISTINCT i.id, i."nodeId" AS node_id, i.protocol, i.tag, i.port, i.settings, i.stream, n.host, i."createdAt"
           FROM "Client" c
           JOIN "Inbound" i ON i.enable = true
           JOIN "Node" n ON n.id = i."nodeId"
           WHERE c.id = $1
             AND (
               EXISTS (
                 SELECT 1 FROM "ClientInbound" ci
                 WHERE ci."clientId" = c.id AND ci."inboundId" = i.id AND ci.enable = true
               )
               OR EXISTS (
                 SELECT 1 FROM "ClientInternalSquad" cis
                 JOIN "InternalSquadInbound" isi ON isi."squadId" = cis."squadId"
                 WHERE cis."clientId" = c.id AND isi."inboundId" = i.id
               )
             )
             AND n.active = true
             AND (n.status = 'ONLINE' OR (n.status <> 'MAINTENANCE' AND n."lastOnlineAt" >= $2))
             AND (
               c."allNodes" = true
               OR EXISTS (
                 SELECT 1 FROM "ClientNode" cn
                 WHERE cn."clientId" = c.id AND cn."nodeId" = i."nodeId"
               )
             )
           ORDER BY i."createdAt" ASC, i.id ASC"#,
    )
    .bind(client_id)
    .bind(node_grace_cutoff())
    .fetch_all(&state.db)
    .await?;

    let inbound_ids: Vec<String> = inbound_rows
        .iter()
        .filter_map(|r| r.try_get::<String, _>("id").ok())
        .collect();

    let mut shares_map: HashMap<String, Vec<sqlx::postgres::PgRow>> = HashMap::new();
    let mut hosts_map: HashMap<String, Vec<HostOverrideConfig>> = HashMap::new();

    if !inbound_ids.is_empty() {
        if let Ok(srows) = sqlx::query(
            r#"SELECT "inboundId", protocol, tag, host, path, settings, stream
               FROM "PortShare" WHERE "inboundId" = ANY($1::text[]) AND enable = true
               ORDER BY "createdAt" ASC"#,
        )
        .bind(&inbound_ids)
        .fetch_all(&state.db)
        .await
        {
            for sr in srows {
                if let Ok(iid) = sr.try_get::<String, _>("inboundId") {
                    shares_map.entry(iid).or_default().push(sr);
                }
            }
        }

        if let Ok(hrows) = sqlx::query(
            r#"SELECT id, "inboundId", remark, address, port, sni, host, path, alpn, fingerprint,
                      "xhttpExtra", "finalMask", "vlessRouteId", "shuffleHost", fragment, "isCdn",
                      COALESCE(tags, ARRAY[]::TEXT[]) AS tags, "allowInsecure", "pinnedPeerCertSha256",
                      "verifyPeerCertByName", "mihomoIpVersion", "serverDescription", enable
               FROM "Host"
               WHERE ("inboundId" = ANY($1::text[]) OR "inboundId" IS NULL) AND enable = true
               ORDER BY "sortOrder" ASC, "createdAt" ASC"#,
        )
        .bind(&inbound_ids)
        .fetch_all(&state.db)
        .await
        {
            for hr in hrows {
                let iid: Option<String> = hr.try_get("inboundId").ok().flatten();
                let key = iid.unwrap_or_default();
                let frag_val: Option<Value> = hr.try_get("fragment").ok().flatten();
                let frag_str = frag_val.and_then(|fv| match fv {
                    Value::String(s) => {
                        let t = s.trim();
                        if t.is_empty() { None } else { Some(t.to_string()) }
                    }
                    Value::Object(ref map) => {
                        let packets = map.get("packets").and_then(Value::as_str).unwrap_or("tlshello").trim();
                        let length = map.get("length").and_then(Value::as_str).unwrap_or("10-20").trim();
                        let interval = map.get("interval").and_then(Value::as_str).unwrap_or("10-20").trim();
                        Some(format!("{packets},{length},{interval}"))
                    }
                    _ => None,
                });
                hosts_map.entry(key).or_default().push(HostOverrideConfig {
                    id: hr.try_get("id").ok(),
                    inbound_id: hr.try_get("inboundId").ok().flatten(),
                    remark: hr.try_get("remark").ok(),
                    address: hr.try_get("address").ok(),
                    port: hr.try_get::<Option<i32>, _>("port").ok().flatten().and_then(|p| u16::try_from(p).ok()),
                    sni: hr.try_get("sni").ok().flatten(),
                    host: hr.try_get("host").ok().flatten(),
                    path: hr.try_get("path").ok().flatten(),
                    alpn: hr.try_get("alpn").ok().flatten(),
                    fingerprint: hr.try_get("fingerprint").ok().flatten(),
                    xhttp_extra: hr.try_get("xhttpExtra").ok().flatten(),
                    final_mask: hr.try_get("finalMask").ok().flatten(),
                    vless_route_id: hr.try_get("vlessRouteId").ok().flatten(),
                    shuffle_host: hr.try_get("shuffleHost").unwrap_or(false),
                    fragment: frag_str,
                    is_cdn: hr.try_get("isCdn").unwrap_or(false),
                    enable: hr.try_get("enable").unwrap_or(true),
                    tags: hr.try_get::<Option<Vec<String>>, _>("tags").ok().flatten().unwrap_or_default(),
                    allow_insecure: hr.try_get::<Option<bool>, _>("allowInsecure").ok().flatten(),
                    pinned_peer_cert_sha256: hr.try_get::<Option<String>, _>("pinnedPeerCertSha256").ok().flatten(),
                    verify_peer_cert_by_name: hr.try_get::<Option<String>, _>("verifyPeerCertByName").ok().flatten(),
                    mihomo_ip_version: hr.try_get::<Option<String>, _>("mihomoIpVersion").ok().flatten(),
                    server_description: hr.try_get::<Option<String>, _>("serverDescription").ok().flatten(),
                });
            }
        }
    }

    let isp_clean = isp_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut active_failovers: HashMap<String, Vec<String>> = {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        if let Ok(frows) = sqlx::query(
            r#"SELECT "blockedNodeId", "matchIsp", COALESCE("fallbackHostTag", 'relay') AS tag
               FROM "ProbeFailoverRule" WHERE enabled = true AND active = true"#,
        )
        .fetch_all(&state.db)
        .await
        {
            for fr in frows {
                let match_isp: Option<String> = fr.try_get("matchIsp").ok().flatten();
                let matches = match (&isp_clean, &match_isp) {
                    (Some(req_isp), Some(rule_isp)) if !rule_isp.trim().is_empty() => {
                        req_isp.contains(&rule_isp.trim().to_ascii_lowercase())
                            || rule_isp.trim().to_ascii_lowercase().contains(req_isp)
                    }
                    _ => true,
                };
                if matches {
                    if let (Ok(bn), Ok(tg)) = (
                        fr.try_get::<String, _>("blockedNodeId"),
                        fr.try_get::<String, _>("tag"),
                    ) {
                        map.entry(bn).or_default().push(tg);
                    }
                }
            }
        }
        map
    };

    if let Some(ref req_isp) = isp_clean {
        let cutoff = crate::db::now() - chrono::Duration::hours(48);
        if let Ok(prows) = sqlx::query(
            r#"SELECT DISTINCT "targetNodeId"
               FROM "ProbeReport"
               WHERE "targetNodeId" IS NOT NULL
                 AND "createdAt" >= $1
                 AND lower(COALESCE(isp, '')) LIKE '%' || $2 || '%'
                 AND status IN ('L3_DROP', 'L7_FREEZE', 'L7_RST', 'TCP_REFUSED', 'UDP_DROP', 'TLS_ERR', 'DEGRADED')"#,
        )
        .bind(cutoff)
        .bind(req_isp)
        .fetch_all(&state.db)
        .await
        {
            for pr in prows {
                if let Ok(nid) = pr.try_get::<String, _>("targetNodeId") {
                    active_failovers.entry(nid).or_insert_with(|| vec!["relay".to_string()]);
                }
            }
        }
    }

    let mut entries: Vec<SubEntry> = Vec::new();
    for ir in inbound_rows {
        let iid: String = ir.try_get("id").unwrap_or_default();
        let node_id_val: String = ir.try_get("node_id").unwrap_or_default();
        let db_proto: DbProtocol = match ir.try_get("protocol") {
            Ok(p) => p,
            Err(_) => continue,
        };
        let proto: Protocol = db_proto.into();
        if !allowed_protocols.iter().any(|p| p == proto.as_str()) {
            continue;
        }
        let tag: String = ir.try_get("tag").unwrap_or_default();
        let port: i32 = ir.try_get("port").unwrap_or(443);
        let settings: Value = ir.try_get("settings").unwrap_or_else(|_| json!({}));
        let stream: Value = ir.try_get("stream").unwrap_or_else(|_| json!({}));
        let host: String = ir.try_get("host").unwrap_or_default();
        let ss_method = settings.get("method").and_then(Value::as_str);

        let secret = if proto.is_uuid_auth() {
            String::new()
        } else {
            match protocol_credentials::get_protocol_secret(state, client_id, proto, ss_method).await {
                Ok(s) => s,
                Err(_) => continue,
            }
        };

        let ctx = EntryContext {
            node_host: host.clone(),
            port: u16::try_from(port).unwrap_or(443),
            client_uuid: uuid.to_string(),
            client_id: client_id.to_string(),
            secret,
        };

        if let Ok(Some(mut entry)) = build_entry(proto, &tag, &settings, &stream, &ctx) {
            entry.inbound_id = Some(iid.clone());
            let mut overrides = hosts_map.get(&iid).cloned().unwrap_or_default();
            if let Some(global) = hosts_map.get("") {
                overrides.extend(global.iter().cloned());
            }
            if !host_tags_filter.is_empty() && !overrides.is_empty() {
                let filtered: Vec<HostOverrideConfig> = overrides
                    .iter()
                    .filter(|h| {
                        h.tags
                            .iter()
                            .any(|t| host_tags_filter.iter().any(|ft| ft.eq_ignore_ascii_case(t)))
                    })
                    .cloned()
                    .collect();
                if !filtered.is_empty() {
                    overrides = filtered;
                }
            }
            if let Some(pref_tags) = active_failovers.get(&node_id_val) {
                sort_overrides_for_blocked_node(&mut overrides, &host, pref_tags);
            }
            if let Ok(expanded) = expand_with_hosts(&[entry], &overrides) {
                entries.extend(expanded);
            }
        }

        if let Some(shares) = shares_map.get(&iid) {
            for sr in shares {
                let s_db_proto: DbProtocol = match sr.try_get("protocol") {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let s_proto: Protocol = s_db_proto.into();
                if !allowed_protocols.iter().any(|p| p == s_proto.as_str()) {
                    continue;
                }
                let s_tag: String = sr.try_get("tag").unwrap_or_default();
                let s_host: Option<String> = sr.try_get("host").ok().flatten();
                let s_path: Option<String> = sr.try_get("path").ok().flatten();
                let s_settings: Value = sr.try_get("settings").unwrap_or_else(|_| json!({}));
                let s_stream: Value = sr.try_get("stream").unwrap_or_else(|_| json!({}));
                let s_ss_method = s_settings.get("method").and_then(Value::as_str);
                let s_secret = if s_proto.is_uuid_auth() {
                    String::new()
                } else {
                    match protocol_credentials::get_protocol_secret(state, client_id, s_proto, s_ss_method).await {
                        Ok(s) => s,
                        Err(_) => continue,
                    }
                };
                let s_ctx = EntryContext {
                    node_host: host.clone(),
                    port: u16::try_from(port).unwrap_or(443),
                    client_uuid: uuid.to_string(),
                    client_id: client_id.to_string(),
                    secret: s_secret,
                };
                let ps_in = PortShareInput {
                    protocol: s_proto,
                    tag: &s_tag,
                    host: s_host.as_deref(),
                    path: s_path.as_deref(),
                    settings: &s_settings,
                    stream: &s_stream,
                };
                if let Ok(Some(entry)) = build_port_share_entry(&settings, &stream, &ps_in, &s_ctx) {
                    entries.push(entry);
                }
            }
        }
    }

    let mut unique_hosts = std::collections::BTreeSet::new();
    for entry in &entries {
        if !entry.is_cdn || entry.security.as_deref() == Some("reality") {
            let h = strip_brackets(&entry.host);
            if !h.is_empty() {
                unique_hosts.insert(h);
            }
        }
    }
    let mut resolved_map = HashMap::new();
    for h in unique_hosts {
        if let Some(ip) = resolve_host_to_ip(state, &h).await {
            resolved_map.insert(h, ip);
        }
    }
    for entry in &mut entries {
        if !entry.is_cdn || entry.security.as_deref() == Some("reality") {
            let h = strip_brackets(&entry.host);
            if let Some(ip) = resolved_map.get(&h) {
                entry.resolved_ip = Some(ip.clone());
            }
        }
    }

    Ok(entries)
}

pub(crate) fn build_user_info(
    username: String,
    uuid: String,
    upload_traffic: i64,
    download_traffic: i64,
    traffic_limit: i64,
    expire_at: Option<NaiveDateTime>,
    sub_url: String,
) -> UserInfo {
    UserInfo {
        profile_title: Some(username.clone()),
        username,
        uuid,
        upload: u64::try_from(upload_traffic.max(0)).unwrap_or(0),
        download: u64::try_from(download_traffic.max(0)).unwrap_or(0),
        total: u64::try_from(traffic_limit.max(0)).unwrap_or(0),
        expire: expire_at.map_or(0, |d| d.and_utc().timestamp()),
        update_interval: Some(12),
        support_url: None,
        profile_web_page_url: Some(sub_url),
        announce: None,
        routing_url: None,
    }
}

fn is_browser_request(headers: &HeaderMap, ua_str: &str, profile: ClientProfile) -> bool {
    if profile != ClientProfile::Generic {
        return false;
    }
    let accepts_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/html"));
    if !accepts_html || !ua_str.contains("Mozilla/5.0") {
        return false;
    }
    let lower = ua_str.to_ascii_lowercase();
    const VPN_UA_TOKENS: [&str; 22] = [
        "v2ray",
        "xray",
        "happ",
        "hiddify",
        "clash",
        "mihomo",
        "stash",
        "flclash",
        "sing-box",
        "podkop",
        "streisand",
        "karing",
        "throne",
        "shadowrocket",
        "nekobox",
        "nekoray",
        "incy",
        "foxray",
        "v2box",
        "loon",
        "quantumult",
        "surge",
    ];
    !VPN_UA_TOKENS.iter().any(|tok| lower.contains(tok))
}

pub(crate) async fn get_subscription(
    State(state): State<AppState>,
    Path(sub_token): Path<String>,
    Query(q): Query<SubQuery>,
    ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    let raw_flag = q.flag.as_deref().or(q.format.as_deref());
    let ua_opt = user_agent(&headers);
    let ua_str = ua_opt.as_deref().unwrap_or("");

    let format = match SubFormat::detect(raw_flag, ua_opt.as_deref()) {
        Ok(f) => f,
        Err(_) => return plain_err(StatusCode::BAD_REQUEST, "Invalid subscription format"),
    };
    let (_, profile) = detect_client_from_ua(ua_str);

    let row = match sqlx::query(
        r#"SELECT c.id, c.uuid, c.username, c."trafficLimit", c."usedTraffic", c."uploadTraffic",
                  c."downloadTraffic", c."expireAt", c.banned, c."restrictionReason",
                  c.protocols, c."deviceLimit", c."onHold", c."planId", c."externalSquadId",
                  p."hwidLimit" AS plan_hwid_limit
           FROM "Client" c
           LEFT JOIN "Plan" p ON p.id = c."planId"
           WHERE c."subToken" = $1"#,
    )
    .bind(&sub_token)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return plain_err(StatusCode::NOT_FOUND, "Client not found"),
        Err(_) => return plain_err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable"),
    };

    let client_id: String = row.try_get("id").unwrap_or_default();
    let uuid: String = row.try_get("uuid").unwrap_or_default();
    let username: String = row.try_get("username").unwrap_or_default();
    let traffic_limit: i64 = row.try_get("trafficLimit").unwrap_or(0);
    let used_traffic: i64 = row.try_get("usedTraffic").unwrap_or(0);
    let upload_traffic: i64 = row.try_get("uploadTraffic").unwrap_or(0);
    let download_traffic: i64 = row.try_get("downloadTraffic").unwrap_or(0);
    let mut expire_at: Option<NaiveDateTime> = row.try_get("expireAt").ok().flatten();
    let banned: bool = row.try_get("banned").unwrap_or(false);
    let restriction_reason: Option<String> = row.try_get("restrictionReason").ok().flatten();
    let protocols_val: Value = row.try_get("protocols").unwrap_or_else(|_| json!([]));
    let device_limit: Option<i32> = row
        .try_get::<Option<i32>, _>("deviceLimit")
        .ok()
        .flatten()
        .or_else(|| row.try_get::<Option<i32>, _>("plan_hwid_limit").ok().flatten());
    let on_hold: bool = row.try_get::<Option<bool>, _>("onHold").ok().flatten().unwrap_or(false);
    let external_squad_id: Option<String> = row.try_get("externalSquadId").ok().flatten();

    if on_hold {
        if enforcement::activate_on_hold_if_needed(&state, &client_id)
            .await
            .unwrap_or(false)
        {
            if let Ok(Some(new_exp)) = sqlx::query_scalar::<_, Option<NaiveDateTime>>(
                r#"SELECT "expireAt" FROM "Client" WHERE id = $1"#,
            )
            .bind(&client_id)
            .fetch_one(&state.db)
            .await
            {
                expire_at = Some(new_exp);
            }
        }
    }

    let now = crate::db::now();
    if banned {
        return plain_err(StatusCode::FORBIDDEN, "Client is banned");
    }
    if expire_at.is_some_and(|e| e <= now) {
        return plain_err(StatusCode::FORBIDDEN, "Subscription expired");
    }
    if traffic_limit > 0 && used_traffic >= traffic_limit {
        return plain_err(StatusCode::FORBIDDEN, "Traffic limit exceeded");
    }
    if restriction_reason.is_some() {
        return plain_err(StatusCode::FORBIDDEN, "Subscription restricted");
    }

    let hwid_str = headers
        .get("x-hwid")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| is_valid_hwid(s))
        .map(ToString::to_string);

    let srr_rules = load_srr_rules(&state).await;
    let mut hdr_map = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(vs) = v.to_str() {
            hdr_map.insert(k.as_str().to_ascii_lowercase(), vs.to_string());
        }
    }
    let srr_ctx = SrrContext {
        user_agent: ua_str.to_string(),
        headers: hdr_map,
        client_ip: Some(ip.0.clone()),
        hwid: hwid_str.clone(),
    };

    let decision = subscription::evaluate_srr(&srr_ctx, &srr_rules);
    if decision.socket_drop || decision.early_status.is_some() {
        let code_u16 = decision.early_status.unwrap_or(444);
        record_srh(
            &state,
            Some(client_id),
            Some(username),
            ip.0,
            ua_str.to_string(),
            profile,
            format,
            i32::from(code_u16),
            hwid_str,
        );
        let status = decision
            .early_status
            .and_then(|c| StatusCode::from_u16(c).ok())
            .unwrap_or(StatusCode::FORBIDDEN);
        return (status, [(header::CACHE_CONTROL, "no-store")], "").into_response();
    }

    let delivery = load_sub_delivery_settings(&state).await;
    let hwid_headers = match enforce_hwid_device(
        &state,
        &client_id,
        device_limit,
        delivery.require_hwid,
        &headers,
        &ip,
        ua_opt.as_deref(),
    )
    .await
    {
        Ok(h) => h,
        Err(e) => {
            record_srh(
                &state,
                Some(client_id),
                Some(username),
                ip.0,
                ua_str.to_string(),
                profile,
                format,
                403,
                hwid_str,
            );
            return plain_err(StatusCode::FORBIDDEN, &e.to_string());
        }
    };

    let mut info = build_user_info(
        username.clone(),
        uuid.clone(),
        upload_traffic,
        download_traffic,
        traffic_limit,
        expire_at,
        state.cfg.sub_url.clone(),
    );
    if !delivery.profile_title.is_empty() {
        info.profile_title = Some(delivery.profile_title.clone());
    }
    if let Some(iv) = delivery.update_interval {
        info.update_interval = Some(iv);
    }
    if !delivery.support_url.is_empty() {
        info.support_url = Some(delivery.support_url.clone());
    }
    if !delivery.announce.is_empty() {
        info.announce = Some(delivery.announce.clone());
    }
    if !delivery.routing_url.is_empty() {
        info.routing_url = Some(delivery.routing_url.clone());
    }

    let mut ext_template_id: Option<String> = None;
    let mut ext_custom_headers: Vec<(String, String)> = Vec::new();
    let mut ext_host_tags: Vec<String> = Vec::new();
    let mut ext_support_url: Option<String> = None;
    let mut ext_profile_title: Option<String> = None;

    if let Some(ref esq_id) = external_squad_id {
        if let Ok(Some(erow)) = sqlx::query(
            r#"SELECT "profileTitle", "updateInterval", "supportUrl", announce, "routingUrl",
                      "templateId", "customHeaders", COALESCE("hostTags", ARRAY[]::TEXT[]) AS host_tags
               FROM "ExternalSquad" WHERE id = $1"#,
        )
        .bind(esq_id)
        .fetch_optional(&state.db)
        .await
        {
            if let Ok(Some(pt)) = erow.try_get::<Option<String>, _>("profileTitle") {
                if !pt.trim().is_empty() {
                    info.profile_title = Some(pt.clone());
                    ext_profile_title = Some(pt);
                }
            }
            if let Ok(Some(ui)) = erow.try_get::<Option<i32>, _>("updateInterval") {
                if let Ok(u) = u32::try_from(ui.max(1)) {
                    info.update_interval = Some(u);
                }
            }
            if let Ok(Some(su)) = erow.try_get::<Option<String>, _>("supportUrl") {
                if !su.trim().is_empty() {
                    info.support_url = Some(su.clone());
                    ext_support_url = Some(su);
                }
            }
            if let Ok(Some(ann)) = erow.try_get::<Option<String>, _>("announce") {
                if !ann.trim().is_empty() {
                    info.announce = Some(ann);
                }
            }
            if let Ok(Some(ru)) = erow.try_get::<Option<String>, _>("routingUrl") {
                if !ru.trim().is_empty() {
                    info.routing_url = Some(ru);
                }
            }
            ext_template_id = erow
                .try_get::<Option<String>, _>("templateId")
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty());
            if let Ok(hdr_json) = erow.try_get::<Value, _>("customHeaders") {
                ext_custom_headers = crate::api::squads::sanitize_custom_headers(&hdr_json);
            }
            ext_host_tags = erow.try_get::<Vec<String>, _>("host_tags").unwrap_or_default();
        }
    }

    let isp_hint = q.isp.as_deref().map(str::trim).filter(|s| !s.is_empty());

    if raw_flag.is_none() && is_browser_request(&headers, ua_str, profile) {
        let entries = match load_client_entries_with_options(
            &state,
            &client_id,
            &uuid,
            &protocols_val,
            &ext_host_tags,
            isp_hint,
        )
        .await
        {
            Ok(e) => e,
            Err(_) => return plain_err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable"),
        };
        let mut happ_override: Option<String> = None;
        let mode = delivery.happ_encrypt_mode.trim().to_ascii_lowercase();
        let pem = delivery.happ_rsa_pub_pem.trim();
        if !pem.is_empty() && matches!(mode.as_str(), "crypt4" | "crypt5") {
            let sub_url = format!("{}/sub/{sub_token}", state.cfg.sub_url.trim_end_matches('/'));
            let pem_owned = pem.to_string();
            let mode_owned = mode;
            if let Ok(Ok(enc)) = tokio::task::spawn_blocking(move || {
                if mode_owned == "crypt4" {
                    build_happ_crypt4(&sub_url, &pem_owned)
                } else {
                    build_happ_crypt5(&sub_url, &pem_owned)
                }
            })
            .await
            {
                happ_override = Some(enc);
            }
        }
        record_srh(
            &state,
            Some(client_id),
            Some(username.clone()),
            ip.0.clone(),
            ua_str.to_string(),
            profile,
            format,
            200,
            hwid_str.clone(),
        );
        let branding = crate::api::branding::load_branding(&state).await;
        let page_opts = crate::api::sub_page::SubPageBranding {
            panel_name: ext_profile_title.clone().unwrap_or(branding.panel_name),
            logo_url: branding.logo_url,
            support_url: ext_support_url
                .clone()
                .or_else(|| (!delivery.support_url.is_empty()).then(|| delivery.support_url.clone())),
        };
        let html = crate::api::sub_page::render_landing_html_with_options(
            &username,
            &state.cfg.sub_url,
            &sub_token,
            used_traffic,
            traffic_limit,
            expire_at,
            &entries,
            &info,
            happ_override.as_deref(),
            &page_opts,
        );
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            html,
        )
            .into_response();
    }

    let inm = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let effective_fmt = decision.override_format.unwrap_or(format);
    let effective_tpl_id = decision
        .template_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(ext_template_id.as_deref());
    let cache_key = build_sub_cache_key(
        &sub_token,
        format,
        profile,
        &decision.matched_rule_ids,
        decision.override_format,
        effective_tpl_id,
        external_squad_id.as_deref(),
        isp_hint,
    );
    if let Some(cached) = state.cache.get_sub(&cache_key) {
        let body = if effective_fmt == SubFormat::Json {
            if let Ok(mut parsed) = serde_json::from_str::<Value>(&cached.body) {
                if let Some(obj) = parsed.as_object_mut() {
                    obj.insert(
                        "client".into(),
                        json!({
                            "username": info.username,
                            "uuid": info.uuid,
                            "upload": info.upload,
                            "download": info.download,
                            "total": info.total,
                            "expire": info.expire
                        }),
                    );
                }
                serde_json::to_string_pretty(&parsed).unwrap_or(cached.body)
            } else {
                cached.body
            }
        } else {
            cached.body
        };

        let etag = compute_sub_etag(&body, &cached.content_type);
        if etag_matches(inm.as_deref(), &etag) {
            let mut res = (StatusCode::NOT_MODIFIED, "").into_response();
            for (k, v) in &cached.headers {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    res.headers_mut().insert(name, val);
                }
            }
            if let Ok(ev) = HeaderValue::from_str(&etag) {
                res.headers_mut().insert(header::ETAG, ev);
            }
            record_srh(
                &state,
                Some(client_id),
                Some(username),
                ip.0,
                ua_str.to_string(),
                profile,
                effective_fmt,
                304,
                hwid_str,
            );
            return apply_sub_headers(
                res,
                &info,
                effective_fmt,
                profile,
                hwid_headers,
                &ext_custom_headers,
            );
        }

        // Preserve cached content_type + headers AND apply fresh Userinfo/HWID headers
        let mut res = (StatusCode::OK, body).into_response();
        if let Ok(ct) = HeaderValue::from_str(&cached.content_type) {
            res.headers_mut().insert(header::CONTENT_TYPE, ct);
        }
        for (k, v) in &cached.headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                res.headers_mut().insert(name, val);
            }
        }
        if let Ok(ev) = HeaderValue::from_str(&etag) {
            res.headers_mut().insert(header::ETAG, ev);
        }
        record_srh(
            &state,
            Some(client_id),
            Some(username),
            ip.0,
            ua_str.to_string(),
            profile,
            effective_fmt,
            200,
            hwid_str,
        );
        return apply_sub_headers(
            res,
            &info,
            effective_fmt,
            profile,
            hwid_headers,
            &ext_custom_headers,
        );
    }

    let entries = match load_client_entries_with_options(
        &state,
        &client_id,
        &uuid,
        &protocols_val,
        &ext_host_tags,
        isp_hint,
    )
    .await
    {
        Ok(e) => e,
        Err(_) => return plain_err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable"),
    };

    if entries.is_empty() {
        record_srh(
            &state,
            Some(client_id),
            Some(username),
            ip.0,
            ua_str.to_string(),
            profile,
            format,
            503,
            hwid_str,
        );
        let res = (StatusCode::SERVICE_UNAVAILABLE, "No online nodes available").into_response();
        return apply_sub_headers(res, &info, format, profile, hwid_headers, &ext_custom_headers);
    }

    let tpl_opt: Option<SubscriptionTemplate> = if let Some(tid) = effective_tpl_id {
        load_subscription_template_by_id(&state, tid).await
    } else {
        load_default_subscription_template(&state, effective_fmt).await
    };

    let singbox_opts = load_singbox_options_with_profile(
        &state,
        &delivery,
        external_squad_id.as_deref(),
    )
    .await;
    let rendered = match SubscriptionRenderer::render_with_options(
        &entries,
        &info,
        format,
        tpl_opt.as_ref(),
        Some((&srr_ctx, &srr_rules)),
        &singbox_opts,
    ) {
        Ok(r) => r,
        Err(e) => {
            return plain_err(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string());
        }
    };

    if let Some(early) = rendered.early_status {
        let code = StatusCode::from_u16(early).unwrap_or(StatusCode::FORBIDDEN);
        return (code, "").into_response();
    }

    state.cache.set_sub(
        cache_key,
        CachedSubscription {
            body: rendered.body.clone(),
            content_type: rendered.content_type.to_string(),
            headers: rendered.headers.clone(),
        },
        Duration::from_secs(300),
    );

    let etag = compute_sub_etag(&rendered.body, rendered.content_type);

    let db = state.db.clone();
    let cid = client_id.clone();
    tokio::spawn(async move {
        let _ = sqlx::query(r#"UPDATE "Client" SET "lastActiveAt" = $2 WHERE id = $1"#)
            .bind(cid)
            .bind(crate::db::now())
            .execute(&db)
            .await;
    });

    if etag_matches(inm.as_deref(), &etag) {
        record_srh(
            &state,
            Some(client_id),
            Some(username),
            ip.0,
            ua_str.to_string(),
            profile,
            rendered.format,
            304,
            hwid_str,
        );
        let mut res = (StatusCode::NOT_MODIFIED, "").into_response();
        attach_rendered_headers(
            &mut res,
            &rendered.headers,
            &ext_custom_headers,
            hwid_headers,
            &etag,
        );
        return res;
    }

    record_srh(
        &state,
        Some(client_id),
        Some(username),
        ip.0,
        ua_str.to_string(),
        profile,
        rendered.format,
        200,
        hwid_str,
    );

    let mut res = (StatusCode::OK, rendered.body).into_response();
    if let Ok(ct) = HeaderValue::from_str(rendered.content_type) {
        res.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    attach_rendered_headers(
        &mut res,
        &rendered.headers,
        &ext_custom_headers,
        hwid_headers,
        &etag,
    );
    res
}

async fn get_info(
    State(state): State<AppState>,
    Path(sub_token): Path<String>,
) -> AppResult<Response> {
    valid_id(&sub_token)?;
    let r = sqlx::query(
        r#"SELECT username, uuid, "trafficLimit", "usedTraffic", "uploadTraffic", "downloadTraffic",
                  "expireAt", banned, "restrictionReason", "lastActiveAt", "createdAt", protocols, "subToken"
           FROM "Client" WHERE "subToken" = $1"#,
    )
    .bind(&sub_token)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let limit: i64 = r.try_get("trafficLimit")?;
    let used: i64 = r.try_get("usedTraffic")?;
    let banned: bool = r.try_get("banned")?;
    let restriction_reason: Option<String> = r.try_get("restrictionReason")?;
    let expire_at: Option<NaiveDateTime> = r.try_get("expireAt")?;
    let now = crate::db::now();
    let expired = expire_at.is_some_and(|e| e <= now);
    let over_quota = limit > 0 && used >= limit;
    let restricted = banned || restriction_reason.is_some() || expired || over_quota;

    let pct = if limit > 0 {
        ((used as f64 / limit as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };
    let online_nodes: i64 = if restricted {
        0
    } else {
        sqlx::query_scalar(
            r#"SELECT COUNT(*) FROM "Node" WHERE status = 'ONLINE' AND active = true"#,
        )
        .fetch_one(&state.db)
        .await?
    };

    let last_active: Option<NaiveDateTime> = r.try_get("lastActiveAt")?;
    let created_at: NaiveDateTime = r.try_get("createdAt")?;
    let uuid_val = if restricted {
        Value::Null
    } else {
        Value::String(r.try_get::<String, _>("uuid")?)
    };

    let mut res = Json(json!({
        "username": r.try_get::<String, _>("username")?,
        "uuid": uuid_val,
        "trafficLimit": limit,
        "usedTraffic": used,
        "uploadTraffic": r.try_get::<i64, _>("uploadTraffic")?,
        "downloadTraffic": r.try_get::<i64, _>("downloadTraffic")?,
        "expireAt": expire_at.map(|d| crate::db::ts::format_iso(&d)),
        "banned": banned,
        "restricted": restricted,
        "expired": expired,
        "overQuota": over_quota,
        "lastActiveAt": last_active.map(|d| crate::db::ts::format_iso(&d)),
        "createdAt": crate::db::ts::format_iso(&created_at),
        "protocols": r.try_get::<Value, _>("protocols")?,
        "subToken": r.try_get::<String, _>("subToken")?,
        "subscriptionUrl": format!("{}/api/v1/client/{}/sub", state.cfg.sub_url, sub_token),
        "onlineNodes": online_nodes,
        "trafficPercent": pct
    }))
    .into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

/// Requires authenticated user (admin or owning reseller) to rotate `subToken`.
async fn regenerate(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
    Path(sub_token): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_reseller()?;
    valid_id(&sub_token)?;

    let client_row = sqlx::query(
        r#"SELECT id, "resellerId" FROM "Client" WHERE "subToken" = $1"#,
    )
    .bind(&sub_token)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let client_id: String = client_row.try_get("id")?;
    let rid_opt: Option<String> = client_row.try_get("resellerId")?;
    if let Some(tenant_rid) = user.tenant_scope()? {
        if rid_opt.as_deref() != Some(tenant_rid.as_str()) {
            return Err(AppError::not_found("Client not found"));
        }
    }

    let new_token = crate::db::new_id();
    sqlx::query(r#"UPDATE "Client" SET "subToken" = $2, "updatedAt" = $3 WHERE "subToken" = $1"#)
        .bind(&sub_token)
        .bind(&new_token)
        .bind(crate::db::now())
        .execute(&state.db)
        .await?;

    state.cache.del_sub_token(&sub_token);
    audit::spawn(
        &state.db,
        AuditEntry::new("REGENERATE_SUB_TOKEN", "client")
            .user(&user.id)
            .resource_id(&client_id)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(Json(json!({ "subToken": new_token })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HappQuery {
    rsa_pub_pem: Option<String>,
    version: Option<String>,
}

async fn get_happ_encrypted(
    State(state): State<AppState>,
    Path(sub_token): Path<String>,
    Query(q): Query<HappQuery>,
) -> AppResult<Response> {
    valid_id(&sub_token)?;
    let row = sqlx::query(
        r#"SELECT banned, "expireAt", "trafficLimit", "usedTraffic", "restrictionReason"
           FROM "Client" WHERE "subToken" = $1"#,
    )
    .bind(&sub_token)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let banned: bool = row.try_get::<Option<bool>, _>("banned")?.unwrap_or(false);
    let restriction_reason: Option<String> = row.try_get("restrictionReason")?;
    let expire_at: Option<NaiveDateTime> = row.try_get("expireAt")?;
    let traffic_limit: i64 = row.try_get("trafficLimit")?;
    let used_traffic: i64 = row.try_get("usedTraffic")?;
    let now = crate::db::now();
    if banned {
        return Err(AppError::forbidden("Client is banned"));
    }
    if restriction_reason.is_some() {
        return Err(AppError::forbidden("Subscription restricted"));
    }
    if expire_at.is_some_and(|e| e <= now) {
        return Err(AppError::forbidden("Subscription expired"));
    }
    if traffic_limit > 0 && used_traffic >= traffic_limit {
        return Err(AppError::forbidden("Traffic limit exceeded"));
    }

    let delivery = load_sub_delivery_settings(&state).await;
    let sub_url = format!("{}/api/v1/client/{}/sub?flag=happ", state.cfg.sub_url, sub_token);
    if let Some(ref pem_q) = q.rsa_pub_pem {
        if pem_q.trim().len() > MAX_HAPP_PEM_BYTES {
            return Err(AppError::bad_request("rsaPubPem exceeds maximum allowed length"));
        }
    }
    let pem_candidate = q
        .rsa_pub_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| delivery.happ_rsa_pub_pem.trim());
    if pem_candidate.is_empty() {
        return Ok(Json(json!({ "url": sub_url })).into_response());
    }
    let ver = q
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if delivery.happ_encrypt_mode.eq_ignore_ascii_case("crypt4") {
                "4"
            } else {
                "5"
            }
        })
        .to_string();
    let pem_owned = pem_candidate.to_string();
    let sub_url_owned = sub_url;
    let encrypted = tokio::task::spawn_blocking(move || {
        if ver == "4" {
            build_happ_crypt4(&sub_url_owned, &pem_owned)
        } else {
            build_happ_crypt5(&sub_url_owned, &pem_owned)
        }
    })
    .await
    .map_err(|e| AppError::internal(format!("Happ encryption task failed: {e}")))?
    .map_err(|e| AppError::bad_request(e.to_string()))?;

    let mut res = Json(json!({ "url": encrypted })).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubXrayReq {
    pub user_agent: Option<String>,
    pub format: Option<String>,
    pub ip: Option<String>,
    pub hwid: Option<String>,
    pub device_os: Option<String>,
    pub device_model: Option<String>,
    pub external_squad_id: Option<String>,
}

pub async fn sub_xray_client(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    AppJson(body): AppJson<SubXrayReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;

    let row = sqlx::query(
        r#"SELECT c.id, c.username, c.uuid, c."subToken", c."trafficLimit", c."usedTraffic",
                  c."uploadTraffic", c."downloadTraffic", c."expireAt", c.protocols,
                  c."deviceLimit", c."externalSquadId",
                  p."hwidLimit" AS plan_hwid_limit
           FROM "Client" c
           LEFT JOIN "Plan" p ON p.id = c."planId"
           WHERE c.id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let username: String = row.try_get("username")?;
    let uuid: String = row.try_get("uuid")?;
    let traffic_limit: i64 = row.try_get("trafficLimit")?;
    let upload_traffic: i64 = row.try_get("uploadTraffic").unwrap_or(0);
    let download_traffic: i64 = row.try_get("downloadTraffic").unwrap_or(0);
    let expire_at: Option<NaiveDateTime> = row.try_get("expireAt")?;
    let protocols_val: Value = row.try_get("protocols")?;
    let device_limit = row
        .try_get::<Option<i32>, _>("deviceLimit")?
        .or_else(|| row.try_get::<Option<i32>, _>("plan_hwid_limit").ok().flatten());
    let ext_squad_id = body
        .external_squad_id
        .clone()
        .or_else(|| row.try_get::<Option<String>, _>("externalSquadId").ok().flatten());

    let ua_str = body
        .user_agent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("tachyon-core/0.6.9");
    let raw_flag = body
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let format = SubFormat::detect(raw_flag, Some(ua_str))
        .map_err(|e| AppError::bad_request(e.to_string()))?;
    let profile = detect_client_from_ua(ua_str);

    let delivery = load_sub_delivery_settings(&state).await;
    let srr_rules = load_srr_rules(&state).await;
    let hwid_str = body
        .hwid
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_hwid(s))
        .map(ToString::to_string);

    let mut hdr_map = BTreeMap::new();
    if let Some(ref dos) = body.device_os {
        hdr_map.insert("x-device-os".to_string(), dos.clone());
    }
    if let Some(ref dmod) = body.device_model {
        hdr_map.insert("x-device-model".to_string(), dmod.clone());
    }
    if let Some(ref hw) = hwid_str {
        hdr_map.insert("x-hwid".to_string(), hw.clone());
    }
    let srr_ctx = SrrContext {
        user_agent: ua_str.to_string(),
        headers: hdr_map,
        client_ip: Some(body.ip.clone().unwrap_or_else(|| "127.0.0.1".to_string())),
        hwid: hwid_str.clone(),
    };

    // Trace each SRR rule individually
    let srr_trace: Vec<Value> = srr_rules
        .iter()
        .map(|rule| {
            let single = [rule.clone()];
            let dec = subscription::evaluate_srr(&srr_ctx, &single);
            let matched = !dec.matched_rule_ids.is_empty();
            json!({
                "id": rule.id,
                "name": rule.name,
                "priority": rule.priority,
                "matched": matched,
                "action": format!("{:?}", rule.action),
                "dropSocket": dec.socket_drop,
                "rejectStatus": dec.early_status,
                "overrideFormat": dec.override_format.map(|f| format!("{f:?}")),
                "templateId": dec.template_id,
            })
        })
        .collect();
    let final_decision = subscription::evaluate_srr(&srr_ctx, &srr_rules);

    // Simulate HWID check without DB mutation
    let existing_devices: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM "Device" WHERE "clientId" = $1"#,
    )
    .bind(&id)
    .fetch_one(&state.db)
    .await?;
    let hwid_already_bound = if let Some(ref h) = hwid_str {
        sqlx::query_scalar::<_, String>(
            r#"SELECT id FROM "Device" WHERE "clientId" = $1 AND hwid = $2"#,
        )
        .bind(&id)
        .bind(h)
        .fetch_optional(&state.db)
        .await?
        .is_some()
    } else {
        false
    };
    let hwid_would_allow = match device_limit {
        Some(lim) if lim > 0 => {
            if hwid_str.is_none() && delivery.require_hwid {
                false
            } else {
                hwid_already_bound || existing_devices < i64::from(lim)
            }
        }
        _ => true,
    };

    let mut ext_host_tags: Vec<String> = Vec::new();
    let mut ext_custom_headers: Vec<(String, String)> = Vec::new();
    let mut ext_template_id: Option<String> = None;
    let mut ext_squad_name: Option<String> = None;
    if let Some(ref esq_id) = ext_squad_id {
        if let Ok(Some(erow)) = sqlx::query(
            r#"SELECT name, "templateId", "customHeaders", COALESCE("hostTags", ARRAY[]::TEXT[]) AS host_tags
               FROM "ExternalSquad" WHERE id = $1"#,
        )
        .bind(esq_id)
        .fetch_optional(&state.db)
        .await
        {
            ext_squad_name = erow.try_get("name").ok();
            ext_template_id = erow.try_get("templateId").ok().flatten();
            if let Ok(hj) = erow.try_get::<Value, _>("customHeaders") {
                ext_custom_headers = crate::api::squads::sanitize_custom_headers(&hj);
            }
            ext_host_tags = erow.try_get("host_tags").unwrap_or_default();
        }
    }

    let entries = load_client_entries_with_host_tags(
        &state,
        &id,
        &uuid,
        &protocols_val,
        &ext_host_tags,
    )
    .await?;

    // Compatibility analysis across all enabled inbounds assigned to this client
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
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let mut compat_warnings = Vec::new();
    for ir in ib_rows {
        let ib_id: String = ir.try_get("id")?;
        let ib_tag: String = ir.try_get("tag")?;
        let db_proto: DbProtocol = ir.try_get("protocol")?;
        let proto: Protocol = db_proto.into();
        let st: Value = ir.try_get("settings")?;
        let sr: Value = ir.try_get("stream")?;
        let rep = e2e_probe::analyze_inbound_compatibility(proto, &st, &sr);
        for iss in rep.issues {
            compat_warnings.push(json!({
                "inboundId": ib_id,
                "inboundTag": ib_tag,
                "code": iss.code,
                "severity": iss.severity,
                "affectedApps": iss.affected_apps,
                "message": iss.message,
                "autofixAction": iss.autofix_action,
            }));
        }
    }

    let effective_fmt = final_decision.override_format.unwrap_or(format);
    let effective_tpl = final_decision.template_id.clone().or(ext_template_id);
    let tpl_opt = if let Some(tid) = effective_tpl {
        load_subscription_template_by_id(&state, &tid).await
    } else {
        load_default_subscription_template(&state, effective_fmt).await
    };
    let info = build_user_info(
        username.clone(),
        uuid.clone(),
        upload_traffic,
        download_traffic,
        traffic_limit,
        expire_at,
        state.cfg.sub_url.clone(),
    );
    let singbox_opts = load_singbox_options_with_profile(
        &state,
        &delivery,
        ext_squad_id.as_deref(),
    )
    .await;

    let rendered_res = SubscriptionRenderer::render_with_options(
        &entries,
        &info,
        format,
        tpl_opt.as_ref(),
        Some((&srr_ctx, &srr_rules)),
        &singbox_opts,
    );

    let (raw_body, decoded_body, headers_out, render_error) = match rendered_res {
        Ok(r) => {
            let mut hdrs: Vec<Value> = r
                .headers
                .iter()
                .map(|(k, v)| json!({ "name": k, "value": v }))
                .collect();
            for (k, v) in &ext_custom_headers {
                hdrs.push(json!({ "name": k, "value": v }));
            }
            if let Some(lim) = device_limit {
                hdrs.push(json!({ "name": "x-hwid-limit", "value": lim.to_string() }));
                hdrs.push(json!({ "name": "x-hwid-count", "value": existing_devices.to_string() }));
            }
            let decoded = if matches!(r.format, SubFormat::Base64 | SubFormat::Happ) {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(r.body.trim())
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_else(|| r.body.clone())
            } else {
                r.body.clone()
            };
            (r.body, decoded, hdrs, None)
        }
        Err(e) => (String::new(), String::new(), Vec::new(), Some(e.to_string())),
    };

    Ok(Json(json!({
        "clientUsername": username,
        "detectedFormat": format!("{effective_fmt:?}"),
        "detectedProfile": format!("{profile:?}"),
        "externalSquadName": ext_squad_name,
        "srrTrace": srr_trace,
        "srrFinalAction": {
            "dropSocket": final_decision.socket_drop,
            "rejectStatus": final_decision.early_status,
            "overrideFormat": final_decision.override_format.map(|f| format!("{f:?}")),
        },
        "hwidCheck": {
            "wouldAllow": hwid_would_allow,
            "existingDevices": existing_devices,
            "deviceLimit": device_limit,
            "alreadyBound": hwid_already_bound,
            "requireHwid": delivery.require_hwid,
        },
        "headers": headers_out,
        "compatibilityWarnings": compat_warnings,
        "entriesCount": entries.len(),
        "rawLength": raw_body.len(),
        "decodedBody": decoded_body,
        "renderError": render_error,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_computation_and_if_none_match_handling() {
        let etag = compute_sub_etag("vless://abc", "text/plain; charset=utf-8");
        assert!(etag.starts_with("W/\""));
        assert!(etag.ends_with('"'));
        assert_eq!(etag.len(), 28); // W/" + 24 hex + "
        assert_eq!(etag, compute_sub_etag("vless://abc", "text/plain; charset=utf-8"));
        assert_ne!(etag, compute_sub_etag("vless://def", "text/plain; charset=utf-8"));
        assert_ne!(etag, compute_sub_etag("vless://abc", "application/json"));

        assert!(etag_matches(Some(&etag), &etag));
        let strong = etag.strip_prefix("W/").unwrap();
        assert!(etag_matches(Some(strong), &etag));
        assert!(etag_matches(Some(&format!("\"other\", {etag}")), &etag));
        assert!(etag_matches(Some("*"), &etag));
        assert!(!etag_matches(None, &etag));
        assert!(!etag_matches(Some(""), &etag));
        assert!(!etag_matches(Some("W/\"000000000000000000000000\""), &etag));
    }

    #[test]
    fn srr_cache_key_isolates_matched_rules() {
        let k_none = build_sub_cache_key(
            "tok1",
            SubFormat::Base64,
            ClientProfile::Generic,
            &[],
            None,
            None,
            None,
            None,
        );
        let k_rules_ab = build_sub_cache_key(
            "tok1",
            SubFormat::Base64,
            ClientProfile::Generic,
            &["r2".to_string(), "r1".to_string()],
            None,
            None,
            None,
            None,
        );
        let k_rules_ba = build_sub_cache_key(
            "tok1",
            SubFormat::Base64,
            ClientProfile::Generic,
            &["r1".to_string(), "r2".to_string()],
            None,
            None,
            None,
            None,
        );
        let k_override = build_sub_cache_key(
            "tok1",
            SubFormat::Base64,
            ClientProfile::Generic,
            &["r1".to_string(), "r2".to_string()],
            Some(SubFormat::Singbox),
            Some("tpl-1"),
            None,
            None,
        );
        let k_esquad = build_sub_cache_key(
            "tok1",
            SubFormat::Base64,
            ClientProfile::Generic,
            &["r1".to_string(), "r2".to_string()],
            Some(SubFormat::Singbox),
            Some("tpl-1"),
            Some("esq-1"),
            None,
        );
        let k_isp = build_sub_cache_key(
            "tok1",
            SubFormat::Base64,
            ClientProfile::Generic,
            &["r1".to_string(), "r2".to_string()],
            Some(SubFormat::Singbox),
            Some("tpl-1"),
            Some("esq-1"),
            Some("Tele2"),
        );

        assert!(k_none.starts_with("sub:tok1:"));
        assert!(k_rules_ab.starts_with("sub:tok1:"));
        assert_ne!(k_none, k_rules_ab);
        assert_eq!(k_rules_ab, k_rules_ba);
        assert_ne!(k_rules_ab, k_override);
        assert_ne!(k_override, k_esquad);
        assert_ne!(k_esquad, k_isp);
    }

    #[test]
    fn blocked_node_sorting_prioritizes_relay_and_via_hosts() {
        let mut list = vec![
            HostOverrideConfig {
                remark: Some("FinlandMaksimov (Direct)".to_string()),
                address: Some("144.31.169.222".to_string()),
                ..HostOverrideConfig::default()
            },
            HostOverrideConfig {
                remark: Some("FinlandMaksimov (via Finland)".to_string()),
                address: Some("13.143.132.68".to_string()),
                ..HostOverrideConfig::default()
            },
        ];
        sort_overrides_for_blocked_node(&mut list, "144.31.169.222", &["relay".to_string()]);
        assert_eq!(list[0].remark.as_deref(), Some("FinlandMaksimov (via Finland)"));
        assert_eq!(list[1].remark.as_deref(), Some("FinlandMaksimov (Direct)"));
    }

    #[test]
    fn hwid_validation_accepts_expected_and_rejects_malformed() {
        assert!(is_valid_hwid("a1b2c3d4-e5f6"));
        assert!(is_valid_hwid("DEVICE_HWID=2026.01"));
        assert!(!is_valid_hwid("short"));
        assert!(!is_valid_hwid(&"a".repeat(65)));
        assert!(!is_valid_hwid("bad hwid with spaces"));
        assert!(!is_valid_hwid("bad/path/../hwid"));
    }
}
