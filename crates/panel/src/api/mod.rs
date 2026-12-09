pub mod audit;
pub mod auth;
pub mod awg;
pub mod backup;
pub mod branding;
pub mod clients;
pub mod common;
pub mod config_transfer;
pub mod copilot;
pub mod dashboard;
pub mod hosts;
pub mod inbounds;
pub mod infra_billing;
pub mod install_assets;
pub mod logs;
pub mod mcp;
pub mod middleware;
pub mod monitoring;
pub mod network_tools;
pub mod node_api;
pub mod node_join;
pub mod nodes;
pub mod notifications;
pub mod openapi;
pub mod passkeys;
pub mod plans;
pub mod plugins;
pub mod probes;
pub mod public_config;
pub mod relays;
pub mod resellers;
pub mod revisions;
pub mod routing;
pub mod routing_profiles;
pub mod rules_cache;
pub mod sessions_explorer;
pub mod settings;
pub mod slipstream;
pub mod squads;
pub mod srh;
pub mod static_files;
pub mod sub;
pub mod sub_page;
pub mod templates;
pub mod tg_bot;
pub mod tg_oauth;
pub mod tma;
pub mod twofa;
pub mod users;
pub mod vpspay;
pub mod webhooks;
pub mod ws;

use crate::auth::crypto::ct_eq;
use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware as mw;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};

pub fn router(state: AppState) -> Router {
    let auth_router = auth::router().layer(mw::from_fn_with_state(
        state.clone(),
        middleware::auth_rate_limit,
    ));

    let v1 = Router::new()
        .nest("/auth", auth_router)
        .nest(
            "/auth/2fa",
            twofa::router().layer(mw::from_fn_with_state(
                state.clone(),
                middleware::auth_rate_limit,
            )),
        )
        .nest(
            "/auth/passkeys",
            passkeys::router().layer(mw::from_fn_with_state(
                state.clone(),
                middleware::auth_rate_limit,
            )),
        )
        .nest(
            "/auth/telegram",
            tg_oauth::router().layer(mw::from_fn_with_state(
                state.clone(),
                middleware::auth_rate_limit,
            )),
        )
        .nest("/users", users::router())
        .nest("/clients", clients::router())
        .nest("/nodes/self", node_api::router())
        .nest("/nodes", nodes::router().merge(revisions::router()))
        .nest("/inbounds", inbounds::router())
        .nest("/dashboard", dashboard::router())
        .nest("/resellers", resellers::router())
        .nest("/audit", audit::router())
        .nest("/settings", settings::router())
        .nest("/backup", backup::router())
        .nest("/monitoring", monitoring::router())
        .nest("/routing", routing::router())
        .nest("/plans", plans::router())
        .nest("/client", sub::router())
        .nest("/hosts", hosts::router())
        .nest("/templates", templates::router())
        .nest("/webhooks", webhooks::router())
        .nest("/notifications", notifications::router())
        .nest("/public-config", public_config::router())
        .nest("/branding", branding::router())
        .nest("/sessions", sessions_explorer::router())
        .nest("/squads", squads::router())
        .nest("/network", network_tools::router())
        .nest("/awg", awg::router())
        .nest("/plugins", plugins::router())
        .nest("/relays", relays::router())
        .nest("/probes", probes::router())
        .nest("/slipstream", slipstream::router())
        .nest("/routing-profiles", routing_profiles::router())
        .nest("/tma", tma::router())
        .nest("/copilot", copilot::router())
        .nest("/telegram", tg_bot::router())
        .nest("/logs", logs::router())
        .nest("/inspector", srh::router())
        .nest("/infra-billing", infra_billing::router())
        .nest("/cores", nodes::cores_router())
        .nest("/vpspay", vpspay::router())
        .nest("/srr", templates::srr_router());

    let mut app = Router::new()
        .route("/api/health", get(health))
        .route("/ws/worker", get(ws::upgrade))
        .route("/install.sh", get(install_assets::install_sh))
        .route("/install-node.sh", get(install_assets::install_node_sh))
        .route("/node-upgrade.sh", get(install_assets::node_upgrade_sh))
        .route("/node-tgweb.sh", get(install_assets::node_tgweb_sh))
        .route("/assets/rules/{filename}", get(rules_cache::get_rule_set))
        .route("/sub/{sub_token}", get(sub::get_subscription))
        .nest("/uploads/branding", branding::uploads_router())
        .nest("/api", openapi::router())
        .route("/api/mcp", axum::routing::post(mcp::handle_mcp))
        .nest("/api/v1/config-transfer", config_transfer::router(state.clone()))
        .nest("/api/v1", v1);

    if state.cfg.prometheus_enabled {
        app = app.route("/metrics", get(metrics));
    }

    app.fallback(static_files::static_handler)
        .layer(mw::from_fn_with_state(
            state.clone(),
            middleware::metrics_middleware,
        ))
        .layer(mw::from_fn_with_state(
            state.clone(),
            middleware::csrf_origin_check,
        ))
        .layer(mw::from_fn_with_state(
            state.clone(),
            middleware::global_rate_limit,
        ))
        .layer(DefaultBodyLimit::max(state.cfg.body_limit_bytes))
        .layer(CompressionLayer::new())
        .layer(cors_layer(&state.cfg.cors_origins))
        .layer(mw::from_fn_with_state(
            state.clone(),
            middleware::security_headers,
        ))
        .with_state(state)
}

fn cors_layer(origins: &[String]) -> CorsLayer {
    let parsed: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(parsed))
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::PATCH,
            Method::POST,
            Method::DELETE,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            header::HeaderName::from_static("x-api-key"),
        ])
}

async fn health(State(st): State<AppState>) -> Response {
    match sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&st.db)
        .await
    {
        Ok(_) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "timestamp": crate::db::ts::format_iso(&crate::db::now()),
                "version": mypanel_proto::FULL_VERSION,
                "gitSha": mypanel_proto::BUILD_GIT_SHA,
                "buildTime": mypanel_proto::BUILD_TIME
            })),
        )
            .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "health check: database unreachable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "error" })),
            )
                .into_response()
        }
    }
}

/// Fail-closed `/metrics` endpoint — returns 403 when `METRICS_TOKEN` is unset or empty.
async fn metrics(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(tok) = st.cfg.metrics_token.as_deref().filter(|t| !t.is_empty()) else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Metrics endpoint disabled: METRICS_TOKEN is not configured" })),
        )
            .into_response();
    };
    let given = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !ct_eq(given, tok) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    }
    let snap = load_metrics_snapshot(&st).await;
    let body = st
        .metrics
        .render(st.started_at.elapsed().as_secs_f64(), Some(&snap));
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn load_metrics_snapshot(st: &AppState) -> crate::metrics::MetricsDbSnapshot {
    use sqlx::Row;

    let mut snap = crate::metrics::MetricsDbSnapshot {
        active_connections: i64::try_from(st.hub.get_sessions(None).len()).unwrap_or(0),
        ..Default::default()
    };

    if let Ok(row) = sqlx::query(
        r#"SELECT COUNT(*)::bigint AS total,
                  COUNT(*) FILTER (WHERE banned = false AND "restrictionReason" IS NULL AND ("expireAt" IS NULL OR "expireAt" > $1))::bigint AS active,
                  COALESCE(SUM("uploadTraffic"), 0)::bigint AS up,
                  COALESCE(SUM("downloadTraffic"), 0)::bigint AS down
           FROM "Client""#,
    )
    .bind(crate::db::now())
    .fetch_one(&st.db)
    .await
    {
        snap.clients_total = row.try_get("total").unwrap_or(0);
        snap.subscriptions_active = row.try_get("active").unwrap_or(0);
        snap.traffic_upload_bytes = row.try_get("up").unwrap_or(0);
        snap.traffic_download_bytes = row.try_get("down").unwrap_or(0);
    }

    if let Ok(rev) = sqlx::query_scalar::<_, f64>(
        r#"SELECT COALESCE(SUM(p.price), 0)::double precision
           FROM "Client" c
           JOIN "Plan" p ON p.id = c."planId"
           WHERE c.banned = false"#,
    )
    .fetch_one(&st.db)
    .await
    {
        snap.revenue_total = rev;
    }

    if let Ok(n_rows) = sqlx::query(r#"SELECT id, name, country FROM "Node" WHERE active = true"#)
        .fetch_all(&st.db)
        .await
    {
        for nr in n_rows {
            let nid: String = nr.try_get("id").unwrap_or_default();
            let nname: String = nr.try_get("name").unwrap_or_default();
            let country: String = nr
                .try_get::<Option<String>, _>("country")
                .ok()
                .flatten()
                .unwrap_or_default();
            snap.node_info.push((nid, nname, country));
        }
    }

    if let Ok(m_rows) = sqlx::query(
        r#"SELECT DISTINCT ON ("nodeId") "nodeId", "downloadBps", "uploadBps"
           FROM "NodeMetric"
           ORDER BY "nodeId", "recordedAt" DESC"#,
    )
    .fetch_all(&st.db)
    .await
    {
        for mr in m_rows {
            let nid: String = mr.try_get("nodeId").unwrap_or_default();
            let rx: f64 = mr
                .try_get::<Option<f64>, _>("downloadBps")
                .ok()
                .flatten()
                .unwrap_or(0.0);
            let tx: f64 = mr
                .try_get::<Option<f64>, _>("uploadBps")
                .ok()
                .flatten()
                .unwrap_or(0.0);
            snap.node_net_bps.push((nid, rx, tx));
        }
    }

    snap
}
