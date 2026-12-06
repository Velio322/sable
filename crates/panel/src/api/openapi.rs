use crate::state::AppState;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Map, Value};
use utoipa::openapi::OpenApi;
use utoipa_scalar::{Scalar, Servable};

fn op(
    tag: &str,
    summary: &str,
    secured: bool,
    params: Vec<Value>,
    has_body: bool,
    created: bool,
) -> Value {
    let mut obj = Map::new();
    obj.insert("tags".into(), json!([tag]));
    obj.insert("summary".into(), json!(summary));
    if !params.is_empty() {
        obj.insert("parameters".into(), Value::Array(params));
    }
    if has_body {
        obj.insert(
            "requestBody".into(),
            json!({
                "required": true,
                "content": {
                    "application/json": {
                        "schema": { "type": "object" }
                    }
                }
            }),
        );
    }
    let ok_code = if created { "201" } else { "200" };
    let mut responses = Map::new();
    responses.insert(
        ok_code.into(),
        json!({ "description": if created { "Created" } else { "OK" } }),
    );
    responses.insert("400".into(), json!({ "description": "Bad Request" }));
    if secured {
        responses.insert("401".into(), json!({ "description": "Unauthorized" }));
        responses.insert("403".into(), json!({ "description": "Forbidden" }));
    }
    responses.insert("404".into(), json!({ "description": "Not Found" }));
    obj.insert("responses".into(), Value::Object(responses));
    if secured {
        obj.insert(
            "security".into(),
            json!([
                { "BearerAuth": [] },
                { "ApiKeyAuth": [] }
            ]),
        );
    } else {
        obj.insert("security".into(), json!([]));
    }
    Value::Object(obj)
}

fn path_param(name: &str, desc: &str) -> Value {
    json!({
        "name": name,
        "in": "path",
        "required": true,
        "description": desc,
        "schema": { "type": "string" }
    })
}

fn query_param(name: &str, desc: &str) -> Value {
    json!({
        "name": name,
        "in": "query",
        "required": false,
        "description": desc,
        "schema": { "type": "string" }
    })
}

/// Builds the full OpenAPI 3.1 specification for Sable control plane API.
pub fn build_openapi() -> OpenApi {
    let mut paths = Map::new();
    let mut add = |route: &str, entries: Vec<(&str, Value)>| {
        let mut item = Map::new();
        for (method, v) in entries {
            item.insert(method.to_string(), v);
        }
        paths.insert(route.to_string(), Value::Object(item));
    };

    add("/api/health", vec![("get", op("Monitoring", "Panel health and version status", false, vec![], false, false))]);
    add("/metrics", vec![("get", op("Monitoring", "Prometheus metrics scrape endpoint (requires METRICS_TOKEN)", true, vec![], false, false))]);
    add("/api/v1/public-config", vec![("get", op("Settings", "Public panel branding and login options", false, vec![], false, false))]);
    add("/api/v1/auth/login", vec![("post", op("Auth", "Authenticate with username and password", false, vec![], true, false))]);
    add("/api/v1/auth/login/2fa", vec![("post", op("Auth", "Complete login with 2FA TOTP challenge", false, vec![], true, false))]);
    add("/api/v1/auth/me", vec![("get", op("Auth", "Get authenticated user profile and renew session", true, vec![], false, false))]);
    add("/api/v1/auth/logout", vec![("post", op("Auth", "Revoke current user session", true, vec![], false, false))]);
    add("/api/v1/auth/telegram/login", vec![("post", op("Auth", "Sign in with Telegram Login Widget", false, vec![], true, false))]);
    add("/api/v1/auth/telegram/link", vec![("post", op("Auth", "Link Telegram account to current panel user", true, vec![], true, false))]);
    add("/api/v1/auth/telegram/unlink", vec![("post", op("Auth", "Unlink Telegram account from current panel user", true, vec![], false, false))]);
    add(
        "/api/v1/clients",
        vec![
            (
                "get",
                op(
                    "Clients",
                    "List clients with search, filter, sort, and pagination",
                    true,
                    vec![
                        query_param("search", "Search by username, email, or UUID"),
                        query_param("page", "Page number (1-based)"),
                        query_param("limit", "Page size (1..100)"),
                        query_param("sort", "Sort field: createdAt, username, usedTraffic, expireAt, lastActiveAt"),
                        query_param("order", "Sort order: asc or desc"),
                        query_param("banned", "Filter banned clients (true/false)"),
                        query_param("statusFilter", "Smart filter: expired, expiring, over_quota, on_hold"),
                        query_param("planId", "Filter by assigned plan ID"),
                        query_param("protocol", "Filter by enabled protocol"),
                        query_param("nodeId", "Filter by node scope"),
                    ],
                    false,
                    false,
                ),
            ),
            ("post", op("Clients", "Create a new proxy client", true, vec![], true, true)),
        ],
    );
    add("/api/v1/clients/bulk", vec![("post", op("Clients", "Execute bulk actions (ban, unban, reset_traffic, extend, add_traffic, reset_hwid, assign_plan, assign_nodes, delete)", true, vec![], true, false))]);
    add(
        "/api/v1/clients/{id}",
        vec![
            ("get", op("Clients", "Get client details by ID", true, vec![path_param("id", "Client ID")], false, false)),
            ("put", op("Clients", "Update client settings and bindings", true, vec![path_param("id", "Client ID")], true, false)),
            ("delete", op("Clients", "Delete client and revoke access", true, vec![path_param("id", "Client ID")], false, false)),
        ],
    );
    add("/api/v1/clients/{id}/reset-traffic", vec![("post", op("Clients", "Reset client traffic counters to zero", true, vec![path_param("id", "Client ID")], false, false))]);
    add("/api/v1/clients/{id}/toggle-ban", vec![("post", op("Clients", "Toggle client banned status", true, vec![path_param("id", "Client ID")], false, false))]);
    add(
        "/api/v1/clients/{id}/devices",
        vec![
            ("get", op("Clients", "List client HWID devices", true, vec![path_param("id", "Client ID")], false, false)),
            ("delete", op("Clients", "Reset all HWID devices for client", true, vec![path_param("id", "Client ID")], false, false)),
        ],
    );
    add("/api/v1/clients/{id}/links", vec![("get", op("Clients", "Generate client share links and native configs", true, vec![path_param("id", "Client ID")], false, false))]);
    add("/api/v1/clients/{id}/subscription-diagnostics", vec![("get", op("Clients", "Inspect inbound inclusion and app compatibility matrix", true, vec![path_param("id", "Client ID")], false, false))]);
    add(
        "/sub/{sub_token}",
        vec![(
            "get",
            op(
                "Subscriptions",
                "Fetch rendered subscription or browser landing page",
                false,
                vec![
                    path_param("sub_token", "Client subscription token"),
                    query_param("flag", "Optional format override: base64, clash, singbox, json, original, happ"),
                ],
                false,
                false,
            ),
        )],
    );
    add("/api/v1/client/{sub_token}/info", vec![("get", op("Subscriptions", "Fetch subscription quota and status JSON", false, vec![path_param("sub_token", "Client subscription token")], false, false))]);
    add("/api/v1/client/{sub_token}/regenerate", vec![("post", op("Subscriptions", "Rotate client subscription token", true, vec![path_param("sub_token", "Existing subscription token")], false, false))]);
    add(
        "/api/v1/nodes",
        vec![
            ("get", op("Nodes", "List all proxy nodes with latest telemetry", true, vec![], false, false)),
            ("post", op("Nodes", "Register a new proxy node", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/nodes/{id}",
        vec![
            ("get", op("Nodes", "Get node details", true, vec![path_param("id", "Node ID")], false, false)),
            ("put", op("Nodes", "Update node configuration", true, vec![path_param("id", "Node ID")], true, false)),
            ("delete", op("Nodes", "Delete node", true, vec![path_param("id", "Node ID")], false, false)),
        ],
    );
    add("/api/v1/nodes/{id}/check", vec![("post", op("Nodes", "Trigger live node health check", true, vec![path_param("id", "Node ID")], false, false))]);
    add("/api/v1/nodes/{id}/push-config", vec![("post", op("Nodes", "Push rendered core configurations to node", true, vec![path_param("id", "Node ID")], false, false))]);
    add("/api/v1/nodes/{id}/restart", vec![("post", op("Nodes", "Restart proxy cores on node", true, vec![path_param("id", "Node ID")], false, false))]);
    add(
        "/api/v1/inbounds",
        vec![
            ("get", op("Inbounds", "List configured protocol inbounds", true, vec![], false, false)),
            ("post", op("Inbounds", "Create inbound listener", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/inbounds/{id}",
        vec![
            ("put", op("Inbounds", "Update inbound listener", true, vec![path_param("id", "Inbound ID")], true, false)),
            ("delete", op("Inbounds", "Delete inbound listener", true, vec![path_param("id", "Inbound ID")], false, false)),
        ],
    );
    add("/api/v1/inbounds/probe-sni", vec![("post", op("Inbounds", "Probe Reality SNI target TLS 1.3 and ALPN support", true, vec![], true, false))]);
    add("/api/v1/inbounds/scan-sni", vec![("post", op("Inbounds", "Batch-scan candidate Reality SNI domains and rank by latency", true, vec![], true, false))]);
    add(
        "/api/v1/network/cascades",
        vec![
            ("get", op("Nodes", "List Bridge -> Exit cascade links", true, vec![], false, false)),
            ("post", op("Nodes", "Create Bridge -> Exit cascade tunnel link", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/network/warp/{node_id}",
        vec![
            ("get", op("Nodes", "Get node Cloudflare WARP outbound config", true, vec![path_param("node_id", "Node ID")], false, false)),
            ("post", op("Nodes", "Configure and push Cloudflare WARP outbound on node", true, vec![path_param("node_id", "Node ID")], true, false)),
        ],
    );
    add(
        "/api/v1/network/acme",
        vec![
            ("get", op("Nodes", "List Auto-ACME TLS certificates across nodes", true, vec![], false, false)),
            ("post", op("Nodes", "Register Auto-ACME TLS domain certificate", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/awg/interfaces",
        vec![
            ("get", op("Nodes", "List AmneziaWG 1.5 server interfaces", true, vec![], false, false)),
            ("post", op("Nodes", "Create AmneziaWG 1.5 server interface with obfuscation params", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/awg/interfaces/{id}/peers",
        vec![
            ("get", op("Nodes", "List AmneziaWG peers on interface", true, vec![path_param("id", "Interface ID")], false, false)),
            ("post", op("Nodes", "Provision a new AmneziaWG peer and allocate IP", true, vec![path_param("id", "Interface ID")], true, true)),
        ],
    );
    add("/api/v1/nodes/{id}/diagnose", vec![("post", op("Nodes", "Run Integrated Node Doctor diagnostics and return health score", true, vec![path_param("id", "Node ID")], false, false))]);
    add(
        "/api/v1/plugins",
        vec![
            ("get", op("Nodes", "List Node Config Plugins", true, vec![], false, false)),
            ("post", op("Nodes", "Create Node Config Plugin", true, vec![], true, true)),
        ],
    );
    add("/api/v1/telegram/set-webhook", vec![("post", op("Settings", "Register Telegram Interactive Bot webhook", true, vec![], true, false))]);
    add("/api/mcp", vec![("post", op("Settings", "Model Context Protocol (MCP) JSON-RPC 2.0 endpoint", true, vec![], true, false))]);
    add(
        "/api/v1/hosts",
        vec![
            ("get", op("Hosts", "List subscription host overrides", true, vec![], false, false)),
            ("post", op("Hosts", "Create subscription host override", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/routing",
        vec![
            ("get", op("Routing", "List node and global routing rules", true, vec![], false, false)),
            ("post", op("Routing", "Create routing rule", true, vec![], true, true)),
        ],
    );
    add("/api/v1/monitoring/host", vec![("get", op("Monitoring", "Get panel host CPU, RAM, disk, and network vitals", true, vec![], false, false))]);
    add("/api/v1/monitoring/nodes/{id}", vec![("get", op("Monitoring", "Get live telemetry for a specific node", true, vec![path_param("id", "Node ID")], false, false))]);
    add(
        "/api/v1/monitoring/nodes/{id}/history",
        vec![(
            "get",
            op(
                "Monitoring",
                "Get historical telemetry points (1h, 6h, 24h, 7d) for a node",
                true,
                vec![
                    path_param("id", "Node ID"),
                    query_param("range", "Time window: 1h, 6h, 24h, 7d"),
                ],
                false,
                false,
            ),
        )],
    );
    add(
        "/api/v1/plans",
        vec![
            ("get", op("Plans", "List client and reseller plans", true, vec![], false, false)),
            ("post", op("Plans", "Create plan", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/squads/internal",
        vec![
            ("get", op("Clients", "List internal inbound squads", true, vec![], false, false)),
            ("post", op("Clients", "Create internal squad", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/squads/internal/{id}",
        vec![
            ("put", op("Clients", "Update internal squad", true, vec![path_param("id", "Squad ID")], true, false)),
            ("delete", op("Clients", "Delete internal squad", true, vec![path_param("id", "Squad ID")], false, false)),
        ],
    );
    add(
        "/api/v1/squads/internal/{id}/clients",
        vec![("post", op("Clients", "Assign or remove clients in an internal squad", true, vec![path_param("id", "Squad ID")], true, false))],
    );
    add(
        "/api/v1/squads/external",
        vec![
            ("get", op("Subscriptions", "List external subscription squads", true, vec![], false, false)),
            ("post", op("Subscriptions", "Create external squad", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/squads/external/{id}",
        vec![
            ("put", op("Subscriptions", "Update external squad", true, vec![path_param("id", "Squad ID")], true, false)),
            ("delete", op("Subscriptions", "Delete external squad", true, vec![path_param("id", "Squad ID")], false, false)),
        ],
    );
    add(
        "/api/v1/sessions",
        vec![("get", op("Monitoring", "List active Xray & Sing-box sessions across nodes", true, vec![query_param("nodeId", "Optional node ID")], false, false))],
    );
    add(
        "/api/v1/sessions/drop",
        vec![("post", op("Monitoring", "Terminate active Xray or Sing-box client session", true, vec![], true, false))],
    );
    add(
        "/api/v1/resellers",
        vec![
            ("get", op("Resellers", "List resellers", true, vec![], false, false)),
            ("post", op("Resellers", "Create reseller", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/webhooks",
        vec![
            ("get", op("Webhooks", "List configured webhooks", true, vec![], false, false)),
            ("post", op("Webhooks", "Create HMAC-SHA256 webhook", true, vec![], true, true)),
        ],
    );
    add(
        "/api/v1/settings",
        vec![
            ("get", op("Settings", "Read system settings (secrets masked)", true, vec![], false, false)),
            ("put", op("Settings", "Batch update system settings", true, vec![], true, false)),
        ],
    );
    add("/api/v1/settings/telegram/test", vec![("post", op("Settings", "Send test notification via configured Telegram bot", true, vec![], false, false))]);
    add(
        "/api/v1/backup",
        vec![
            ("get", op("Backup", "List backup logs", true, vec![], false, false)),
            ("post", op("Backup", "Trigger database backup", true, vec![], true, false)),
        ],
    );
    add(
        "/api/v1/users",
        vec![
            ("get", op("Users", "List panel admin and reseller accounts", true, vec![], false, false)),
            ("post", op("Users", "Create panel user account", true, vec![], true, true)),
        ],
    );

    let spec = json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Sable API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Control plane HTTP API for Sable (clients, nodes, inbounds, subscriptions, routing, monitoring, webhooks, and administration)."
        },
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT"
                },
                "ApiKeyAuth": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "x-api-key"
                }
            }
        },
        "tags": [
            { "name": "Auth", "description": "Panel authentication, 2FA, Passkeys, and Telegram OAuth" },
            { "name": "Clients", "description": "Proxy clients, quotas, devices, bulk actions, and exports" },
            { "name": "Subscriptions", "description": "Public client subscription endpoints and templates" },
            { "name": "Nodes", "description": "Proxy nodes, telemetry, certificates, and agent updates" },
            { "name": "Inbounds", "description": "Inbound listeners, protocol presets, and SNI probing" },
            { "name": "Hosts", "description": "Subscription host overrides and CDN/Fragment rules" },
            { "name": "Routing", "description": "Global and node-scoped routing rules" },
            { "name": "Monitoring", "description": "Panel host vitals, live streams, and historical metrics" },
            { "name": "Plans", "description": "Client and reseller subscription plans" },
            { "name": "Resellers", "description": "Tenant quotas and reseller stats" },
            { "name": "Webhooks", "description": "HMAC-SHA256 signed event webhooks" },
            { "name": "Settings", "description": "System settings, Telegram alerts, and branding" },
            { "name": "Backup", "description": "Database backups and config transfer" },
            { "name": "Users", "description": "Panel administrators, RBAC, and API keys" }
        ],
        "paths": Value::Object(paths)
    });
    serde_json::from_value(spec).expect("valid OpenAPI 3.1 JSON specification")
}

async fn openapi_json() -> Json<OpenApi> {
    Json(build_openapi())
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/openapi.json", get(openapi_json))
        .merge(Scalar::with_url("/docs", build_openapi()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_spec_contains_documented_routes() {
        let doc = build_openapi();
        assert!(
            doc.paths.paths.len() >= 30,
            "expected >= 30 OpenAPI paths, got {}",
            doc.paths.paths.len()
        );
        assert!(doc.paths.paths.contains_key("/api/v1/clients"));
        assert!(doc.paths.paths.contains_key("/api/v1/monitoring/nodes/{id}/history"));
        assert!(doc.paths.paths.contains_key("/api/v1/settings/telegram/test"));
    }
}
