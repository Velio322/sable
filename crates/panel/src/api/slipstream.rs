use crate::api::common::{ok, valid_id, AppJson};
use crate::auth::crypto::{open_if_encrypted, seal_if_key};
use crate::auth::extract::AuthUser;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

const SLIPSTREAM_AAD: &str = "slipstream:key";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_tunnels).post(create_tunnel))
        .route("/{id}", axum::routing::delete(delete_tunnel))
        .route("/{id}/deploy-guide", get(get_deploy_guide))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateTunnelReq {
    node_id: String,
    name: String,
    domain: String,
    listen_port: Option<i32>,
    target_addr: Option<String>,
    resolvers: Option<Vec<String>>,
}

async fn list_tunnels(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let rows = sqlx::query(
        r#"SELECT s.id, s."nodeId", n.name AS node_name, n.host AS node_host,
                  s.name, s.domain, s."listenPort", s."targetAddr", s.resolvers,
                  s.enabled, s."createdAt"
           FROM "SlipstreamTunnel" s
           JOIN "Node" n ON n.id = s."nodeId"
           ORDER BY s."createdAt" DESC"#,
    )
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let created: chrono::NaiveDateTime = r.try_get("createdAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "nodeId": r.try_get::<String, _>("nodeId")?,
            "nodeName": r.try_get::<String, _>("node_name")?,
            "nodeHost": r.try_get::<String, _>("node_host")?,
            "name": r.try_get::<String, _>("name")?,
            "domain": r.try_get::<String, _>("domain")?,
            "listenPort": r.try_get::<i32, _>("listenPort")?,
            "targetAddr": r.try_get::<String, _>("targetAddr")?,
            "resolvers": r.try_get::<Vec<String>, _>("resolvers")?,
            "enabled": r.try_get::<bool, _>("enabled")?,
            "createdAt": crate::db::ts::format_iso(&created),
        }));
    }
    Ok(Json(out))
}

async fn create_tunnel(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<CreateTunnelReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&body.node_id)?;
    let name = body.name.trim().to_string();
    let domain = body.domain.trim().trim_end_matches('.').to_string();
    if name.is_empty() || domain.is_empty() || !domain.contains('.') {
        return Err(AppError::validation(
            "domain",
            "Tunnel name and delegated DNS subdomain (e.g. t.example.com) are required",
        ));
    }

    let _exists = sqlx::query_scalar::<_, String>(r#"SELECT id FROM "Node" WHERE id = $1"#)
        .bind(&body.node_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::not_found("Node not found"))?;

    let cert = rcgen::generate_simple_self_signed(vec![domain.clone()])
        .map_err(|e| AppError::internal(format!("Failed to generate Slipstream TLS cert: {e}")))?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let sealed_key = seal_if_key(state.encryption_key(), &key_pem, SLIPSTREAM_AAD)?;

    let listen_port = body.listen_port.unwrap_or(53).clamp(1, 65535);
    let target_addr = body
        .target_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1:1080")
        .to_string();
    let resolvers = body
        .resolvers
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["1.1.1.1".to_string(), "8.8.8.8".to_string(), "9.9.9.9".to_string()]);

    let id = crate::db::new_id();
    let now = crate::db::now();
    sqlx::query(
        r#"INSERT INTO "SlipstreamTunnel"
           (id, "nodeId", name, domain, "listenPort", "targetAddr", resolvers, "certPem", "keyPem", enabled, "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true, $10, $10)"#,
    )
    .bind(&id)
    .bind(&body.node_id)
    .bind(&name)
    .bind(&domain)
    .bind(listen_port)
    .bind(&target_addr)
    .bind(&resolvers)
    .bind(&cert_pem)
    .bind(&sealed_key)
    .bind(now)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "id": id,
        "nodeId": body.node_id,
        "name": name,
        "domain": domain,
        "listenPort": listen_port,
        "targetAddr": target_addr,
        "resolvers": resolvers,
    })))
}

async fn delete_tunnel(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let res = sqlx::query(r#"DELETE FROM "SlipstreamTunnel" WHERE id = $1"#)
        .bind(&id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("Slipstream tunnel not found"));
    }
    Ok(ok())
}

async fn get_deploy_guide(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let r = sqlx::query(
        r#"SELECT s.name, s.domain, s."listenPort", s."targetAddr", s.resolvers, s."certPem", s."keyPem",
                  n.host AS node_host
           FROM "SlipstreamTunnel" s
           JOIN "Node" n ON n.id = s."nodeId"
           WHERE s.id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Slipstream tunnel not found"))?;

    let domain: String = r.try_get("domain")?;
    let listen_port: i32 = r.try_get("listenPort")?;
    let target_addr: String = r.try_get("targetAddr")?;
    let resolvers: Vec<String> = r.try_get("resolvers")?;
    let node_host: String = r.try_get("node_host")?;
    let cert_pem: String = r.try_get::<Option<String>, _>("certPem")?.unwrap_or_default();
    let sealed_key: String = r.try_get::<Option<String>, _>("keyPem")?.unwrap_or_default();
    let key_pem = if sealed_key.is_empty() {
        String::new()
    } else {
        open_if_encrypted(state.encryption_key(), &sealed_key, SLIPSTREAM_AAD)?
    };

    let ns_host = format!("ns.{domain}");
    let resolver_flags = resolvers
        .iter()
        .map(|rs| format!("--resolver {rs}:53"))
        .collect::<Vec<_>>()
        .join(" ");

    let server_script = format!(
        "mkdir -p /etc/slipstream && cat <<'EOF' > /etc/slipstream/cert.pem\n{cert_pem}EOF\n\
         cat <<'EOF' > /etc/slipstream/key.pem\n{key_pem}EOF\nchmod 600 /etc/slipstream/key.pem\n\
         cat <<'EOF' > /etc/systemd/system/slipstream-server.service\n\
         [Unit]\nDescription=Slipstream QUIC-over-DNS Server\nAfter=network-online.target\n\n\
         [Service]\nExecStart=/usr/local/bin/slipstream-server --dns-listen-port {listen_port} --domain {domain} --target-address {target_addr} --cert /etc/slipstream/cert.pem --key /etc/slipstream/key.pem\n\
         Restart=always\nRestartSec=3\n\n\
         [Install]\nWantedBy=multi-user.target\nEOF\n\
         systemctl daemon-reload && systemctl enable --now slipstream-server"
    );

    let client_cmd = format!(
        "slipstream-client --tcp-listen-port 5201 --domain {domain} {resolver_flags}"
    );

    Ok(Json(json!({
        "domain": domain,
        "dnsRecords": [
            { "type": "A", "name": ns_host, "value": node_host },
            { "type": "NS", "name": domain, "value": ns_host }
        ],
        "serverScript": server_script,
        "clientCommand": client_cmd,
    })))
}
