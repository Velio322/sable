use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};
use tokio::fs;

const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_SRS_BYTES: usize = 20 * 1024 * 1024;
const MAX_SRS_CACHE_DIR_BYTES: u64 = 128 * 1024 * 1024;

async fn enforce_srs_cache_cap(dir: &std::path::Path) {
    let Ok(mut rd) = fs::read_dir(dir).await else {
        return;
    };
    let mut entries: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    let mut total: u64 = 0;
    while let Ok(Some(entry)) = rd.next_entry().await {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("srs") {
            continue;
        }
        if let Ok(meta) = entry.metadata().await {
            let len = meta.len();
            let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            total = total.saturating_add(len);
            entries.push((path, len, modified));
        }
    }
    if total <= MAX_SRS_CACHE_DIR_BYTES {
        return;
    }
    entries.sort_by_key(|(_, _, mtime)| *mtime);
    for (path, len, _) in entries {
        if total <= MAX_SRS_CACHE_DIR_BYTES {
            break;
        }
        if fs::remove_file(&path).await.is_ok() {
            total = total.saturating_sub(len);
        }
    }
}

/// Validates an `.srs` filename and resolves its upstream GitHub raw URL.
pub fn resolve_upstream_srs_url(filename: &str) -> Option<String> {
    let name = filename.trim();
    if !name.ends_with(".srs")
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
    {
        return None;
    }
    let stem = name.strip_suffix(".srs")?;
    let (prefix, suffix) = stem.split_once('-')?;
    if suffix.is_empty()
        || suffix.len() > 64
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    match prefix {
        "geosite" => Some(format!(
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{name}"
        )),
        "geoip" => Some(format!(
            "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{name}"
        )),
        _ => None,
    }
}

fn srs_response(bytes: Vec<u8>, cache_status: &'static str) -> Response {
    let mut res = (StatusCode::OK, Body::from(bytes)).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    res.headers_mut().insert(
        header::HeaderName::from_static("x-rules-cache"),
        HeaderValue::from_static(cache_status),
    );
    res
}

pub async fn get_rule_set(
    State(state): State<AppState>,
    Path(filename): Path<String>,
) -> AppResult<Response> {
    let upstream_url = resolve_upstream_srs_url(&filename)
        .ok_or_else(|| AppError::bad_request("Invalid rule-set filename"))?;

    let dir = PathBuf::from(&state.cfg.data_dir).join("rules-cache");
    let path = dir.join(&filename);

    let stale_bytes = if let Ok(meta) = fs::metadata(&path).await {
        let fresh = meta
            .modified()
            .ok()
            .and_then(|m| SystemTime::now().duration_since(m).ok())
            .is_some_and(|age| age < CACHE_TTL);
        match fs::read(&path).await {
            Ok(bytes) if !bytes.is_empty() && fresh => {
                return Ok(srs_response(bytes, "HIT"));
            }
            Ok(bytes) if !bytes.is_empty() => Some(bytes),
            _ => None,
        }
    } else {
        None
    };

    match state
        .http_client
        .get(&upstream_url)
        .timeout(Duration::from_secs(20))
        .send()
        .await
    {
        Ok(mut resp) if resp.status().is_success() => {
            if resp.content_length().is_some_and(|len| len > MAX_SRS_BYTES as u64) {
                if let Some(stale) = stale_bytes {
                    return Ok(srs_response(stale, "STALE"));
                }
                return Err(AppError::service_unavailable("Upstream rule-set payload invalid"));
            }
            let mut bytes = Vec::new();
            let mut exceeded = false;
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| AppError::service_unavailable(format!("Failed reading rule-set: {e}")))?
            {
                if bytes.len().saturating_add(chunk.len()) > MAX_SRS_BYTES {
                    exceeded = true;
                    break;
                }
                bytes.extend_from_slice(&chunk);
            }
            if exceeded || bytes.is_empty() {
                if let Some(stale) = stale_bytes {
                    return Ok(srs_response(stale, "STALE"));
                }
                return Err(AppError::service_unavailable("Upstream rule-set payload invalid"));
            }
            if fs::create_dir_all(&dir).await.is_ok() {
                let tmp = dir.join(format!(".{filename}.{}.tmp", std::process::id()));
                if fs::write(&tmp, &bytes).await.is_ok() {
                    let _ = fs::rename(&tmp, &path).await;
                    enforce_srs_cache_cap(&dir).await;
                }
            }
            Ok(srs_response(bytes, "MISS"))
        }
        Ok(resp) => {
            if let Some(stale) = stale_bytes {
                tracing::warn!(url = %upstream_url, status = %resp.status(), "Serving stale cached SRS rule-set");
                return Ok(srs_response(stale, "STALE"));
            }
            Err(AppError::service_unavailable(format!(
                "Upstream returned {} for {filename}",
                resp.status()
            )))
        }
        Err(err) => {
            if let Some(stale) = stale_bytes {
                tracing::warn!(url = %upstream_url, error = %err, "Serving stale cached SRS rule-set");
                return Ok(srs_response(stale, "STALE"));
            }
            Err(AppError::service_unavailable(format!(
                "Failed fetching upstream rule-set: {err}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_valid_srs_and_rejects_traversal() {
        assert_eq!(
            resolve_upstream_srs_url("geosite-category-ru.srs").as_deref(),
            Some("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs")
        );
        assert_eq!(
            resolve_upstream_srs_url("geoip-ru.srs").as_deref(),
            Some("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs")
        );
        for bad in [
            "../etc/passwd",
            "geosite-../../x.srs",
            "geosite-ru.txt",
            "other-ru.srs",
            "geosite-RU.srs",
            "geosite-.srs",
        ] {
            assert!(resolve_upstream_srs_url(bad).is_none(), "{bad}");
        }
    }
}
