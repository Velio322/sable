use crate::error::{AppError, AppResult};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub const DEFAULT_BASE_URL: &str = "https://apibot.vpspay.net";

type HmacSha256 = Hmac<Sha256>;

/// Validates a VPSPay server identifier (`1..=64` ASCII alphanumeric / `-` / `_` / `.`, no path traversal).
pub fn validate_server_id(id: &str) -> AppResult<&str> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::validation(
            "serverId",
            "serverId must be 1 to 64 ASCII alphanumeric, '-', '_', or '.' characters",
        ));
    }
    Ok(trimmed)
}

/// Validates a VPSPay personal API token (`16..=512` chars, no whitespace/control chars).
pub fn validate_api_token(raw: &str) -> AppResult<String> {
    let s = raw.trim();
    if s.len() < 16
        || s.len() > 512
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AppError::validation(
            "token",
            "API token must be 16 to 512 characters without whitespace",
        ));
    }
    Ok(s.to_string())
}

/// Masks a token to a non-secret display prefix (`first 6 + "..." + last 4`).
pub fn mask_key_prefix(token: &str) -> String {
    let chars: Vec<char> = token.trim().chars().collect();
    if chars.len() <= 10 {
        let head: String = chars.iter().take(4).collect();
        return format!("{head}...");
    }
    let head: String = chars.iter().take(6).collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}...{tail}")
}

/// Signs a VPSPay Personal API v1 request per OpenAPI specification:
/// canonical = METHOD + "\n" + RAW_PATH_WITH_QUERY + "\n" + timestamp + "\n" + nonce + "\n" + sha256_hex(raw_body)
/// key = SHA256(token) (raw 32-byte digest)
/// signature = hex(HMAC-SHA256(key, canonical))
pub fn sign_request(
    token: &str,
    method: &str,
    path_with_query: &str,
    timestamp: &str,
    nonce: &str,
    raw_body_bytes: &[u8],
) -> String {
    let body_hash = hex::encode(Sha256::digest(raw_body_bytes));
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path_with_query,
        timestamp,
        nonce,
        body_hash
    );
    let key_bytes = Sha256::digest(token.as_bytes());
    let mut mac = HmacSha256::new_from_slice(&key_bytes)
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(canonical.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn decode_bytes_flex(s: &str, prefer_hex: bool) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("Empty encoded field".into());
    }
    if prefer_hex && trimmed.len() % 2 == 0 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Ok(b) = hex::decode(trimmed) {
            return Ok(b);
        }
    }
    STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .or_else(|_| {
            if trimmed.len() % 2 == 0 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                hex::decode(trimmed)
            } else {
                Err(hex::FromHexError::InvalidStringLength)
            }
        })
        .map_err(|_| "Unsupported binary encoding in password envelope".into())
}

fn find_envelope_object(value: &Value) -> Option<&serde_json::Map<String, Value>> {
    if let Some(obj) = value.as_object() {
        let has_nonce = obj.contains_key("nonce") || obj.contains_key("iv");
        let has_ct = obj.contains_key("ciphertext")
            || obj.contains_key("cipherText")
            || obj.contains_key("ct");
        let has_mac = obj.contains_key("mac")
            || obj.contains_key("hmac")
            || obj.contains_key("tag")
            || obj.contains_key("signature");
        if has_nonce && has_ct && has_mac {
            return Some(obj);
        }
        for key in [
            "password_envelope",
            "passwordEnvelope",
            "encrypted_password",
            "encryptedPassword",
            "password",
            "connection",
            "data",
        ] {
            if let Some(sub) = obj.get(key) {
                if let Some(found) = find_envelope_object(sub) {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn xor_keystream(key_bytes: &[u8], nonce: &[u8], ciphertext: &[u8], start_counter: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut counter = start_counter;
    let mut offset = 0usize;
    while offset < ciphertext.len() {
        let mut mac = HmacSha256::new_from_slice(key_bytes)
            .expect("HMAC-SHA256 accepts any key length");
        mac.update(nonce);
        mac.update(&counter.to_be_bytes());
        let block = mac.finalize().into_bytes();
        let take = (ciphertext.len() - offset).min(block.len());
        for i in 0..take {
            out.push(ciphertext[offset + i] ^ block[i]);
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
    out
}

fn is_printable_password(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(|c| c.is_control() && c != '\t')
}

/// Decrypts a VPSPay connection password envelope:
/// derive key = SHA256(token), verify HMAC-SHA256(key, nonce || ciphertext),
/// then XOR ciphertext with consecutive HMAC-SHA256(key, nonce || counter_be32) blocks.
pub fn decrypt_password_envelope(token: &str, envelope: &Value) -> Result<String, String> {
    let obj = find_envelope_object(envelope)
        .ok_or_else(|| "Password envelope object not found in response".to_string())?;

    let nonce_str = obj
        .get("nonce")
        .or_else(|| obj.get("iv"))
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing nonce in password envelope".to_string())?;
    let ct_str = obj
        .get("ciphertext")
        .or_else(|| obj.get("cipherText"))
        .or_else(|| obj.get("ct"))
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing ciphertext in password envelope".to_string())?;
    let mac_str = obj
        .get("mac")
        .or_else(|| obj.get("hmac"))
        .or_else(|| obj.get("tag"))
        .or_else(|| obj.get("signature"))
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing mac/hmac in password envelope".to_string())?;

    let mac_trimmed = mac_str.trim();
    let prefer_hex =
        mac_trimmed.len() == 64 && mac_trimmed.chars().all(|c| c.is_ascii_hexdigit());

    let mac_bytes = decode_bytes_flex(mac_trimmed, prefer_hex)?;
    if mac_bytes.len() != 32 {
        return Err(format!("Invalid MAC length: expected 32, got {}", mac_bytes.len()));
    }
    let nonce_bytes = decode_bytes_flex(nonce_str, prefer_hex)?;
    let ct_bytes = decode_bytes_flex(ct_str, prefer_hex)?;

    let key_bytes = Sha256::digest(token.as_bytes());
    let mut verifier = HmacSha256::new_from_slice(&key_bytes)
        .expect("HMAC-SHA256 accepts any key length");
    verifier.update(&nonce_bytes);
    verifier.update(&ct_bytes);
    let expected_mac = verifier.finalize().into_bytes();

    if !bool::from(expected_mac.as_slice().ct_eq(mac_bytes.as_slice())) {
        return Err("Password envelope MAC verification failed".into());
    }

    if ct_bytes.is_empty() {
        return Ok(String::new());
    }

    let plain0 = xor_keystream(&key_bytes, &nonce_bytes, &ct_bytes, 0);
    if let Ok(s0) = std::str::from_utf8(&plain0) {
        if is_printable_password(s0) {
            return Ok(s0.to_string());
        }
    }

    let plain1 = xor_keystream(&key_bytes, &nonce_bytes, &ct_bytes, 1);
    if let Ok(s1) = std::str::from_utf8(&plain1) {
        if is_printable_password(s1) {
            return Ok(s1.to_string());
        }
    }

    String::from_utf8(plain0).map_err(|_| "Decrypted password is not valid UTF-8".to_string())
}

/// Extracts a vector of server objects from common VPSPay list response shapes.
pub fn extract_servers_array(val: &Value) -> Vec<Value> {
    if let Some(arr) = val.get("servers").and_then(Value::as_array) {
        return arr.clone();
    }
    if let Some(arr) = val.get("items").and_then(Value::as_array) {
        return arr.clone();
    }
    if let Some(data) = val.get("data") {
        if let Some(arr) = data.get("servers").and_then(Value::as_array) {
            return arr.clone();
        }
        if let Some(arr) = data.get("items").and_then(Value::as_array) {
            return arr.clone();
        }
        if let Some(arr) = data.as_array() {
            return arr.clone();
        }
    }
    if let Some(arr) = val.as_array() {
        return arr.clone();
    }
    Vec::new()
}

/// Extracts canonical server ID (`id` / `server_id` / `serverId` / `panel_server_id`) from a server object.
pub fn extract_server_id(server: &Value) -> Option<String> {
    for key in ["id", "server_id", "serverId", "panel_server_id", "panelServerId"] {
        if let Some(v) = server.get(key) {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_string());
            }
            if let Some(n) = v.as_i64() {
                return Some(n.to_string());
            }
            if let Some(n) = v.as_u64() {
                return Some(n.to_string());
            }
        }
    }
    None
}

fn push_ip(out: &mut Vec<String>, candidate: Option<&str>) {
    if let Some(raw) = candidate.map(str::trim).filter(|s| !s.is_empty()) {
        // Strip CIDR suffix if present (e.g. "1.2.3.4/32")
        let clean = raw.split('/').next().unwrap_or(raw).trim();
        if !clean.is_empty() && !out.iter().any(|existing| existing == clean) {
            out.push(clean.to_string());
        }
    }
}

/// Extracts all IPv4/IPv6 addresses present on a VPSPay server JSON object.
pub fn extract_server_ips(server: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in [
        "ipv4",
        "ip",
        "ip_address",
        "ipAddress",
        "main_ip",
        "mainIp",
        "ipv6",
        "primary_ip",
        "primaryIp",
    ] {
        push_ip(&mut out, server.get(key).and_then(Value::as_str));
    }
    if let Some(arr) = server.get("ips").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_ip(&mut out, Some(s));
            } else if let Some(obj) = item.as_object() {
                push_ip(&mut out, obj.get("ip").and_then(Value::as_str));
                push_ip(&mut out, obj.get("address").and_then(Value::as_str));
            }
        }
    }
    for container in ["connection", "network"] {
        if let Some(sub) = server.get(container) {
            for key in ["ipv4", "ip", "ipv6", "address"] {
                push_ip(&mut out, sub.get(key).and_then(Value::as_str));
            }
        }
    }
    out
}

#[derive(Clone)]
pub struct VpsPayClient {
    http: reqwest::Client,
    base_url: String,
    token: String,
}

impl VpsPayClient {
    pub fn new(http: reqwest::Client, token: impl Into<String>) -> Self {
        Self {
            http,
            base_url: DEFAULT_BASE_URL.to_string(),
            token: token.into().trim().to_string(),
        }
    }

    #[cfg(test)]
    pub fn with_base_url(
        http: reqwest::Client,
        base_url: impl Into<String>,
        token: impl Into<String>,
    ) -> Self {
        Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into().trim().to_string(),
        }
    }

    async fn request(
        &self,
        method: Method,
        path_with_query: &str,
        body: Option<Value>,
    ) -> AppResult<Value> {
        let raw_body = match body {
            Some(v) => serde_json::to_string(&v)
                .map_err(|e| AppError::internal(format!("Failed to serialize VPSPay body: {e}")))?,
            None => String::new(),
        };

        let timestamp = Utc::now().timestamp().to_string();
        let nonce = format!(
            "{}{}",
            Uuid::new_v4().simple(),
            Utc::now().timestamp_millis()
        );
        let sig = sign_request(
            &self.token,
            method.as_str(),
            path_with_query,
            &timestamp,
            &nonce,
            raw_body.as_bytes(),
        );

        let url = format!("{}{}", self.base_url, path_with_query);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header("X-Timestamp", &timestamp)
            .header("X-Nonce", &nonce)
            .header("X-Signature", &sig);

        let is_mutation = matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
        if is_mutation {
            req = req.header("Idempotency-Key", Uuid::new_v4().to_string());
        }
        if !raw_body.is_empty() {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(raw_body);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| AppError::service_unavailable(format!("VPSPay request failed: {e}")))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| AppError::service_unavailable(format!("VPSPay response read failed: {e}")))?;
        let parsed: Option<Value> = serde_json::from_str(&text).ok();

        if !status.is_success() {
            let upstream_msg = parsed
                .as_ref()
                .and_then(|v| {
                    v.get("error")
                        .or_else(|| v.get("message"))
                        .or_else(|| v.get("detail"))
                        .and_then(Value::as_str)
                })
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    if text.trim().is_empty() {
                        status.canonical_reason().unwrap_or("Upstream error").to_string()
                    } else {
                        text.chars().take(240).collect()
                    }
                });

            // CRITICAL: never propagate HTTP 401 to Keeper's frontend (Axios logs out on 401)
            return Err(match status.as_u16() {
                401 => AppError::bad_request(format!(
                    "VPSPay API authentication failed: {upstream_msg}"
                )),
                402 => AppError::bad_request(format!(
                    "VPSPay insufficient balance: {upstream_msg}"
                )),
                404 => AppError::not_found(format!(
                    "VPSPay server not found: {upstream_msg}"
                )),
                409 => AppError::conflict(format!("VPSPay conflict: {upstream_msg}")),
                429 => AppError::too_many_requests(format!("VPSPay rate limited: {upstream_msg}")),
                400 | 422 => AppError::bad_request(format!("VPSPay bad request: {upstream_msg}")),
                _ => AppError::service_unavailable(format!(
                    "VPSPay API error ({}): {upstream_msg}",
                    status.as_u16()
                )),
            });
        }

        Ok(parsed.unwrap_or_else(|| json!({ "ok": true, "raw": text })))
    }

    pub async fn check_auth(&self) -> AppResult<Value> {
        self.request(Method::GET, "/api/personal/v1/auth/check", None)
            .await
    }

    pub async fn get_account(&self) -> AppResult<Value> {
        self.request(Method::GET, "/api/personal/v1/account", None)
            .await
    }

    pub async fn list_servers(&self, limit: u32, offset: u32) -> AppResult<Value> {
        let clamped_limit = limit.clamp(1, 100);
        let path = format!("/api/personal/v1/servers?limit={clamped_limit}&offset={offset}");
        self.request(Method::GET, &path, None).await
    }

    pub async fn get_server(&self, server_id: &str) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        self.request(Method::GET, &format!("/api/personal/v1/servers/{sid}"), None)
            .await
    }

    pub async fn get_status(&self, server_id: &str) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        self.request(
            Method::GET,
            &format!("/api/personal/v1/servers/{sid}/status"),
            None,
        )
        .await
    }

    pub async fn get_connection(&self, server_id: &str) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        let mut resp = self
            .request(
                Method::GET,
                &format!("/api/personal/v1/servers/{sid}/connection"),
                None,
            )
            .await?;

        match decrypt_password_envelope(&self.token, &resp) {
            Ok(pw) => {
                if let Some(obj) = resp.as_object_mut() {
                    obj.insert("decryptedPassword".into(), Value::String(pw));
                }
            }
            Err(err) => {
                if let Some(obj) = resp.as_object_mut() {
                    obj.insert("decryptedPassword".into(), Value::Null);
                    obj.insert("decryptError".into(), Value::String(err));
                }
            }
        }
        Ok(resp)
    }

    pub async fn get_traffic(&self, server_id: &str) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        self.request(
            Method::GET,
            &format!("/api/personal/v1/servers/{sid}/traffic"),
            None,
        )
        .await
    }

    pub async fn list_os(&self, server_id: &str) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        self.request(
            Method::GET,
            &format!("/api/personal/v1/servers/{sid}/os"),
            None,
        )
        .await
    }

    pub async fn power(&self, server_id: &str, action: &str) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        let normalized = match action.trim().to_ascii_lowercase().as_str() {
            "start" => "start",
            "stop" => "stop",
            "restart" | "reboot" => "restart",
            other => {
                return Err(AppError::validation(
                    "action",
                    format!("Unsupported power action: {other}"),
                ))
            }
        };
        self.request(
            Method::POST,
            &format!("/api/personal/v1/servers/{sid}/{normalized}"),
            None,
        )
        .await
    }

    pub async fn change_password(&self, server_id: &str, password: &str) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        let pw_len = password.chars().count();
        if !(8..=64).contains(&pw_len) || password.chars().any(|c| c.is_control()) {
            return Err(AppError::validation(
                "password",
                "Password must be 8 to 64 characters without control characters",
            ));
        }
        self.request(
            Method::POST,
            &format!("/api/personal/v1/servers/{sid}/password"),
            Some(json!({ "password": password })),
        )
        .await
    }

    pub async fn rename_server(&self, server_id: &str, name: &str) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.len() > 16
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            return Err(AppError::validation(
                "name",
                "Server name must be 1 to 16 characters (letters, digits, hyphen, underscore only)",
            ));
        }
        self.request(
            Method::POST,
            &format!("/api/personal/v1/servers/{sid}/name"),
            Some(json!({ "name": trimmed })),
        )
        .await
    }

    pub async fn reinstall_os(&self, server_id: &str, os_id: i64) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        if os_id <= 0 {
            return Err(AppError::validation("os", "Valid OS template ID is required"));
        }
        self.request(
            Method::POST,
            &format!("/api/personal/v1/servers/{sid}/reinstall"),
            Some(json!({ "os": os_id })),
        )
        .await
    }

    pub async fn renew_server(&self, server_id: &str, months: i32) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        if !matches!(months, 1 | 3 | 6 | 12) {
            return Err(AppError::validation(
                "months",
                "months must be one of 1, 3, 6, or 12",
            ));
        }
        self.request(
            Method::POST,
            &format!("/api/personal/v1/servers/{sid}/renew"),
            Some(json!({ "months": months })),
        )
        .await
    }

    pub async fn set_auto_renew(&self, server_id: &str, enabled: bool) -> AppResult<Value> {
        let sid = validate_server_id(server_id)?;
        self.request(
            Method::POST,
            &format!("/api/personal/v1/servers/{sid}/auto-renew"),
            Some(json!({ "enabled": enabled })),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypt_test_envelope(
        token: &str,
        nonce: &[u8],
        plaintext: &[u8],
        start_counter: u32,
        use_hex: bool,
    ) -> Value {
        let key_bytes = Sha256::digest(token.as_bytes());
        let ct = xor_keystream(&key_bytes, nonce, plaintext, start_counter);
        let mut mac_calc = HmacSha256::new_from_slice(&key_bytes).unwrap();
        mac_calc.update(nonce);
        mac_calc.update(&ct);
        let mac = mac_calc.finalize().into_bytes();
        if use_hex {
            json!({
                "nonce": hex::encode(nonce),
                "ciphertext": hex::encode(ct),
                "mac": hex::encode(mac),
            })
        } else {
            json!({
                "nonce": STANDARD.encode(nonce),
                "ciphertext": STANDARD.encode(ct),
                "hmac": STANDARD.encode(mac),
            })
        }
    }

    #[test]
    fn sign_request_matches_vpspay_spec() {
        let token = "vpspay_test_secret_token_123456";
        let method = "post";
        let path = "/api/personal/v1/servers/srv-123/renew";
        let ts = "1733720000";
        let nonce = "abc123nonce";
        let body = br#"{"months":1}"#;

        let got = sign_request(token, method, path, ts, nonce, body);

        let body_hash = hex::encode(Sha256::digest(body));
        let canonical = format!("POST\n{path}\n{ts}\n{nonce}\n{body_hash}");
        let key = Sha256::digest(token.as_bytes());
        let mut expected_mac = HmacSha256::new_from_slice(&key).unwrap();
        expected_mac.update(canonical.as_bytes());
        let expected = hex::encode(expected_mac.finalize().into_bytes());

        assert_eq!(got, expected);
        assert_eq!(got.len(), 64);
    }

    #[test]
    fn decrypt_password_envelope_counter_zero_and_one_hex_and_base64() {
        let token = "vpspay_live_abcdef0123456789";
        let nonce = b"random-nonce-16b";
        let pw = "S3cur3#RootPass!";

        let hex_env = encrypt_test_envelope(token, nonce, pw.as_bytes(), 0, true);
        assert_eq!(decrypt_password_envelope(token, &hex_env).unwrap(), pw);

        let b64_wrapped = json!({
            "ok": true,
            "connection": {
                "ipv4": "1.2.3.4",
                "password_envelope": encrypt_test_envelope(token, nonce, pw.as_bytes(), 1, false)
            }
        });
        assert_eq!(decrypt_password_envelope(token, &b64_wrapped).unwrap(), pw);

        // Tampered MAC must be rejected
        let mut tampered = hex_env.clone();
        tampered["mac"] = json!("0".repeat(64));
        assert!(decrypt_password_envelope(token, &tampered).is_err());

        // Tampered ciphertext must fail MAC verification
        let mut tampered_ct = hex_env;
        tampered_ct["ciphertext"] = json!("ff".repeat(pw.len()));
        assert!(decrypt_password_envelope(token, &tampered_ct).is_err());
    }

    #[test]
    fn validate_server_id_rejects_traversal() {
        assert!(validate_server_id("../etc/passwd").is_err());
        assert!(validate_server_id("srv/1").is_err());
        assert!(validate_server_id("srv 1").is_err());
        assert!(validate_server_id("").is_err());
        assert!(validate_server_id("..").is_err());
        assert_eq!(validate_server_id(" srv-123 ").unwrap(), "srv-123");
        assert_eq!(validate_server_id("12345").unwrap(), "12345");
    }
}
