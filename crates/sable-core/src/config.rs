use crate::obfs::ObfsMode;
use serde::{Deserialize, Serialize};
use url::Url;

pub const DEFAULT_MAX_CARRIER_BYTES: usize = 10_500;
pub const DEFAULT_DECOY_SNI: &str = "www.google.com";
pub const DEFAULT_SPLIT_BYTES: usize = 4;
pub const DEFAULT_SPLIT_DELAY_MS: u64 = 3;
pub const DEFAULT_SERVER_MSS: u32 = 128;
pub const DEFAULT_STALL_TIMEOUT_MS: u64 = 2500;
pub const DEFAULT_METRICS_PORT: u16 = 19094;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TransportMode {
    #[default]
    ShortTcp,
    Tcp,
}

impl TransportMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ShortTcp => "short-tcp",
            Self::Tcp => "tcp",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tcp" | "direct" | "long-tcp" => Self::Tcp,
            _ => Self::ShortTcp,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerUser {
    pub id: String,
    pub username: String,
    pub secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub private_key: String,
    #[serde(default)]
    pub mode: TransportMode,
    #[serde(default = "default_max_carrier_bytes")]
    pub max_carrier_bytes: usize,
    #[serde(default)]
    pub obfs: ObfsMode,
    #[serde(default = "default_decoy_sni")]
    pub decoy_sni: String,
    #[serde(default = "default_server_mss")]
    pub server_mss: u32,
    #[serde(default = "default_metrics_port")]
    pub metrics_port: u16,
    #[serde(default = "default_stall_timeout")]
    pub stall_timeout_ms: u64,
    #[serde(default)]
    pub users: Vec<ServerUser>,
}

fn default_listen() -> String {
    "0.0.0.0".to_string()
}
fn default_port() -> u16 {
    443
}
fn default_max_carrier_bytes() -> usize {
    DEFAULT_MAX_CARRIER_BYTES
}
fn default_decoy_sni() -> String {
    DEFAULT_DECOY_SNI.to_string()
}
fn default_server_mss() -> u32 {
    DEFAULT_SERVER_MSS
}
fn default_metrics_port() -> u16 {
    DEFAULT_METRICS_PORT
}
fn default_stall_timeout() -> u64 {
    DEFAULT_STALL_TIMEOUT_MS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfig {
    pub server_host: String,
    pub server_port: u16,
    pub public_key: String,
    pub secret: String,
    #[serde(default)]
    pub mode: TransportMode,
    #[serde(default = "default_max_carrier_bytes")]
    pub max_carrier_bytes: usize,
    #[serde(default)]
    pub obfs: ObfsMode,
    #[serde(default = "default_decoy_sni")]
    pub decoy_sni: String,
    #[serde(default = "default_split_bytes")]
    pub split_bytes: usize,
    #[serde(default = "default_split_delay")]
    pub split_delay_ms: u64,
    #[serde(default = "default_stall_timeout")]
    pub stall_timeout_ms: u64,
    pub socks_listen: Option<String>,
    pub http_listen: Option<String>,
}

fn default_split_bytes() -> usize {
    DEFAULT_SPLIT_BYTES
}
fn default_split_delay() -> u64 {
    DEFAULT_SPLIT_DELAY_MS
}

impl ClientConfig {
    pub fn effective_max_carrier_bytes(&self) -> usize {
        match self.mode {
            TransportMode::Tcp => 0,
            TransportMode::ShortTcp => {
                if self.max_carrier_bytes == 0 {
                    DEFAULT_MAX_CARRIER_BYTES
                } else {
                    self.max_carrier_bytes.clamp(4096, 65_536)
                }
            }
        }
    }

    pub fn from_uri(raw: &str) -> anyhow::Result<Self> {
        let parsed = Url::parse(raw.trim())?;
        if parsed.scheme() != "sable" {
            anyhow::bail!("Expected sable:// URI scheme");
        }
        let server_host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("Missing host in sable:// URI"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let server_port = parsed.port().unwrap_or(443);
        let secret = percent_decode(parsed.username());
        if secret.is_empty() {
            anyhow::bail!("Missing secret in sable:// URI");
        }

        let mut public_key = String::new();
        let mut mode = TransportMode::ShortTcp;
        let mut max_carrier_bytes = DEFAULT_MAX_CARRIER_BYTES;
        let mut obfs = ObfsMode::TlsFake;
        let mut decoy_sni = DEFAULT_DECOY_SNI.to_string();
        let mut split_bytes = DEFAULT_SPLIT_BYTES;
        let mut split_delay_ms = DEFAULT_SPLIT_DELAY_MS;
        let mut stall_timeout_ms = DEFAULT_STALL_TIMEOUT_MS;

        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "pk" | "pbk" | "publicKey" => public_key = v.to_string(),
                "mode" => mode = TransportMode::from_str_lossy(&v),
                "max_bytes" | "maxCarrierBytes" => {
                    if let Ok(n) = v.parse::<usize>() {
                        max_carrier_bytes = n;
                    }
                }
                "obfs" => obfs = ObfsMode::from_str_lossy(&v),
                "sni" | "decoySni" => {
                    if !v.trim().is_empty() {
                        decoy_sni = v.trim().to_string();
                    }
                }
                "split" | "splitBytes" => {
                    if let Ok(n) = v.parse::<usize>() {
                        split_bytes = n;
                    }
                }
                "split_delay" => {
                    if let Ok(n) = v.parse::<u64>() {
                        split_delay_ms = n;
                    }
                }
                "stall_ms" => {
                    if let Ok(n) = v.parse::<u64>() {
                        stall_timeout_ms = n.max(500);
                    }
                }
                _ => {}
            }
        }

        if public_key.trim().is_empty() {
            anyhow::bail!("Missing ?pk= public key in sable:// URI");
        }

        Ok(Self {
            server_host,
            server_port,
            public_key,
            secret,
            mode,
            max_carrier_bytes,
            obfs,
            decoy_sni,
            split_bytes,
            split_delay_ms,
            stall_timeout_ms,
            socks_listen: Some("127.0.0.1:1080".to_string()),
            http_listen: None,
        })
    }

    pub fn to_uri(&self, remark: &str) -> String {
        let host = if self.server_host.contains(':') && !self.server_host.starts_with('[') {
            format!("[{}]", self.server_host)
        } else {
            self.server_host.clone()
        };
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.append_pair("pk", self.public_key.trim());
        ser.append_pair("mode", self.mode.as_str());
        ser.append_pair("max_bytes", &self.max_carrier_bytes.to_string());
        ser.append_pair("obfs", self.obfs.as_str());
        ser.append_pair("sni", &self.decoy_sni);
        ser.append_pair("split", &self.split_bytes.to_string());
        let query = ser.finish();
        let user_enc = percent_encode_userinfo(&self.secret);
        let mut out = format!("sable://{user_enc}@{host}:{}/?{query}", self.server_port);
        let frag = remark.trim();
        if !frag.is_empty() {
            let frag_enc = percent_encode_userinfo(frag);
            out.push('#');
            out.push_str(&frag_enc);
        }
        out
    }
}

fn percent_decode(raw: &str) -> String {
    url::form_urlencoded::parse(format!("v={raw}").as_bytes())
        .next()
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| raw.to_string())
}

fn percent_encode_userinfo(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_keypair;

    #[test]
    fn client_uri_roundtrips() {
        let (_, pk) = generate_keypair();
        let cfg = ClientConfig {
            server_host: "203.0.113.10".to_string(),
            server_port: 443,
            public_key: pk.clone(),
            secret: "my-secret-pass".to_string(),
            mode: TransportMode::ShortTcp,
            max_carrier_bytes: 10500,
            obfs: ObfsMode::TlsFake,
            decoy_sni: "www.google.com".to_string(),
            split_bytes: 4,
            split_delay_ms: 3,
            stall_timeout_ms: 2500,
            socks_listen: Some("127.0.0.1:1080".to_string()),
            http_listen: None,
        };
        let uri = cfg.to_uri("Hetzner Direct");
        let parsed = ClientConfig::from_uri(&uri).unwrap();
        assert_eq!(parsed.server_host, "203.0.113.10");
        assert_eq!(parsed.server_port, 443);
        assert_eq!(parsed.public_key, pk);
        assert_eq!(parsed.secret, "my-secret-pass");
        assert_eq!(parsed.max_carrier_bytes, 10500);
        assert_eq!(parsed.decoy_sni, "www.google.com");
    }
}
