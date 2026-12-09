use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ObfsMode {
    #[default]
    TlsFake,
    Random,
}

impl ObfsMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TlsFake => "tls-fake",
            Self::Random => "random",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "random" | "none" | "raw" => Self::Random,
            _ => Self::TlsFake,
        }
    }
}

/// Constructs a compact, syntactically valid TLS 1.3 ClientHello record embedding `sni`
/// so stateless/SNI DPI parsers classify the flow as standard HTTPS before encrypted frames.
pub fn build_fake_tls_client_hello(sni: &str) -> Vec<u8> {
    let clean_sni = sni.trim();
    let host_bytes = if clean_sni.is_empty() {
        b"www.google.com".as_slice()
    } else {
        clean_sni.as_bytes()
    };

    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    OsRng.fill_bytes(&mut session_id);

    // Extensions: SNI (0x0000) + supported_versions (0x002b)
    let mut ext = Vec::with_capacity(64 + host_bytes.len());
    // SNI extension
    let server_name_len = (1 + 2 + host_bytes.len()) as u16;
    let sni_ext_len = (2 + server_name_len) as u16;
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&sni_ext_len.to_be_bytes());
    ext.extend_from_slice(&server_name_len.to_be_bytes());
    ext.push(0x00); // host_name type
    ext.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    ext.extend_from_slice(host_bytes);

    // supported_versions (TLS 1.3 = 0x0304, TLS 1.2 = 0x0303)
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    // Cipher suites (TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_256_GCM_SHA384)
    let ciphers: [u8; 6] = [0x13, 0x01, 0x13, 0x03, 0x13, 0x02];

    let mut body = Vec::with_capacity(96 + ext.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&random);
    body.push(32); // session_id len
    body.extend_from_slice(&session_id);
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(&ciphers);
    body.extend_from_slice(&[0x01, 0x00]); // compression methods: null
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let handshake_len = body.len();
    let mut hs = Vec::with_capacity(4 + handshake_len);
    hs.push(0x01); // ClientHello
    hs.push(((handshake_len >> 16) & 0xff) as u8);
    hs.push(((handshake_len >> 8) & 0xff) as u8);
    hs.push((handshake_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

/// Constructs a compact fake TLS 1.3 ServerHello record.
pub fn build_fake_tls_server_hello() -> Vec<u8> {
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    OsRng.fill_bytes(&mut session_id);

    let mut body = Vec::with_capacity(80);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session_id);
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0x00); // compression null
    // supported_versions: TLS 1.3
    body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);

    let hs_len = body.len();
    let mut record = Vec::with_capacity(5 + 4 + hs_len);
    record.extend_from_slice(&[0x16, 0x03, 0x03]);
    record.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
    record.push(0x02); // ServerHello
    record.push(((hs_len >> 16) & 0xff) as u8);
    record.push(((hs_len >> 8) & 0xff) as u8);
    record.push((hs_len & 0xff) as u8);
    record.extend_from_slice(&body);
    record
}

/// Writes `data` with optional first-chunk TCP segmentation desync (zapret-style TLS record split).
pub async fn write_desynced<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    split_bytes: usize,
    split_delay_ms: u64,
) -> std::io::Result<()> {
    if split_bytes > 0 && data.len() > split_bytes {
        writer.write_all(&data[..split_bytes]).await?;
        writer.flush().await?;
        if split_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(split_delay_ms)).await;
        }
        let rest = &data[split_bytes..];
        let mid = rest.len() / 2;
        if mid > 8 && rest.len() > 32 {
            writer.write_all(&rest[..mid]).await?;
            writer.flush().await?;
            if split_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            writer.write_all(&rest[mid..]).await?;
        } else {
            writer.write_all(rest).await?;
        }
    } else {
        writer.write_all(data).await?;
    }
    writer.flush().await
}

/// Reads the first byte; if it is a TLS handshake record (`0x16`), consumes that record and returns
/// `(None, true)`. Otherwise returns `(Some(first_byte), false)` so the caller sees all protocol bytes.
pub async fn consume_optional_tls_prefix<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<(Option<u8>, bool)> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await?;
    if first[0] != 0x16 {
        return Ok((Some(first[0]), false));
    }
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).await?;
    let rec_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if rec_len > 4096 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "fake TLS prefix exceeds max size",
        ));
    }
    let mut discard = vec![0u8; rec_len];
    reader.read_exact(&mut discard).await?;
    Ok((None, true))
}

/// Sets `TCP_MAXSEG` on Linux accepted/connected sockets so server responses are naturally segmented
/// into smaller TCP segments against DPI reassembly. Errors on loopback/unsupported kernels are ignored.
pub fn apply_server_mss(stream: &TcpStream, mss: u32) {
    #[cfg(target_os = "linux")]
    {
        if !(88..=1460).contains(&mss) {
            return;
        }
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let val: libc::c_int = mss as libc::c_int;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_MAXSEG,
                &val as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (stream, mss);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_tls_client_hello_embeds_sni_and_is_valid_record() {
        let ch = build_fake_tls_client_hello("cdn.example.com");
        assert_eq!(ch[0], 0x16);
        assert_eq!(ch[1], 0x03);
        let rec_len = u16::from_be_bytes([ch[3], ch[4]]) as usize;
        assert_eq!(ch.len(), 5 + rec_len);
        assert!(ch.windows(b"cdn.example.com".len()).any(|w| w == b"cdn.example.com"));
    }

    #[tokio::test]
    async fn consume_optional_tls_prefix_handles_tls_and_raw() {
        let ch = build_fake_tls_client_hello("www.microsoft.com");
        let mut combined = ch.clone();
        combined.extend_from_slice(&[0x01, 0xaa, 0xbb]);
        let mut cursor = std::io::Cursor::new(combined);
        let (first, used_tls) = consume_optional_tls_prefix(&mut cursor).await.unwrap();
        assert!(used_tls);
        assert_eq!(first, None);
        let mut rem = Vec::new();
        cursor.read_to_end(&mut rem).await.unwrap();
        assert_eq!(rem, vec![0x01, 0xaa, 0xbb]);

        let mut raw = std::io::Cursor::new(vec![0x02, 0x99]);
        let (first2, used_tls2) = consume_optional_tls_prefix(&mut raw).await.unwrap();
        assert!(!used_tls2);
        assert_eq!(first2, Some(0x02));
    }
}
