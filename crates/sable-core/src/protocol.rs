use crate::crypto::{
    derive_frame_key, derive_hello_key, derive_resume_key, make_frame_nonce, open_aead, seal_aead,
    timestamp_within_window, unix_timestamp_secs, x25519_shared, CryptoError,
};
use rand::{rngs::OsRng, RngCore};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const HELLO_KIND_NEW: u8 = 0x01;
pub const HELLO_KIND_RESUME: u8 = 0x02;
pub const MAX_FRAME_PLAINTEXT: usize = 16 * 1024;
pub const MAX_CHUNK_PAYLOAD: usize = 2048;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid protocol message: {0}")]
    Invalid(String),
    #[error("unknown or expired session")]
    UnknownSession,
    #[error("timestamp outside replay window")]
    ReplayWindow,
}

#[derive(Debug, Clone)]
pub enum CarrierHello {
    NewSession {
        client_eph_pk: [u8; 32],
        shared_secret: [u8; 32],
        session_id: [u8; 16],
        user_token: [u8; 16],
        carrier_id: u32,
        timestamp: u64,
    },
    ResumeSession {
        session_id: [u8; 16],
        carrier_id: u32,
        timestamp: u64,
    },
}

pub fn encode_new_session_hello(
    server_pk: &[u8; 32],
    client_eph_sk: &[u8; 32],
    client_eph_pk: &[u8; 32],
    session_id: &[u8; 16],
    user_token: &[u8; 16],
    carrier_id: u32,
) -> Result<Vec<u8>, ProtoError> {
    let shared = x25519_shared(client_eph_sk, server_pk);
    let key = derive_hello_key(&shared, client_eph_pk);
    let ts = unix_timestamp_secs();

    let mut rand_byte = [0u8; 1];
    OsRng.fill_bytes(&mut rand_byte);
    let pad_len = (rand_byte[0] % 96) as usize;
    let mut pad = vec![0u8; pad_len];
    OsRng.fill_bytes(&mut pad);

    let mut plain = Vec::with_capacity(16 + 16 + 4 + 8 + 1 + pad_len);
    plain.extend_from_slice(session_id);
    plain.extend_from_slice(user_token);
    plain.extend_from_slice(&carrier_id.to_be_bytes());
    plain.extend_from_slice(&ts.to_be_bytes());
    plain.push(pad_len as u8);
    plain.extend_from_slice(&pad);

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let mut aad = Vec::with_capacity(33);
    aad.push(HELLO_KIND_NEW);
    aad.extend_from_slice(client_eph_pk);

    let ct = seal_aead(&key, &nonce, &aad, &plain)?;

    let mut out = Vec::with_capacity(1 + 32 + 2 + 12 + ct.len());
    out.push(HELLO_KIND_NEW);
    out.extend_from_slice(client_eph_pk);
    out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn encode_resume_session_hello(
    session_key: &[u8; 32],
    session_id: &[u8; 16],
    carrier_id: u32,
) -> Result<Vec<u8>, ProtoError> {
    let key = derive_resume_key(session_key, carrier_id);
    let ts = unix_timestamp_secs();

    let mut rand_byte = [0u8; 1];
    OsRng.fill_bytes(&mut rand_byte);
    let pad_len = (rand_byte[0] % 96) as usize;
    let mut pad = vec![0u8; pad_len];
    OsRng.fill_bytes(&mut pad);

    let mut plain = Vec::with_capacity(8 + 1 + pad_len);
    plain.extend_from_slice(&ts.to_be_bytes());
    plain.push(pad_len as u8);
    plain.extend_from_slice(&pad);

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let mut aad = Vec::with_capacity(1 + 16 + 4);
    aad.push(HELLO_KIND_RESUME);
    aad.extend_from_slice(session_id);
    aad.extend_from_slice(&carrier_id.to_be_bytes());

    let ct = seal_aead(&key, &nonce, &aad, &plain)?;

    let mut out = Vec::with_capacity(1 + 16 + 4 + 2 + 12 + ct.len());
    out.push(HELLO_KIND_RESUME);
    out.extend_from_slice(session_id);
    out.extend_from_slice(&carrier_id.to_be_bytes());
    out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub async fn read_carrier_hello<R, F>(
    reader: &mut R,
    first_byte: Option<u8>,
    server_sk: &[u8; 32],
    lookup_session_key: F,
) -> Result<CarrierHello, ProtoError>
where
    R: AsyncRead + Unpin,
    F: Fn(&[u8; 16]) -> Option<[u8; 32]>,
{
    let kind = match first_byte {
        Some(b) => b,
        None => {
            let mut b = [0u8; 1];
            reader.read_exact(&mut b).await?;
            b[0]
        }
    };

    match kind {
        HELLO_KIND_NEW => {
            let mut client_eph_pk = [0u8; 32];
            reader.read_exact(&mut client_eph_pk).await?;
            let mut len_buf = [0u8; 2];
            reader.read_exact(&mut len_buf).await?;
            let ct_len = u16::from_be_bytes(len_buf) as usize;
            if ct_len < 16 || ct_len > 512 {
                return Err(ProtoError::Invalid("invalid NewSession hello length".into()));
            }
            let mut nonce = [0u8; 12];
            reader.read_exact(&mut nonce).await?;
            let mut ct = vec![0u8; ct_len];
            reader.read_exact(&mut ct).await?;

            let shared = x25519_shared(server_sk, &client_eph_pk);
            let key = derive_hello_key(&shared, &client_eph_pk);
            let mut aad = Vec::with_capacity(33);
            aad.push(HELLO_KIND_NEW);
            aad.extend_from_slice(&client_eph_pk);
            let plain = open_aead(&key, &nonce, &aad, &ct)?;
            if plain.len() < 45 {
                return Err(ProtoError::Invalid("short NewSession payload".into()));
            }

            let mut session_id = [0u8; 16];
            session_id.copy_from_slice(&plain[0..16]);
            let mut user_token = [0u8; 16];
            user_token.copy_from_slice(&plain[16..32]);
            let carrier_id = u32::from_be_bytes([plain[32], plain[33], plain[34], plain[35]]);
            let timestamp = u64::from_be_bytes([
                plain[36], plain[37], plain[38], plain[39], plain[40], plain[41], plain[42],
                plain[43],
            ]);
            if !timestamp_within_window(timestamp) {
                return Err(ProtoError::ReplayWindow);
            }
            Ok(CarrierHello::NewSession {
                client_eph_pk,
                shared_secret: shared,
                session_id,
                user_token,
                carrier_id,
                timestamp,
            })
        }
        HELLO_KIND_RESUME => {
            let mut session_id = [0u8; 16];
            reader.read_exact(&mut session_id).await?;
            let mut cid_buf = [0u8; 4];
            reader.read_exact(&mut cid_buf).await?;
            let carrier_id = u32::from_be_bytes(cid_buf);
            let mut len_buf = [0u8; 2];
            reader.read_exact(&mut len_buf).await?;
            let ct_len = u16::from_be_bytes(len_buf) as usize;
            if ct_len < 16 || ct_len > 512 {
                return Err(ProtoError::Invalid("invalid ResumeSession hello length".into()));
            }
            let mut nonce = [0u8; 12];
            reader.read_exact(&mut nonce).await?;
            let mut ct = vec![0u8; ct_len];
            reader.read_exact(&mut ct).await?;

            let session_key = lookup_session_key(&session_id).ok_or(ProtoError::UnknownSession)?;
            let key = derive_resume_key(&session_key, carrier_id);
            let mut aad = Vec::with_capacity(21);
            aad.push(HELLO_KIND_RESUME);
            aad.extend_from_slice(&session_id);
            aad.extend_from_slice(&cid_buf);
            let plain = open_aead(&key, &nonce, &aad, &ct)?;
            if plain.len() < 9 {
                return Err(ProtoError::Invalid("short ResumeSession payload".into()));
            }
            let timestamp = u64::from_be_bytes([
                plain[0], plain[1], plain[2], plain[3], plain[4], plain[5], plain[6], plain[7],
            ]);
            if !timestamp_within_window(timestamp) {
                return Err(ProtoError::ReplayWindow);
            }
            Ok(CarrierHello::ResumeSession {
                session_id,
                carrier_id,
                timestamp,
            })
        }
        other => Err(ProtoError::Invalid(format!("unexpected hello kind: {other:#x}"))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Open {
        seq: u64,
        stream_id: u32,
        target: String,
    },
    OpenOk {
        seq: u64,
        stream_id: u32,
    },
    OpenErr {
        seq: u64,
        stream_id: u32,
        message: String,
    },
    Data {
        seq: u64,
        stream_id: u32,
        payload: Vec<u8>,
    },
    Fin {
        seq: u64,
        stream_id: u32,
    },
    Rst {
        seq: u64,
        stream_id: u32,
    },
    Ack {
        ack_seq: u64,
    },
    CarrierRetire {
        carrier_id: u32,
    },
    Ping {
        ts: u64,
    },
    Pong {
        ts: u64,
    },
}

impl Frame {
    pub fn estimated_wire_len(&self) -> usize {
        match self {
            Self::Data { payload, .. } => 64 + payload.len(),
            Self::Open { target, .. } => 64 + target.len(),
            Self::OpenErr { message, .. } => 64 + message.len(),
            _ => 64,
        }
    }

    pub fn reliable_seq(&self) -> Option<u64> {
        match self {
            Self::Open { seq, .. }
            | Self::OpenOk { seq, .. }
            | Self::OpenErr { seq, .. }
            | Self::Data { seq, .. }
            | Self::Fin { seq, .. }
            | Self::Rst { seq, .. } => Some(*seq),
            Self::Ack { .. }
            | Self::CarrierRetire { .. }
            | Self::Ping { .. }
            | Self::Pong { .. } => None,
        }
    }

    fn encode_plain(&self, add_padding: bool) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(64);
        match self {
            Self::Open {
                seq,
                stream_id,
                target,
            } => {
                let tb = target.as_bytes();
                if tb.len() > 512 {
                    return Err(ProtoError::Invalid("target too long".into()));
                }
                out.push(1);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&(tb.len() as u16).to_be_bytes());
                out.extend_from_slice(tb);
            }
            Self::OpenOk { seq, stream_id } => {
                out.push(2);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&stream_id.to_be_bytes());
            }
            Self::OpenErr {
                seq,
                stream_id,
                message,
            } => {
                let mb = message.as_bytes();
                let mb = &mb[..mb.len().min(512)];
                out.push(3);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&(mb.len() as u16).to_be_bytes());
                out.extend_from_slice(mb);
            }
            Self::Data {
                seq,
                stream_id,
                payload,
            } => {
                if payload.len() > MAX_FRAME_PLAINTEXT - 64 {
                    return Err(ProtoError::Invalid("data payload too large".into()));
                }
                out.push(4);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
            Self::Fin { seq, stream_id } => {
                out.push(5);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&stream_id.to_be_bytes());
            }
            Self::Rst { seq, stream_id } => {
                out.push(6);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&stream_id.to_be_bytes());
            }
            Self::Ack { ack_seq } => {
                out.push(7);
                out.extend_from_slice(&ack_seq.to_be_bytes());
            }
            Self::CarrierRetire { carrier_id } => {
                out.push(8);
                out.extend_from_slice(&carrier_id.to_be_bytes());
            }
            Self::Ping { ts } => {
                out.push(9);
                out.extend_from_slice(&ts.to_be_bytes());
            }
            Self::Pong { ts } => {
                out.push(10);
                out.extend_from_slice(&ts.to_be_bytes());
            }
        }
        let pad_len = if add_padding {
            let mut r = [0u8; 1];
            OsRng.fill_bytes(&mut r);
            (r[0] % 17) as usize
        } else {
            0
        };
        out.push(pad_len as u8);
        if pad_len > 0 {
            let start = out.len();
            out.resize(start + pad_len, 0);
            OsRng.fill_bytes(&mut out[start..]);
        }
        Ok(out)
    }

    fn decode_plain(buf: &[u8]) -> Result<Self, ProtoError> {
        if buf.is_empty() {
            return Err(ProtoError::Invalid("empty frame".into()));
        }
        let kind = buf[0];
        let rest = &buf[1..];
        let take_u64 = |b: &[u8], off: usize| -> Result<u64, ProtoError> {
            let s = b
                .get(off..off + 8)
                .ok_or_else(|| ProtoError::Invalid("truncated u64".into()))?;
            Ok(u64::from_be_bytes(s.try_into().unwrap()))
        };
        let take_u32 = |b: &[u8], off: usize| -> Result<u32, ProtoError> {
            let s = b
                .get(off..off + 4)
                .ok_or_else(|| ProtoError::Invalid("truncated u32".into()))?;
            Ok(u32::from_be_bytes(s.try_into().unwrap()))
        };
        let take_u16 = |b: &[u8], off: usize| -> Result<u16, ProtoError> {
            let s = b
                .get(off..off + 2)
                .ok_or_else(|| ProtoError::Invalid("truncated u16".into()))?;
            Ok(u16::from_be_bytes(s.try_into().unwrap()))
        };

        match kind {
            1 => {
                let seq = take_u64(rest, 0)?;
                let stream_id = take_u32(rest, 8)?;
                let len = take_u16(rest, 12)? as usize;
                let bytes = rest
                    .get(14..14 + len)
                    .ok_or_else(|| ProtoError::Invalid("truncated Open target".into()))?;
                let target = String::from_utf8(bytes.to_vec())
                    .map_err(|_| ProtoError::Invalid("non-UTF8 target".into()))?;
                Ok(Self::Open {
                    seq,
                    stream_id,
                    target,
                })
            }
            2 => Ok(Self::OpenOk {
                seq: take_u64(rest, 0)?,
                stream_id: take_u32(rest, 8)?,
            }),
            3 => {
                let seq = take_u64(rest, 0)?;
                let stream_id = take_u32(rest, 8)?;
                let len = take_u16(rest, 12)? as usize;
                let bytes = rest
                    .get(14..14 + len)
                    .ok_or_else(|| ProtoError::Invalid("truncated OpenErr".into()))?;
                Ok(Self::OpenErr {
                    seq,
                    stream_id,
                    message: String::from_utf8_lossy(bytes).to_string(),
                })
            }
            4 => {
                let seq = take_u64(rest, 0)?;
                let stream_id = take_u32(rest, 8)?;
                let len = take_u16(rest, 12)? as usize;
                let bytes = rest
                    .get(14..14 + len)
                    .ok_or_else(|| ProtoError::Invalid("truncated Data".into()))?;
                Ok(Self::Data {
                    seq,
                    stream_id,
                    payload: bytes.to_vec(),
                })
            }
            5 => Ok(Self::Fin {
                seq: take_u64(rest, 0)?,
                stream_id: take_u32(rest, 8)?,
            }),
            6 => Ok(Self::Rst {
                seq: take_u64(rest, 0)?,
                stream_id: take_u32(rest, 8)?,
            }),
            7 => Ok(Self::Ack {
                ack_seq: take_u64(rest, 0)?,
            }),
            8 => Ok(Self::CarrierRetire {
                carrier_id: take_u32(rest, 0)?,
            }),
            9 => Ok(Self::Ping {
                ts: take_u64(rest, 0)?,
            }),
            10 => Ok(Self::Pong {
                ts: take_u64(rest, 0)?,
            }),
            _ => Err(ProtoError::Invalid(format!("unknown frame kind {kind}"))),
        }
    }
}

pub struct CarrierTx {
    key: [u8; 32],
    dir: u8,
    counter: u64,
}

pub struct CarrierRx {
    key: [u8; 32],
    dir: u8,
    counter: u64,
}

impl CarrierTx {
    pub fn new(session_key: &[u8; 32], carrier_id: u32, dir: u8) -> Self {
        Self {
            key: derive_frame_key(session_key, carrier_id, dir),
            dir,
            counter: 0,
        }
    }

    pub async fn write_frame<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        frame: &Frame,
    ) -> Result<usize, ProtoError> {
        let plain = frame.encode_plain(true)?;
        let nonce = make_frame_nonce(self.dir, self.counter)?;
        self.counter += 1;

        let ct = seal_aead(&self.key, &nonce, &[], &plain)?;
        let len_u16 = u16::try_from(ct.len())
            .map_err(|_| ProtoError::Invalid("ciphertext frame overflow".into()))?;
        let mut wire = Vec::with_capacity(2 + ct.len());
        wire.extend_from_slice(&len_u16.to_be_bytes());
        wire.extend_from_slice(&ct);
        writer.write_all(&wire).await?;
        Ok(wire.len())
    }
}

impl CarrierRx {
    pub fn new(session_key: &[u8; 32], carrier_id: u32, dir: u8) -> Self {
        Self {
            key: derive_frame_key(session_key, carrier_id, dir),
            dir,
            counter: 0,
        }
    }

    pub async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        first_byte: Option<u8>,
    ) -> Result<(Frame, usize), ProtoError> {
        let len_bytes = match first_byte {
            Some(b0) => {
                let mut b1 = [0u8; 1];
                reader.read_exact(&mut b1).await?;
                [b0, b1[0]]
            }
            None => {
                let mut len_buf = [0u8; 2];
                reader.read_exact(&mut len_buf).await?;
                len_buf
            }
        };
        let ct_len = u16::from_be_bytes(len_bytes) as usize;
        if ct_len < 16 || ct_len > MAX_FRAME_PLAINTEXT + 64 {
            return Err(ProtoError::Invalid("invalid frame length".into()));
        }
        let mut ct = vec![0u8; ct_len];
        reader.read_exact(&mut ct).await?;

        let nonce = make_frame_nonce(self.dir, self.counter)?;
        self.counter += 1;

        let plain = open_aead(&self.key, &nonce, &[], &ct)?;
        let frame = Frame::decode_plain(&plain)?;
        Ok((frame, 2 + ct_len))
    }
}
