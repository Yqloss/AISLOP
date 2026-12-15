use alloc::vec::Vec;

use crate::error::VelvetError;

/// Maximum wire frame size (1 MiB per PROTOCOL.md section 8).
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

pub const FRAME_REGISTER: u8 = 0x01;
pub const FRAME_SEND: u8 = 0x02;
pub const FRAME_DELIVER: u8 = 0x03;
pub const FRAME_ACK: u8 = 0x04;
pub const FRAME_PING: u8 = 0x05;
pub const FRAME_PONG: u8 = 0x06;
pub const FRAME_DEADDROP_PUT: u8 = 0x07;
pub const FRAME_DEADDROP_GET: u8 = 0x08;
pub const FRAME_DEADDROP_DATA: u8 = 0x09;
pub const FRAME_RELAY_INFO_REQ: u8 = 0x0A;
pub const FRAME_RELAY_INFO_RESP: u8 = 0x0B;
pub const FRAME_PUBLISH_BUNDLE: u8 = 0x0C;
pub const FRAME_FETCH_BUNDLE: u8 = 0x0D;
pub const FRAME_BUNDLE_RESP: u8 = 0x0E;
pub const FRAME_ONION_SEND: u8 = 0x0F;

pub const ACK_OK: u8 = 0x00;
pub const ACK_QUEUED: u8 = 0x01;
pub const ACK_ERR: u8 = 0x02;

/// All 15 VL1 blind relay wire frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Register {
        mailbox_id: [u8; 32],
    },
    Send {
        dest_mailbox_id: [u8; 32],
        ttl_secs: u32,
        blob: Vec<u8>,
    },
    Deliver {
        msg_id: u64,
        timestamp_ms: u64,
        blob: Vec<u8>,
    },
    Ack {
        msg_id: u64,
        status: u8,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    DeadDropPut {
        drop_hash: [u8; 32],
        ttl_secs: u32,
        blob: Vec<u8>,
    },
    DeadDropGet {
        drop_hash: [u8; 32],
    },
    DeadDropData {
        blob: Option<Vec<u8>>,
    },
    RelayInfoReq,
    RelayInfoResp {
        relay_pub: [u8; 32],
        active_mailboxes: u32,
        queued_blobs: u32,
    },
    PublishBundle {
        mailbox_id: [u8; 32],
        ik_pub: [u8; 32],
        spk_pub: [u8; 32],
    },
    FetchBundle {
        mailbox_id: [u8; 32],
    },
    BundleResp {
        bundle: Option<([u8; 32], [u8; 32])>,
    },
    OnionSend {
        blob: Vec<u8>,
    },
}

fn read_array32(slice: &[u8]) -> Result<[u8; 32], VelvetError> {
    if slice.len() < 32 {
        return Err(VelvetError::InvalidLength);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&slice[..32]);
    Ok(out)
}

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Frame::Register { mailbox_id } => {
                let mut out = Vec::with_capacity(33);
                out.push(FRAME_REGISTER);
                out.extend_from_slice(mailbox_id);
                out
            }
            Frame::Send {
                dest_mailbox_id,
                ttl_secs,
                blob,
            } => {
                let mut out = Vec::with_capacity(1 + 32 + 4 + blob.len());
                out.push(FRAME_SEND);
                out.extend_from_slice(dest_mailbox_id);
                out.extend_from_slice(&ttl_secs.to_be_bytes());
                out.extend_from_slice(blob);
                out
            }
            Frame::Deliver {
                msg_id,
                timestamp_ms,
                blob,
            } => {
                let mut out = Vec::with_capacity(1 + 8 + 8 + blob.len());
                out.push(FRAME_DELIVER);
                out.extend_from_slice(&msg_id.to_be_bytes());
                out.extend_from_slice(&timestamp_ms.to_be_bytes());
                out.extend_from_slice(blob);
                out
            }
            Frame::Ack { msg_id, status } => {
                let mut out = Vec::with_capacity(10);
                out.push(FRAME_ACK);
                out.extend_from_slice(&msg_id.to_be_bytes());
                out.push(*status);
                out
            }
            Frame::Ping { nonce } => {
                let mut out = Vec::with_capacity(9);
                out.push(FRAME_PING);
                out.extend_from_slice(&nonce.to_be_bytes());
                out
            }
            Frame::Pong { nonce } => {
                let mut out = Vec::with_capacity(9);
                out.push(FRAME_PONG);
                out.extend_from_slice(&nonce.to_be_bytes());
                out
            }
            Frame::DeadDropPut {
                drop_hash,
                ttl_secs,
                blob,
            } => {
                let mut out = Vec::with_capacity(1 + 32 + 4 + blob.len());
                out.push(FRAME_DEADDROP_PUT);
                out.extend_from_slice(drop_hash);
                out.extend_from_slice(&ttl_secs.to_be_bytes());
                out.extend_from_slice(blob);
                out
            }
            Frame::DeadDropGet { drop_hash } => {
                let mut out = Vec::with_capacity(33);
                out.push(FRAME_DEADDROP_GET);
                out.extend_from_slice(drop_hash);
                out
            }
            Frame::DeadDropData { blob } => match blob {
                Some(b) => {
                    let mut out = Vec::with_capacity(2 + b.len());
                    out.push(FRAME_DEADDROP_DATA);
                    out.push(1);
                    out.extend_from_slice(b);
                    out
                }
                None => alloc::vec![FRAME_DEADDROP_DATA, 0],
            },
            Frame::RelayInfoReq => alloc::vec![FRAME_RELAY_INFO_REQ],
            Frame::RelayInfoResp {
                relay_pub,
                active_mailboxes,
                queued_blobs,
            } => {
                let mut out = Vec::with_capacity(1 + 32 + 4 + 4);
                out.push(FRAME_RELAY_INFO_RESP);
                out.extend_from_slice(relay_pub);
                out.extend_from_slice(&active_mailboxes.to_be_bytes());
                out.extend_from_slice(&queued_blobs.to_be_bytes());
                out
            }
            Frame::PublishBundle {
                mailbox_id,
                ik_pub,
                spk_pub,
            } => {
                let mut out = Vec::with_capacity(1 + 96);
                out.push(FRAME_PUBLISH_BUNDLE);
                out.extend_from_slice(mailbox_id);
                out.extend_from_slice(ik_pub);
                out.extend_from_slice(spk_pub);
                out
            }
            Frame::FetchBundle { mailbox_id } => {
                let mut out = Vec::with_capacity(33);
                out.push(FRAME_FETCH_BUNDLE);
                out.extend_from_slice(mailbox_id);
                out
            }
            Frame::BundleResp { bundle } => match bundle {
                Some((ik_pub, spk_pub)) => {
                    let mut out = Vec::with_capacity(2 + 64);
                    out.push(FRAME_BUNDLE_RESP);
                    out.push(1);
                    out.extend_from_slice(ik_pub);
                    out.extend_from_slice(spk_pub);
                    out
                }
                None => alloc::vec![FRAME_BUNDLE_RESP, 0],
            },
            Frame::OnionSend { blob } => {
                let mut out = Vec::with_capacity(1 + blob.len());
                out.push(FRAME_ONION_SEND);
                out.extend_from_slice(blob);
                out
            }
        }
    }

    pub fn decode(data: &[u8]) -> Result<Self, VelvetError> {
        if data.is_empty() || data.len() > MAX_FRAME_LEN {
            return Err(VelvetError::InvalidLength);
        }
        let body = &data[1..];
        match data[0] {
            FRAME_REGISTER => {
                if body.len() != 32 {
                    return Err(VelvetError::InvalidLength);
                }
                Ok(Frame::Register {
                    mailbox_id: read_array32(body)?,
                })
            }
            FRAME_SEND => {
                if body.len() < 36 {
                    return Err(VelvetError::InvalidLength);
                }
                let dest_mailbox_id = read_array32(&body[..32])?;
                let ttl_secs = u32::from_be_bytes([body[32], body[33], body[34], body[35]]);
                Ok(Frame::Send {
                    dest_mailbox_id,
                    ttl_secs,
                    blob: body[36..].to_vec(),
                })
            }
            FRAME_DELIVER => {
                if body.len() < 16 {
                    return Err(VelvetError::InvalidLength);
                }
                let msg_id = u64::from_be_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                let timestamp_ms = u64::from_be_bytes([
                    body[8], body[9], body[10], body[11], body[12], body[13], body[14], body[15],
                ]);
                Ok(Frame::Deliver {
                    msg_id,
                    timestamp_ms,
                    blob: body[16..].to_vec(),
                })
            }
            FRAME_ACK => {
                if body.len() != 9 {
                    return Err(VelvetError::InvalidLength);
                }
                let msg_id = u64::from_be_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                Ok(Frame::Ack {
                    msg_id,
                    status: body[8],
                })
            }
            FRAME_PING => {
                if body.len() != 8 {
                    return Err(VelvetError::InvalidLength);
                }
                let nonce = u64::from_be_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                Ok(Frame::Ping { nonce })
            }
            FRAME_PONG => {
                if body.len() != 8 {
                    return Err(VelvetError::InvalidLength);
                }
                let nonce = u64::from_be_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                Ok(Frame::Pong { nonce })
            }
            FRAME_DEADDROP_PUT => {
                if body.len() < 36 {
                    return Err(VelvetError::InvalidLength);
                }
                let drop_hash = read_array32(&body[..32])?;
                let ttl_secs = u32::from_be_bytes([body[32], body[33], body[34], body[35]]);
                Ok(Frame::DeadDropPut {
                    drop_hash,
                    ttl_secs,
                    blob: body[36..].to_vec(),
                })
            }
            FRAME_DEADDROP_GET => {
                if body.len() != 32 {
                    return Err(VelvetError::InvalidLength);
                }
                Ok(Frame::DeadDropGet {
                    drop_hash: read_array32(body)?,
                })
            }
            FRAME_DEADDROP_DATA => {
                if body.is_empty() {
                    return Err(VelvetError::InvalidLength);
                }
                match body[0] {
                    0 => Ok(Frame::DeadDropData { blob: None }),
                    1 => Ok(Frame::DeadDropData {
                        blob: Some(body[1..].to_vec()),
                    }),
                    _ => Err(VelvetError::InvalidInput),
                }
            }
            FRAME_RELAY_INFO_REQ => {
                if !body.is_empty() {
                    return Err(VelvetError::InvalidLength);
                }
                Ok(Frame::RelayInfoReq)
            }
            FRAME_RELAY_INFO_RESP => {
                if body.len() != 40 {
                    return Err(VelvetError::InvalidLength);
                }
                let relay_pub = read_array32(&body[..32])?;
                let active_mailboxes =
                    u32::from_be_bytes([body[32], body[33], body[34], body[35]]);
                let queued_blobs = u32::from_be_bytes([body[36], body[37], body[38], body[39]]);
                Ok(Frame::RelayInfoResp {
                    relay_pub,
                    active_mailboxes,
                    queued_blobs,
                })
            }
            FRAME_PUBLISH_BUNDLE => {
                if body.len() != 96 {
                    return Err(VelvetError::InvalidLength);
                }
                Ok(Frame::PublishBundle {
                    mailbox_id: read_array32(&body[0..32])?,
                    ik_pub: read_array32(&body[32..64])?,
                    spk_pub: read_array32(&body[64..96])?,
                })
            }
            FRAME_FETCH_BUNDLE => {
                if body.len() != 32 {
                    return Err(VelvetError::InvalidLength);
                }
                Ok(Frame::FetchBundle {
                    mailbox_id: read_array32(body)?,
                })
            }
            FRAME_BUNDLE_RESP => {
                if body.is_empty() {
                    return Err(VelvetError::InvalidLength);
                }
                match body[0] {
                    0 => Ok(Frame::BundleResp { bundle: None }),
                    1 => {
                        if body.len() != 65 {
                            return Err(VelvetError::InvalidLength);
                        }
                        Ok(Frame::BundleResp {
                            bundle: Some((read_array32(&body[1..33])?, read_array32(&body[33..65])?)),
                        })
                    }
                    _ => Err(VelvetError::InvalidInput),
                }
            }
            FRAME_ONION_SEND => Ok(Frame::OnionSend {
                blob: body.to_vec(),
            }),
            _ => Err(VelvetError::UnsupportedCommand),
        }
    }
}

/// Write a TCP-framed VL1 frame (`u32_be(len) || frame`).
#[cfg(feature = "std")]
pub fn write_tcp_frame<W: std::io::Write>(writer: &mut W, frame: &Frame) -> std::io::Result<()> {
    let encoded = frame.encode();
    if encoded.len() > MAX_FRAME_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "frame exceeds 1 MiB limit",
        ));
    }
    let len_be = (encoded.len() as u32).to_be_bytes();
    writer.write_all(&len_be)?;
    writer.write_all(&encoded)?;
    writer.flush()
}

/// Read a TCP-framed VL1 frame (`u32_be(len) || frame`).
#[cfg(feature = "std")]
pub fn read_tcp_frame<R: std::io::Read>(reader: &mut R) -> std::io::Result<Frame> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid VL1 frame length",
        ));
    }
    let mut buf = alloc::vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Frame::decode(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, alloc::format!("{e}")))
}
