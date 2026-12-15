use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use velvetlock_crypto::base64_encode;
use velvetlock_crypto::wire::{write_tcp_frame, Frame, MAX_FRAME_LEN};

use crate::sha1::sha1;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Compute RFC 6455 `Sec-WebSocket-Accept` header value from `Sec-WebSocket-Key`.
pub fn websocket_accept_key(sec_ws_key: &str) -> String {
    let mut input = String::with_capacity(sec_ws_key.len() + WS_GUID.len());
    input.push_str(sec_ws_key.trim());
    input.push_str(WS_GUID);
    base64_encode(&sha1(input.as_bytes()))
}

/// Write an unmasked RFC 6455 server-to-client WebSocket frame.
pub fn write_ws_frame<W: Write>(writer: &mut W, opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        header.push(len as u8);
    } else if len <= u16::MAX as usize {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Unified client sink supporting both raw TCP VL1 framing and RFC 6455 WebSocket binary framing.
pub enum TransportWriter {
    Tcp(TcpStream),
    Ws(TcpStream),
}

impl TransportWriter {
    pub fn send_vl1_frame(&mut self, frame: &Frame) -> io::Result<()> {
        match self {
            TransportWriter::Tcp(stream) => write_tcp_frame(stream, frame),
            TransportWriter::Ws(stream) => {
                let encoded = frame.encode();
                if encoded.len() > MAX_FRAME_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "VL1 frame exceeds 1 MiB limit",
                    ));
                }
                write_ws_frame(stream, 0x02, &encoded)
            }
        }
    }

    pub fn send_ws_control(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        match self {
            TransportWriter::Ws(stream) => write_ws_frame(stream, opcode, payload),
            TransportWriter::Tcp(_) => Ok(()),
        }
    }
}

/// Buffered reader over a `TcpStream` that preserves any leftover bytes from HTTP header parsing.
pub struct WsReader {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl WsReader {
    pub fn new(stream: TcpStream, initial_bytes: Vec<u8>) -> Self {
        Self {
            stream,
            buf: initial_bytes,
            pos: 0,
        }
    }

    fn read_exact_bytes(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut written = 0usize;
        while written < out.len() {
            if self.pos < self.buf.len() {
                let avail = self.buf.len() - self.pos;
                let take = (out.len() - written).min(avail);
                out[written..written + take]
                    .copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                written += take;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
            } else {
                let n = self.stream.read(&mut out[written..])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "websocket EOF",
                    ));
                }
                written += n;
            }
        }
        Ok(())
    }

    /// Read the next complete WebSocket binary message payload, transparently answering Ping/Close.
    /// Returns `Ok(None)` on clean Close frame or EOF.
    pub fn read_binary_message(
        &mut self,
        writer: &Arc<Mutex<TransportWriter>>,
    ) -> io::Result<Option<Vec<u8>>> {
        let mut message = Vec::new();
        let mut in_binary_fragment = false;

        loop {
            let mut hdr = [0u8; 2];
            match self.read_exact_bytes(&mut hdr) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            }

            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0f;
            let masked = (hdr[1] & 0x80) != 0;
            let len7 = (hdr[1] & 0x7f) as u64;

            let payload_len: usize = match len7 {
                0..=125 => len7 as usize,
                126 => {
                    let mut ext = [0u8; 2];
                    self.read_exact_bytes(&mut ext)?;
                    u16::from_be_bytes(ext) as usize
                }
                127 => {
                    let mut ext = [0u8; 8];
                    self.read_exact_bytes(&mut ext)?;
                    let v = u64::from_be_bytes(ext);
                    if v > MAX_FRAME_LEN as u64 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "websocket frame too large",
                        ));
                    }
                    v as usize
                }
                _ => unreachable!(),
            };

            if payload_len > MAX_FRAME_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket frame exceeds max limit",
                ));
            }

            let mask_key = if masked {
                let mut m = [0u8; 4];
                self.read_exact_bytes(&mut m)?;
                Some(m)
            } else {
                None
            };

            let mut payload = vec![0u8; payload_len];
            if payload_len > 0 {
                self.read_exact_bytes(&mut payload)?;
            }
            if let Some(m) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }

            match opcode {
                // Close
                0x08 => {
                    if let Ok(mut w) = writer.lock() {
                        let _ = w.send_ws_control(0x08, &[]);
                    }
                    return Ok(None);
                }
                // Ping -> reply Pong
                0x09 => {
                    let pong_payload = if payload.len() <= 125 {
                        &payload[..]
                    } else {
                        &payload[..125]
                    };
                    if let Ok(mut w) = writer.lock() {
                        let _ = w.send_ws_control(0x0A, pong_payload);
                    }
                }
                // Pong -> ignore
                0x0A => {}
                // Binary frame
                0x02 => {
                    if fin && !in_binary_fragment {
                        return Ok(Some(payload));
                    }
                    message.clear();
                    message.extend_from_slice(&payload);
                    in_binary_fragment = true;
                    if fin {
                        return Ok(Some(message));
                    }
                }
                // Continuation frame
                0x00 => {
                    if in_binary_fragment {
                        if message.len().saturating_add(payload.len()) > MAX_FRAME_LEN {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "reassembled websocket frame exceeds max limit",
                            ));
                        }
                        message.extend_from_slice(&payload);
                        if fin {
                            return Ok(Some(message));
                        }
                    }
                }
                // Text frame (ignored cleanly; VL1 uses binary frames)
                0x01 => {
                    in_binary_fragment = false;
                    message.clear();
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported websocket opcode",
                    ));
                }
            }
        }
    }
}
