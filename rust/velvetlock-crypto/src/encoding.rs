use alloc::string::String;
use alloc::vec::Vec;

use crate::error::VelvetError;

const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

pub fn hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX_CHARS[(b >> 4) as usize] as char);
        out.push(HEX_CHARS[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_val(b: u8) -> Result<u8, VelvetError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(VelvetError::InvalidHex),
    }
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, VelvetError> {
    let bytes = s.trim().as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(VelvetError::InvalidHex);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

pub fn hex_decode_array<const N: usize>(s: &str) -> Result<[u8; N], VelvetError> {
    let v = hex_decode(s)?;
    if v.len() != N {
        return Err(VelvetError::InvalidLength);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };

        out.push(B64_TABLE[(b0 >> 2) as usize] as char);
        out.push(B64_TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < data.len() {
            out.push(B64_TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(B64_TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn b64_val(b: u8) -> Result<u8, VelvetError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(VelvetError::InvalidBase64),
    }
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>, VelvetError> {
    let clean: Vec<u8> = s
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if clean.len() % 4 != 0 {
        return Err(VelvetError::InvalidBase64);
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let mut i = 0;
    while i < clean.len() {
        let c0 = clean[i];
        let c1 = clean[i + 1];
        let c2 = clean[i + 2];
        let c3 = clean[i + 3];

        let v0 = b64_val(c0)?;
        let v1 = b64_val(c1)?;
        out.push((v0 << 2) | (v1 >> 4));

        if c2 != b'=' {
            let v2 = b64_val(c2)?;
            out.push((v1 << 4) | (v2 >> 2));
            if c3 != b'=' {
                let v3 = b64_val(c3)?;
                out.push((v2 << 6) | v3);
            } else if i + 4 != clean.len() {
                return Err(VelvetError::InvalidBase64);
            }
        } else {
            if c3 != b'=' || i + 4 != clean.len() {
                return Err(VelvetError::InvalidBase64);
            }
        }

        i += 4;
    }

    Ok(out)
}

pub const ARMOR_BEGIN: &str = "-----BEGIN VELVETLOCK MESSAGE-----";
pub const ARMOR_END: &str = "-----END VELVETLOCK MESSAGE-----";

/// Encode a `VL1S` blob into VelvetLock ASCII Armor.
pub fn armor_encode(blob: &[u8]) -> String {
    let b64 = base64_encode(blob);
    let mut out = String::with_capacity(ARMOR_BEGIN.len() + ARMOR_END.len() + b64.len() + 4);
    out.push_str(ARMOR_BEGIN);
    out.push('\n');
    out.push_str(&b64);
    out.push('\n');
    out.push_str(ARMOR_END);
    out
}

/// Decode VelvetLock ASCII Armor back into raw bytes.
pub fn armor_decode(text: &str) -> Result<Vec<u8>, VelvetError> {
    let start_pos = text.find(ARMOR_BEGIN).ok_or(VelvetError::InvalidMagic)?;
    let body_start = start_pos + ARMOR_BEGIN.len();
    let rest = &text[body_start..];
    let end_pos = rest.find(ARMOR_END).ok_or(VelvetError::InvalidMagic)?;
    let body = &rest[..end_pos];
    base64_decode(body)
}

const ZW_FRAME: char = '\u{2060}';
const ZW_BITS: [char; 4] = ['\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}'];

/// Hide `data` inside `cover` text using VL1 zero-width steganography:
/// 2-bit symbols (`00=\u200B`, `01=\u200C`, `10=\u200D`, `11=\uFEFF`) framed by `\u2060`,
/// inserted right after the first Unicode code point of `cover`.
pub fn stego_encode(cover: &str, data: &[u8]) -> String {
    let mut out = String::with_capacity(cover.len() + data.len() * 12 + 6);
    let mut chars = cover.chars();
    if let Some(first) = chars.next() {
        out.push(first);
    }
    out.push(ZW_FRAME);
    for &b in data {
        out.push(ZW_BITS[((b >> 6) & 0x03) as usize]);
        out.push(ZW_BITS[((b >> 4) & 0x03) as usize]);
        out.push(ZW_BITS[((b >> 2) & 0x03) as usize]);
        out.push(ZW_BITS[(b & 0x03) as usize]);
    }
    out.push(ZW_FRAME);
    for c in chars {
        out.push(c);
    }
    out
}

/// Reveal hidden bytes from a VL1 zero-width steganography string.
pub fn stego_decode(text: &str) -> Result<Vec<u8>, VelvetError> {
    let mut parts = text.split(ZW_FRAME);
    let _prefix = parts.next();
    let payload_str = parts.next().ok_or(VelvetError::InvalidInput)?;
    // Ensure a closing `\u{2060}` delimiter was present
    if parts.next().is_none() {
        return Err(VelvetError::InvalidInput);
    }

    let mut symbols = Vec::new();
    for ch in payload_str.chars() {
        let bits: u8 = match ch {
            '\u{200B}' => 0,
            '\u{200C}' => 1,
            '\u{200D}' => 2,
            '\u{FEFF}' => 3,
            _ => return Err(VelvetError::InvalidInput),
        };
        symbols.push(bits);
    }

    if symbols.len() % 4 != 0 {
        return Err(VelvetError::InvalidLength);
    }

    let mut out = Vec::with_capacity(symbols.len() / 4);
    let mut i = 0;
    while i < symbols.len() {
        let byte = (symbols[i] << 6) | (symbols[i + 1] << 4) | (symbols[i + 2] << 2) | symbols[i + 3];
        out.push(byte);
        i += 4;
    }
    Ok(out)
}
