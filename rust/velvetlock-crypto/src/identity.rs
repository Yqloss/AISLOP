use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(feature = "std")]
use crate::error::VelvetError;
use crate::kdf::hkdf_sha256_array;
use crate::sha256::sha256_chunks;
use crate::x25519::x25519_public_from_private;
use crate::zeroize::zeroize;

/// Canonical 32-entry visual SAS emoji table defined in VL1 PROTOCOL.md.
pub const EMOJI_TABLE: [&str; 32] = [
    "🔒", "🦊", "🌙", "🌹", "⚡", "🍓", "🦋", "💎",
    "🔥", "❄️", "🐱", "🐰", "🎀", "🍒", "🌌", "🔮",
    "🗝️", "🛡️", "🎧", "🌸", "🕊️", "🖤", "💫", "🍷",
    "🧸", "🎭", "👑", "🌊", "🍀", "🦄", "💌", "🔔",
];

/// X25519 keypair whose private scalar is automatically zeroized on Drop.
#[derive(Clone)]
pub struct KeyPair {
    pub priv_key: [u8; 32],
    pub pub_key: [u8; 32],
}

impl KeyPair {
    pub fn from_private(priv_key: [u8; 32]) -> Self {
        let pub_key = x25519_public_from_private(&priv_key);
        Self { priv_key, pub_key }
    }

    #[cfg(feature = "std")]
    pub fn generate() -> Result<Self, VelvetError> {
        let priv_key = crate::rng::random_array::<32>()?;
        Ok(Self::from_private(priv_key))
    }
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        zeroize(&mut self.priv_key);
    }
}

/// Blinded 32-byte Mailbox ID: `SHA-256("VL1:MAILBOX:" || IK_pub)`.
pub fn mailbox_id(ik_pub: &[u8; 32]) -> [u8; 32] {
    sha256_chunks(&[b"VL1:MAILBOX:", ik_pub])
}

/// Combined 60-digit numeric Safety Number and 8-emoji visual SAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyNumber {
    pub numeric: String,
    pub emojis: [&'static str; 8],
}

/// Compute symmetric VL1 Safety Number (60 digits, 12x5 space-separated) and 8-emoji SAS.
pub fn safety_number(ik_a: &[u8; 32], ik_b: &[u8; 32]) -> SafetyNumber {
    let (first, second) = if ik_a <= ik_b {
        (ik_a, ik_b)
    } else {
        (ik_b, ik_a)
    };

    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(first);
    combined[32..].copy_from_slice(second);

    let buf = hkdf_sha256_array::<48>(&[], &combined, b"VL1:SAFETY_NUM");
    let mut groups = Vec::with_capacity(12);
    for g in 0..12 {
        let val = u32::from_be_bytes([
            buf[g * 4],
            buf[g * 4 + 1],
            buf[g * 4 + 2],
            buf[g * 4 + 3],
        ]) % 100_000;
        groups.push(format!("{:05}", val));
    }

    let ebuf = sha256_chunks(&[b"VL1:SAFETY_EMOJI:", &combined]);
    let mut emojis = [""; 8];
    for i in 0..8 {
        emojis[i] = EMOJI_TABLE[(ebuf[i] % 32) as usize];
    }

    SafetyNumber {
        numeric: groups.join(" "),
        emojis,
    }
}
