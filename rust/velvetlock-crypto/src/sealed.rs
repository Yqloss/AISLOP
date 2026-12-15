use alloc::vec::Vec;

use crate::aead::{aead_decrypt, aead_encrypt};
use crate::error::VelvetError;
use crate::identity::mailbox_id;
use crate::kdf::hkdf_sha256_array;
use crate::padding::{pad_zero, unpad};
use crate::x25519::{x25519, x25519_public_from_private};
use crate::zeroize::zeroize;

pub const SEALED_MAGIC: &[u8; 4] = b"VL1S";
pub const SEALED_VERSION: u8 = 0x01;
pub const FLAG_X3DH_INIT: u8 = 0x01;
pub const FLAG_CHAFF: u8 = 0x02;

/// Unsealed VL1S inner envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedMessage {
    pub version: u8,
    pub flags: u8,
    pub sender_ik_pub: [u8; 32],
    pub payload: Vec<u8>,
}

impl SealedMessage {
    pub fn is_x3dh_init(&self) -> bool {
        (self.flags & FLAG_X3DH_INIT) != 0
    }

    pub fn is_chaff(&self) -> bool {
        (self.flags & FLAG_CHAFF) != 0
    }
}

fn derive_seal_keys(
    eph_pub: &[u8; 32],
    recipient_ik_pub: &[u8; 32],
    shared: &[u8; 32],
) -> ([u8; 32], [u8; 12]) {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pub);
    salt[32..].copy_from_slice(recipient_ik_pub);
    let mut okm = hkdf_sha256_array::<44>(&salt, shared, b"VL1:SEALED_SENDER");
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..44]);
    zeroize(&mut okm);
    (key, nonce)
}

fn build_seal_aad(eph_pub: &[u8; 32], recipient_ik_pub: &[u8; 32]) -> [u8; 68] {
    let mbox = mailbox_id(recipient_ik_pub);
    let mut aad = [0u8; 68];
    aad[0..4].copy_from_slice(SEALED_MAGIC);
    aad[4..36].copy_from_slice(eph_pub);
    aad[36..68].copy_from_slice(&mbox);
    aad
}

/// Deterministically seal a `VL1S` envelope using caller-supplied `eph_priv` and zero padding.
pub fn seal_envelope_deterministic(
    eph_priv: &[u8; 32],
    recipient_ik_pub: &[u8; 32],
    sender_ik_pub: &[u8; 32],
    flags: u8,
    inner_payload: &[u8],
) -> Result<Vec<u8>, VelvetError> {
    let mut inner = Vec::with_capacity(34 + inner_payload.len());
    inner.push(SEALED_VERSION);
    inner.push(flags);
    inner.extend_from_slice(sender_ik_pub);
    inner.extend_from_slice(inner_payload);

    let padded = pad_zero(&inner)?;
    seal_padded(eph_priv, recipient_ik_pub, &padded)
}

/// Seal a `VL1S` envelope with a fresh CSPRNG ephemeral X25519 keypair and random bucket padding.
#[cfg(feature = "std")]
pub fn seal_envelope(
    recipient_ik_pub: &[u8; 32],
    sender_ik_pub: &[u8; 32],
    flags: u8,
    inner_payload: &[u8],
) -> Result<Vec<u8>, VelvetError> {
    let mut inner = Vec::with_capacity(34 + inner_payload.len());
    inner.push(SEALED_VERSION);
    inner.push(flags);
    inner.extend_from_slice(sender_ik_pub);
    inner.extend_from_slice(inner_payload);

    let padded = crate::padding::pad_random(&inner)?;
    let mut eph_priv = crate::rng::random_array::<32>()?;
    let res = seal_padded(&eph_priv, recipient_ik_pub, &padded);
    zeroize(&mut eph_priv);
    res
}

fn seal_padded(
    eph_priv: &[u8; 32],
    recipient_ik_pub: &[u8; 32],
    padded_inner: &[u8],
) -> Result<Vec<u8>, VelvetError> {
    let eph_pub = x25519_public_from_private(eph_priv);
    let mut shared = x25519(eph_priv, recipient_ik_pub)?;
    let (mut key, mut nonce) = derive_seal_keys(&eph_pub, recipient_ik_pub, &shared);
    zeroize(&mut shared);

    let aad = build_seal_aad(&eph_pub, recipient_ik_pub);
    let ct = aead_encrypt(&key, &nonce, &aad, padded_inner);
    zeroize(&mut key);
    zeroize(&mut nonce);

    let mut blob = Vec::with_capacity(4 + 32 + ct.len());
    blob.extend_from_slice(SEALED_MAGIC);
    blob.extend_from_slice(&eph_pub);
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// Unseal a `VL1S` outer envelope using the recipient's Identity Keypair.
pub fn unseal_envelope(
    recipient_ik_priv: &[u8; 32],
    recipient_ik_pub: &[u8; 32],
    blob: &[u8],
) -> Result<SealedMessage, VelvetError> {
    if blob.len() < 4 + 32 + 16 {
        return Err(VelvetError::InvalidLength);
    }
    if &blob[0..4] != SEALED_MAGIC {
        return Err(VelvetError::InvalidMagic);
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&blob[4..36]);

    let mut shared = x25519(recipient_ik_priv, &eph_pub)?;
    let (mut key, mut nonce) = derive_seal_keys(&eph_pub, recipient_ik_pub, &shared);
    zeroize(&mut shared);

    let aad = build_seal_aad(&eph_pub, recipient_ik_pub);
    let padded = aead_decrypt(&key, &nonce, &aad, &blob[36..]);
    zeroize(&mut key);
    zeroize(&mut nonce);

    let padded = padded?;
    let inner = unpad(&padded)?;
    if inner.len() < 34 {
        return Err(VelvetError::InvalidLength);
    }
    if inner[0] != SEALED_VERSION {
        return Err(VelvetError::InvalidVersion);
    }

    let mut sender_ik_pub = [0u8; 32];
    sender_ik_pub.copy_from_slice(&inner[2..34]);

    Ok(SealedMessage {
        version: inner[0],
        flags: inner[1],
        sender_ik_pub,
        payload: inner[34..].to_vec(),
    })
}
