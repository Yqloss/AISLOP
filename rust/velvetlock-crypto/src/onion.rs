use alloc::string::String;
use alloc::vec::Vec;

use crate::aead::{aead_decrypt, aead_encrypt};
use crate::error::VelvetError;
use crate::kdf::hkdf_sha256_array;
use crate::x25519::{x25519, x25519_public_from_private};
use crate::zeroize::zeroize;

pub const ONION_MAGIC: &[u8; 4] = b"VL1O";
pub const ONION_CMD_FORWARD: u8 = 0x01;
pub const ONION_CMD_DELIVER: u8 = 0x02;

/// Decrypted inner command of one `VL1O` onion routing layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnionLayer {
    Forward {
        next_addr: String,
        inner_blob: Vec<u8>,
    },
    Deliver {
        dest_mailbox: [u8; 32],
        inner_blob: Vec<u8>,
    },
}

fn derive_onion_keys(
    eph_pub: &[u8; 32],
    relay_pub: &[u8; 32],
    shared: &[u8; 32],
) -> ([u8; 32], [u8; 12]) {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pub);
    salt[32..].copy_from_slice(relay_pub);
    let mut okm = hkdf_sha256_array::<44>(&salt, shared, b"VL1:ONION_HOP");
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..44]);
    zeroize(&mut okm);
    (key, nonce)
}

fn encode_layer(layer: &OnionLayer) -> Result<Vec<u8>, VelvetError> {
    match layer {
        OnionLayer::Forward {
            next_addr,
            inner_blob,
        } => {
            let addr_bytes = next_addr.as_bytes();
            let addr_len = u8::try_from(addr_bytes.len()).map_err(|_| VelvetError::InvalidLength)?;
            let mut out = Vec::with_capacity(2 + addr_bytes.len() + inner_blob.len());
            out.push(ONION_CMD_FORWARD);
            out.push(addr_len);
            out.extend_from_slice(addr_bytes);
            out.extend_from_slice(inner_blob);
            Ok(out)
        }
        OnionLayer::Deliver {
            dest_mailbox,
            inner_blob,
        } => {
            let mut out = Vec::with_capacity(33 + inner_blob.len());
            out.push(ONION_CMD_DELIVER);
            out.extend_from_slice(dest_mailbox);
            out.extend_from_slice(inner_blob);
            Ok(out)
        }
    }
}

/// Deterministically wrap one `VL1O` onion hop using a caller-supplied ephemeral private key.
pub fn onion_wrap_deterministic(
    eph_priv: &[u8; 32],
    relay_pub: &[u8; 32],
    layer: &OnionLayer,
) -> Result<Vec<u8>, VelvetError> {
    let inner = encode_layer(layer)?;
    let eph_pub = x25519_public_from_private(eph_priv);
    let mut shared = x25519(eph_priv, relay_pub)?;
    let (mut key, mut nonce) = derive_onion_keys(&eph_pub, relay_pub, &shared);
    zeroize(&mut shared);

    let mut aad = [0u8; 36];
    aad[0..4].copy_from_slice(ONION_MAGIC);
    aad[4..36].copy_from_slice(&eph_pub);

    let ct = aead_encrypt(&key, &nonce, &aad, &inner);
    zeroize(&mut key);
    zeroize(&mut nonce);

    let mut out = Vec::with_capacity(4 + 32 + ct.len());
    out.extend_from_slice(ONION_MAGIC);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Wrap one `VL1O` onion hop using a fresh CSPRNG ephemeral X25519 keypair.
#[cfg(feature = "std")]
pub fn onion_wrap(relay_pub: &[u8; 32], layer: &OnionLayer) -> Result<Vec<u8>, VelvetError> {
    let mut eph_priv = crate::rng::random_array::<32>()?;
    let res = onion_wrap_deterministic(&eph_priv, relay_pub, layer);
    zeroize(&mut eph_priv);
    res
}

/// Wrap a `VL1S` blob across a multi-hop route `[entry, ..., exit]` (ordered entry -> exit).
/// Each tuple is `(relay_tcp_addr, relay_x25519_pub)`.
#[cfg(feature = "std")]
pub fn onion_wrap_route(
    hops: &[(&str, [u8; 32])],
    dest_mailbox: &[u8; 32],
    sealed_blob: &[u8],
) -> Result<Vec<u8>, VelvetError> {
    if hops.is_empty() {
        return Err(VelvetError::InvalidInput);
    }
    let last_idx = hops.len() - 1;
    let mut current = onion_wrap(
        &hops[last_idx].1,
        &OnionLayer::Deliver {
            dest_mailbox: *dest_mailbox,
            inner_blob: sealed_blob.to_vec(),
        },
    )?;

    for i in (0..last_idx).rev() {
        current = onion_wrap(
            &hops[i].1,
            &OnionLayer::Forward {
                next_addr: String::from(hops[i + 1].0),
                inner_blob: current,
            },
        )?;
    }

    Ok(current)
}

/// Unwrap one `VL1O` onion layer at a relay holding `(relay_priv, relay_pub)`.
pub fn onion_unwrap(
    relay_priv: &[u8; 32],
    relay_pub: &[u8; 32],
    blob: &[u8],
) -> Result<OnionLayer, VelvetError> {
    if blob.len() < 4 + 32 + 16 {
        return Err(VelvetError::InvalidLength);
    }
    if &blob[0..4] != ONION_MAGIC {
        return Err(VelvetError::InvalidMagic);
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&blob[4..36]);

    let mut shared = x25519(relay_priv, &eph_pub)?;
    let (mut key, mut nonce) = derive_onion_keys(&eph_pub, relay_pub, &shared);
    zeroize(&mut shared);

    let mut aad = [0u8; 36];
    aad[0..4].copy_from_slice(ONION_MAGIC);
    aad[4..36].copy_from_slice(&eph_pub);

    let inner = aead_decrypt(&key, &nonce, &aad, &blob[36..]);
    zeroize(&mut key);
    zeroize(&mut nonce);

    let inner = inner?;
    if inner.is_empty() {
        return Err(VelvetError::InvalidLength);
    }
    match inner[0] {
        ONION_CMD_FORWARD => {
            if inner.len() < 2 {
                return Err(VelvetError::InvalidLength);
            }
            let addr_len = inner[1] as usize;
            if inner.len() < 2 + addr_len {
                return Err(VelvetError::InvalidLength);
            }
            let next_addr = core::str::from_utf8(&inner[2..2 + addr_len])
                .map_err(|_| VelvetError::InvalidUtf8)?;
            Ok(OnionLayer::Forward {
                next_addr: String::from(next_addr),
                inner_blob: inner[2 + addr_len..].to_vec(),
            })
        }
        ONION_CMD_DELIVER => {
            if inner.len() < 33 {
                return Err(VelvetError::InvalidLength);
            }
            let mut dest_mailbox = [0u8; 32];
            dest_mailbox.copy_from_slice(&inner[1..33]);
            Ok(OnionLayer::Deliver {
                dest_mailbox,
                inner_blob: inner[33..].to_vec(),
            })
        }
        _ => Err(VelvetError::UnsupportedCommand),
    }
}
