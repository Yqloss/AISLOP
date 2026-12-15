use alloc::vec::Vec;

use crate::aead::{aead_decrypt, aead_encrypt};
use crate::error::VelvetError;
use crate::kdf::pbkdf2_hmac_sha256_into;
use crate::zeroize::zeroize;

pub const VAULT_MAGIC: &[u8; 4] = b"VL1V";
pub const DEFAULT_VAULT_ITERATIONS: u32 = 100_000;

/// Encrypt a local vault blob (`VL1V`) using explicit salt, iterations, and nonce.
pub fn vault_encrypt_with_params(
    password: &[u8],
    salt: &[u8; 16],
    iterations: u32,
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, VelvetError> {
    if iterations == 0 {
        return Err(VelvetError::InvalidInput);
    }
    let mut key = [0u8; 32];
    pbkdf2_hmac_sha256_into(password, salt, iterations, &mut key)?;

    let mut header = [0u8; 36];
    header[0..4].copy_from_slice(VAULT_MAGIC);
    header[4..20].copy_from_slice(salt);
    header[20..24].copy_from_slice(&iterations.to_be_bytes());
    header[24..36].copy_from_slice(nonce);

    let ct = aead_encrypt(&key, nonce, &header, plaintext);
    zeroize(&mut key);

    let mut out = Vec::with_capacity(36 + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Encrypt a local vault blob (`VL1V`) with fresh CSPRNG salt and nonce.
#[cfg(feature = "std")]
pub fn vault_encrypt(
    password: &[u8],
    iterations: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, VelvetError> {
    let salt = crate::rng::random_array::<16>()?;
    let nonce = crate::rng::random_array::<12>()?;
    vault_encrypt_with_params(password, &salt, iterations, &nonce, plaintext)
}

/// Decrypt a `VL1V` encrypted local vault blob.
pub fn vault_decrypt(password: &[u8], blob: &[u8]) -> Result<Vec<u8>, VelvetError> {
    if blob.len() < 36 + 16 {
        return Err(VelvetError::InvalidLength);
    }
    if &blob[0..4] != VAULT_MAGIC {
        return Err(VelvetError::InvalidMagic);
    }
    let salt = &blob[4..20];
    let iterations = u32::from_be_bytes([blob[20], blob[21], blob[22], blob[23]]);
    if iterations == 0 {
        return Err(VelvetError::InvalidInput);
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[24..36]);

    let mut key = [0u8; 32];
    pbkdf2_hmac_sha256_into(password, salt, iterations, &mut key)?;

    let res = aead_decrypt(&key, &nonce, &blob[0..36], &blob[36..]);
    zeroize(&mut key);
    res
}
