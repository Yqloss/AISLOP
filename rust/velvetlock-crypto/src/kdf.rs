use alloc::vec;
use alloc::vec::Vec;

use crate::error::VelvetError;
use crate::sha256::Sha256;
use crate::zeroize::zeroize;

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_chunks(key, &[data])
}

/// RFC 2104 HMAC-SHA256 over multiple input chunks.
pub fn hmac_sha256_chunks(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        let hashed = h.finalize();
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for c in chunks {
        inner.update(c);
    }
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let mac = outer.finalize();

    zeroize(&mut key_block);
    zeroize(&mut ipad);
    zeroize(&mut opad);
    zeroize(&mut inner_hash);

    mac
}

/// RFC 5869 HKDF-Extract with SHA-256. Empty salt uses 32 zero bytes.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let actual_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    hmac_sha256(actual_salt, ikm)
}

/// RFC 5869 HKDF-Expand with SHA-256.
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], len: usize) -> Result<Vec<u8>, VelvetError> {
    if len > 255 * 32 {
        return Err(VelvetError::InvalidLength);
    }
    let mut okm = Vec::with_capacity(len);
    let mut t = [0u8; 32];
    let mut t_len = 0usize;
    let mut counter: u8 = 1;

    while okm.len() < len {
        let ctr_byte = [counter];
        t = hmac_sha256_chunks(prk, &[&t[..t_len], info, &ctr_byte]);
        t_len = 32;
        let take = (len - okm.len()).min(32);
        okm.extend_from_slice(&t[..take]);
        counter = counter.wrapping_add(1);
    }

    zeroize(&mut t);
    Ok(okm)
}

/// RFC 5869 HKDF-SHA256 (Extract + Expand). Empty salt uses 32 zero bytes.
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Vec<u8>, VelvetError> {
    let mut prk = hkdf_extract(salt, ikm);
    let res = hkdf_expand(&prk, info, len);
    zeroize(&mut prk);
    res
}

/// Fixed-size RFC 5869 HKDF-SHA256 returning `[u8; N]`. `N` must be <= 255 * 32.
pub fn hkdf_sha256_array<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; N] {
    let mut prk = hkdf_extract(salt, ikm);
    let mut out = [0u8; N];
    let mut t = [0u8; 32];
    let mut t_len = 0usize;
    let mut offset = 0usize;
    let mut counter: u8 = 1;

    while offset < N {
        let ctr_byte = [counter];
        t = hmac_sha256_chunks(&prk, &[&t[..t_len], info, &ctr_byte]);
        t_len = 32;
        let take = (N - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }

    zeroize(&mut prk);
    zeroize(&mut t);
    out
}

/// RFC 2898 PBKDF2-HMAC-SHA256.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Result<Vec<u8>, VelvetError> {
    if iterations == 0 {
        return Err(VelvetError::InvalidInput);
    }
    let mut out = vec![0u8; dk_len];
    pbkdf2_hmac_sha256_into(password, salt, iterations, &mut out)?;
    Ok(out)
}

/// RFC 2898 PBKDF2-HMAC-SHA256 writing directly into `out`.
pub fn pbkdf2_hmac_sha256_into(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), VelvetError> {
    if iterations == 0 {
        return Err(VelvetError::InvalidInput);
    }
    let mut block_idx: u32 = 1;
    let mut offset = 0usize;

    while offset < out.len() {
        let idx_be = block_idx.to_be_bytes();
        let mut u = hmac_sha256_chunks(password, &[salt, &idx_be]);
        let mut t = u;

        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for j in 0..32 {
                t[j] ^= u[j];
            }
        }

        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_idx = block_idx.checked_add(1).ok_or(VelvetError::InvalidLength)?;

        zeroize(&mut u);
        zeroize(&mut t);
    }

    Ok(())
}
