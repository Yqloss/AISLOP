use alloc::vec;
use alloc::vec::Vec;

use crate::error::VelvetError;

const BUCKETS: [usize; 5] = [256, 1024, 4096, 16384, 65536];

/// Compute the VL1 fixed-bucket padded size for a payload of length `payload_len`.
pub fn padded_bucket_size(payload_len: usize) -> Result<usize, VelvetError> {
    let total = payload_len
        .checked_add(4)
        .ok_or(VelvetError::InvalidLength)?;
    for &b in &BUCKETS {
        if b >= total {
            return Ok(b);
        }
    }
    let rem = total % 4096;
    if rem == 0 {
        Ok(total)
    } else {
        total
            .checked_add(4096 - rem)
            .ok_or(VelvetError::InvalidLength)
    }
}

/// Pad `payload` into a VL1 fixed bucket using zero bytes (deterministic test vector mode).
pub fn pad_zero(payload: &[u8]) -> Result<Vec<u8>, VelvetError> {
    let len_u32 = u32::try_from(payload.len()).map_err(|_| VelvetError::InvalidLength)?;
    let bucket = padded_bucket_size(payload.len())?;
    let mut out = vec![0u8; bucket];
    out[0..4].copy_from_slice(&len_u32.to_be_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    Ok(out)
}

/// Pad `payload` into a VL1 fixed bucket using a caller-supplied filler callback for trailing bytes.
pub fn pad_with_filler<F>(payload: &[u8], mut filler: F) -> Result<Vec<u8>, VelvetError>
where
    F: FnMut(&mut [u8]) -> Result<(), VelvetError>,
{
    let len_u32 = u32::try_from(payload.len()).map_err(|_| VelvetError::InvalidLength)?;
    let bucket = padded_bucket_size(payload.len())?;
    let mut out = vec![0u8; bucket];
    out[0..4].copy_from_slice(&len_u32.to_be_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    filler(&mut out[4 + payload.len()..])?;
    Ok(out)
}

/// Pad `payload` into a VL1 fixed bucket using CSPRNG bytes for trailing padding.
#[cfg(feature = "std")]
pub fn pad_random(payload: &[u8]) -> Result<Vec<u8>, VelvetError> {
    pad_with_filler(payload, crate::rng::random_bytes)
}

/// Remove VL1 fixed-bucket padding and return the original payload slice.
pub fn unpad(buf: &[u8]) -> Result<&[u8], VelvetError> {
    if buf.len() < 4 {
        return Err(VelvetError::InvalidPadding);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let end = 4usize.checked_add(len).ok_or(VelvetError::InvalidPadding)?;
    if end > buf.len() {
        return Err(VelvetError::InvalidPadding);
    }
    Ok(&buf[4..end])
}
