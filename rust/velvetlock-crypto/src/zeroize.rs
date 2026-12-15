use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

/// Securely zeroize a mutable byte slice using volatile writes and a compiler fence
/// so the optimizer cannot elide scrubbing sensitive key material.
#[inline(never)]
pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, writable pointer to a `u8` inside `buf`.
        unsafe {
            ptr::write_volatile(b as *mut u8, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Securely zeroize a mutable `u32` slice.
#[inline(never)]
pub fn zeroize_u32(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, writable pointer to a `u32` inside `buf`.
        unsafe {
            ptr::write_volatile(w as *mut u32, 0u32);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Securely zeroize a mutable `u64` slice.
#[inline(never)]
pub fn zeroize_u64(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, writable pointer to a `u64` inside `buf`.
        unsafe {
            ptr::write_volatile(w as *mut u64, 0u64);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time equality comparison for equal-length slices.
/// Returns `false` immediately if lengths differ, otherwise inspects every byte.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    // Use volatile read via compiler fence to discourage branch optimization
    compiler_fence(Ordering::SeqCst);
    diff == 0
}

/// Constant-time check for all-zero byte slice.
#[inline(never)]
pub fn is_all_zero(buf: &[u8]) -> bool {
    let mut acc: u8 = 0;
    for &b in buf {
        acc |= b;
    }
    compiler_fence(Ordering::SeqCst);
    acc == 0
}

/// Wrapper for a 32-byte secret key that automatically zeroizes on Drop.
#[derive(Clone)]
pub struct SecretKey(pub [u8; 32]);

impl SecretKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}
