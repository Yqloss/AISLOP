use std::alloc::{alloc, dealloc, Layout};
use std::ptr;
use std::slice;

use velvetlock_crypto::{
    aead_decrypt, aead_encrypt, mailbox_id, sha256, x25519, x25519_public_from_private, zeroize,
};

const HEADER_BYTES: usize = 8;

/// Allocate `len` bytes in WASM linear memory, storing the allocation length in an 8-byte header.
#[no_mangle]
pub extern "C" fn vl_alloc(len: usize) -> *mut u8 {
    let total = match len.checked_add(HEADER_BYTES) {
        Some(n) => n,
        None => return ptr::null_mut(),
    };
    let layout = match Layout::from_size_align(total, HEADER_BYTES) {
        Ok(l) => l,
        Err(_) => return ptr::null_mut(),
    };
    // SAFETY: `total >= 8` so layout size is strictly non-zero.
    let base = unsafe { alloc(layout) };
    if base.is_null() {
        return ptr::null_mut();
    }
    let len_bytes = (len as u64).to_le_bytes();
    // SAFETY: `base` points to `total >= 8` writable bytes.
    unsafe {
        ptr::copy_nonoverlapping(len_bytes.as_ptr(), base, HEADER_BYTES);
        base.add(HEADER_BYTES)
    }
}

/// Zeroize and free memory previously returned by `vl_alloc`.
/// `_len` is accepted for standard 2-arg C-ABI callers and ignored in favor of the stored header.
#[no_mangle]
pub extern "C" fn vl_free(ptr: *mut u8, _len: usize) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: `ptr` was returned by `vl_alloc` at offset `HEADER_BYTES` from `base`.
    unsafe {
        let base = ptr.sub(HEADER_BYTES);
        let mut len_bytes = [0u8; HEADER_BYTES];
        ptr::copy_nonoverlapping(base, len_bytes.as_mut_ptr(), HEADER_BYTES);
        let orig_len = u64::from_le_bytes(len_bytes) as usize;

        if orig_len > 0 {
            let user_slice = slice::from_raw_parts_mut(ptr, orig_len);
            zeroize(user_slice);
        }

        if let Some(total) = orig_len.checked_add(HEADER_BYTES) {
            if let Ok(layout) = Layout::from_size_align(total, HEADER_BYTES) {
                dealloc(base, layout);
            }
        }
    }
}

/// Compute SHA-256 of `data_ptr[..data_len]` and write 32 bytes into `out32_ptr`.
/// Returns 0 on success, -1 on invalid pointer.
#[no_mangle]
pub extern "C" fn vl_sha256(data_ptr: *const u8, data_len: usize, out32_ptr: *mut u8) -> i32 {
    if out32_ptr.is_null() || (data_len > 0 && data_ptr.is_null()) {
        return -1;
    }
    // SAFETY: pointers validated above; zero-length slice uses non-null dangling pointer.
    let data = if data_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data_ptr, data_len) }
    };
    let digest = sha256(data);
    // SAFETY: caller provides at least 32 writable bytes at `out32_ptr`.
    unsafe {
        ptr::copy_nonoverlapping(digest.as_ptr(), out32_ptr, 32);
    }
    0
}

/// Derive 32-byte X25519 public key from 32-byte private scalar.
/// Returns 0 on success, -1 on invalid pointer.
#[no_mangle]
pub extern "C" fn vl_x25519_pub(priv32_ptr: *const u8, out32_ptr: *mut u8) -> i32 {
    if priv32_ptr.is_null() || out32_ptr.is_null() {
        return -1;
    }
    let mut priv_key = [0u8; 32];
    // SAFETY: caller provides 32 readable bytes at `priv32_ptr`.
    unsafe {
        ptr::copy_nonoverlapping(priv32_ptr, priv_key.as_mut_ptr(), 32);
    }
    let pub_key = x25519_public_from_private(&priv_key);
    zeroize(&mut priv_key);
    // SAFETY: caller provides 32 writable bytes at `out32_ptr`.
    unsafe {
        ptr::copy_nonoverlapping(pub_key.as_ptr(), out32_ptr, 32);
    }
    0
}

/// Compute 32-byte X25519 shared secret, rejecting all-zero low-order outputs.
/// Returns 0 on success, -1 on invalid pointer, -2 on weak/all-zero shared secret.
#[no_mangle]
pub extern "C" fn vl_x25519_shared(
    priv32_ptr: *const u8,
    pub32_ptr: *const u8,
    out32_ptr: *mut u8,
) -> i32 {
    if priv32_ptr.is_null() || pub32_ptr.is_null() || out32_ptr.is_null() {
        return -1;
    }
    let mut priv_key = [0u8; 32];
    let mut peer_pub = [0u8; 32];
    // SAFETY: caller provides 32 readable bytes at `priv32_ptr` and `pub32_ptr`.
    unsafe {
        ptr::copy_nonoverlapping(priv32_ptr, priv_key.as_mut_ptr(), 32);
        ptr::copy_nonoverlapping(pub32_ptr, peer_pub.as_mut_ptr(), 32);
    }
    let res = x25519(&priv_key, &peer_pub);
    zeroize(&mut priv_key);
    match res {
        Ok(mut shared) => {
            // SAFETY: caller provides 32 writable bytes at `out32_ptr`.
            unsafe {
                ptr::copy_nonoverlapping(shared.as_ptr(), out32_ptr, 32);
            }
            zeroize(&mut shared);
            0
        }
        Err(_) => -2,
    }
}

/// Encrypt using RFC 8439 ChaCha20-Poly1305 IETF.
/// Writes `pt_len + 16` bytes (`ciphertext || tag`) to `out_ptr`.
/// Returns output byte length (`>= 16`) on success, or `-1` on error.
#[no_mangle]
pub extern "C" fn vl_aead_encrypt(
    key32_ptr: *const u8,
    nonce12_ptr: *const u8,
    aad_ptr: *const u8,
    aad_len: usize,
    pt_ptr: *const u8,
    pt_len: usize,
    out_ptr: *mut u8,
) -> i32 {
    if key32_ptr.is_null()
        || nonce12_ptr.is_null()
        || out_ptr.is_null()
        || (aad_len > 0 && aad_ptr.is_null())
        || (pt_len > 0 && pt_ptr.is_null())
    {
        return -1;
    }
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    // SAFETY: pointer validity checked above.
    let (aad, pt) = unsafe {
        ptr::copy_nonoverlapping(key32_ptr, key.as_mut_ptr(), 32);
        ptr::copy_nonoverlapping(nonce12_ptr, nonce.as_mut_ptr(), 12);
        let aad = if aad_len == 0 {
            &[]
        } else {
            slice::from_raw_parts(aad_ptr, aad_len)
        };
        let pt = if pt_len == 0 {
            &[]
        } else {
            slice::from_raw_parts(pt_ptr, pt_len)
        };
        (aad, pt)
    };

    let ct = aead_encrypt(&key, &nonce, aad, pt);
    zeroize(&mut key);
    zeroize(&mut nonce);

    let out_len = match i32::try_from(ct.len()) {
        Ok(n) => n,
        Err(_) => return -1,
    };
    // SAFETY: caller allocates `pt_len + 16` writable bytes at `out_ptr`.
    unsafe {
        ptr::copy_nonoverlapping(ct.as_ptr(), out_ptr, ct.len());
    }
    out_len
}

/// Decrypt using RFC 8439 ChaCha20-Poly1305 IETF.
/// Writes `ct_len - 16` plaintext bytes to `out_ptr`.
/// Returns plaintext byte length (`>= 0`) on success, or `-1` on error / auth failure.
#[no_mangle]
pub extern "C" fn vl_aead_decrypt(
    key32_ptr: *const u8,
    nonce12_ptr: *const u8,
    aad_ptr: *const u8,
    aad_len: usize,
    ct_ptr: *const u8,
    ct_len: usize,
    out_ptr: *mut u8,
) -> i32 {
    if key32_ptr.is_null()
        || nonce12_ptr.is_null()
        || ct_ptr.is_null()
        || ct_len < 16
        || (aad_len > 0 && aad_ptr.is_null())
        || (ct_len > 16 && out_ptr.is_null())
    {
        return -1;
    }
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    // SAFETY: pointer validity checked above.
    let (aad, ct) = unsafe {
        ptr::copy_nonoverlapping(key32_ptr, key.as_mut_ptr(), 32);
        ptr::copy_nonoverlapping(nonce12_ptr, nonce.as_mut_ptr(), 12);
        let aad = if aad_len == 0 {
            &[]
        } else {
            slice::from_raw_parts(aad_ptr, aad_len)
        };
        let ct = slice::from_raw_parts(ct_ptr, ct_len);
        (aad, ct)
    };

    let res = aead_decrypt(&key, &nonce, aad, ct);
    zeroize(&mut key);
    zeroize(&mut nonce);

    match res {
        Ok(mut pt) => {
            let out_len = match i32::try_from(pt.len()) {
                Ok(n) => n,
                Err(_) => {
                    zeroize(&mut pt);
                    return -1;
                }
            };
            if !pt.is_empty() {
                // SAFETY: caller provides `ct_len - 16` writable bytes at `out_ptr`.
                unsafe {
                    ptr::copy_nonoverlapping(pt.as_ptr(), out_ptr, pt.len());
                }
            }
            zeroize(&mut pt);
            out_len
        }
        Err(_) => -1,
    }
}

/// Compute 32-byte blinded Mailbox ID from 32-byte `IK_pub`.
/// Returns 0 on success, -1 on invalid pointer.
#[no_mangle]
pub extern "C" fn vl_mailbox_id(ik_pub32_ptr: *const u8, out32_ptr: *mut u8) -> i32 {
    if ik_pub32_ptr.is_null() || out32_ptr.is_null() {
        return -1;
    }
    let mut ik_pub = [0u8; 32];
    // SAFETY: caller provides 32 readable bytes at `ik_pub32_ptr`.
    unsafe {
        ptr::copy_nonoverlapping(ik_pub32_ptr, ik_pub.as_mut_ptr(), 32);
    }
    let mbox = mailbox_id(&ik_pub);
    // SAFETY: caller provides 32 writable bytes at `out32_ptr`.
    unsafe {
        ptr::copy_nonoverlapping(mbox.as_ptr(), out32_ptr, 32);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use velvetlock_crypto::{hex_decode_array, hex_encode};

    #[test]
    fn test_wasm_c_abi_exports() {
        let buf = vl_alloc(32);
        assert!(!buf.is_null());

        let rc = vl_sha256(b"abc".as_ptr(), 3, buf);
        assert_eq!(rc, 0);
        let digest = unsafe { slice::from_raw_parts(buf, 32) };
        assert_eq!(
            hex_encode(digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        vl_free(buf, 32);

        let priv_a: [u8; 32] =
            hex_decode_array("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap();
        let pub_b: [u8; 32] =
            hex_decode_array("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .unwrap();
        let mut pub_a = [0u8; 32];
        assert_eq!(vl_x25519_pub(priv_a.as_ptr(), pub_a.as_mut_ptr()), 0);
        assert_eq!(
            hex_encode(&pub_a),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );

        let mut shared = [0u8; 32];
        assert_eq!(
            vl_x25519_shared(priv_a.as_ptr(), pub_b.as_ptr(), shared.as_mut_ptr()),
            0
        );
        assert_eq!(
            hex_encode(&shared),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );

        let mut mbox = [0u8; 32];
        assert_eq!(vl_mailbox_id(pub_a.as_ptr(), mbox.as_mut_ptr()), 0);
        assert_eq!(mbox, mailbox_id(&pub_a));

        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let aad = b"aad";
        let pt = b"velvetlock-wasm-test";
        let mut ct = vec![0u8; pt.len() + 16];
        let ct_len = vl_aead_encrypt(
            key.as_ptr(),
            nonce.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            pt.as_ptr(),
            pt.len(),
            ct.as_mut_ptr(),
        );
        assert_eq!(ct_len as usize, pt.len() + 16);

        let mut dec = vec![0u8; pt.len()];
        let dec_len = vl_aead_decrypt(
            key.as_ptr(),
            nonce.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            ct.as_ptr(),
            ct.len(),
            dec.as_mut_ptr(),
        );
        assert_eq!(dec_len as usize, pt.len());
        assert_eq!(&dec[..], pt);
    }
}
