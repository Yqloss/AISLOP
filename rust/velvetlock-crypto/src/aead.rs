use alloc::vec;
use alloc::vec::Vec;

use crate::error::VelvetError;
use crate::zeroize::{ct_eq, zeroize, zeroize_u32};

const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[0..4].copy_from_slice(&CHACHA_CONSTANTS);
    for i in 0..8 {
        initial[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    initial[12] = counter;
    for i in 0..3 {
        initial[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }

    let mut working = initial;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = working[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }

    zeroize_u32(&mut initial);
    zeroize_u32(&mut working);
    out
}

fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = initial_counter;
    let mut offset = 0usize;
    while offset < data.len() {
        let mut block = chacha20_block(key, counter, nonce);
        let take = (data.len() - offset).min(64);
        for i in 0..take {
            data[offset + i] ^= block[i];
        }
        zeroize(&mut block);
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

/// RFC 8439 Poly1305 authenticator using 5x26-bit limbs.
struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    pad: [u32; 4],
    h: [u32; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        zeroize_u32(&mut self.r);
        zeroize_u32(&mut self.s);
        zeroize_u32(&mut self.pad);
        zeroize_u32(&mut self.h);
        zeroize(&mut self.buf);
    }
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);

        // Clamp r per RFC 8439 section 2.5
        let r0 = t0 & 0x03ff_ffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff;
        let r4 = (t3 >> 8) & 0x000f_ffff;

        let s = [r1 * 5, r2 * 5, r3 * 5, r4 * 5];

        let pad = [
            u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
            u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
            u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
            u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            s,
            pad,
            h: [0u32; 5],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8], full: bool) {
        let mut tmp = [0u8; 17];
        tmp[..block.len()].copy_from_slice(block);
        if full {
            tmp[16] = 1;
        } else {
            tmp[block.len()] = 1;
        }

        let b0 = u32::from_le_bytes([tmp[0], tmp[1], tmp[2], tmp[3]]);
        let b1 = u32::from_le_bytes([tmp[3], tmp[4], tmp[5], tmp[6]]);
        let b2 = u32::from_le_bytes([tmp[6], tmp[7], tmp[8], tmp[9]]);
        let b3 = u32::from_le_bytes([tmp[9], tmp[10], tmp[11], tmp[12]]);
        let b4 = u32::from_le_bytes([tmp[12], tmp[13], tmp[14], tmp[15]]);

        self.h[0] += b0 & 0x03ff_ffff;
        self.h[1] += (b1 >> 2) & 0x03ff_ffff;
        self.h[2] += (b2 >> 4) & 0x03ff_ffff;
        self.h[3] += (b3 >> 6) & 0x03ff_ffff;
        self.h[4] += (b4 >> 8) | ((tmp[16] as u32) << 24);

        let h0 = self.h[0] as u64;
        let h1 = self.h[1] as u64;
        let h2 = self.h[2] as u64;
        let h3 = self.h[3] as u64;
        let h4 = self.h[4] as u64;

        let r0 = self.r[0] as u64;
        let r1 = self.r[1] as u64;
        let r2 = self.r[2] as u64;
        let r3 = self.r[3] as u64;
        let r4 = self.r[4] as u64;

        let s1 = self.s[0] as u64;
        let s2 = self.s[1] as u64;
        let s3 = self.s[2] as u64;
        let s4 = self.s[3] as u64;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        self.h[0] = (d0 as u32) & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        self.h[1] = (d1 as u32) & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        self.h[2] = (d2 as u32) & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        self.h[3] = (d3 as u32) & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        self.h[4] = (d4 as u32) & 0x03ff_ffff;

        self.h[0] += (c as u32) * 5;
        let c0 = self.h[0] >> 26;
        self.h[0] &= 0x03ff_ffff;
        self.h[1] += c0;
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let need = 16 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..16].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.process_block(&block, true);
            self.buf_len = 0;
            data = &data[need..];
        }

        while data.len() >= 16 {
            self.process_block(&data[..16], true);
            data = &data[16..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn pad16(&mut self) {
        if self.buf_len > 0 {
            let rem = 16 - self.buf_len;
            let zeros = [0u8; 16];
            self.update(&zeros[..rem]);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let len = self.buf_len;
            let block = self.buf;
            self.process_block(&block[..len], false);
            self.buf_len = 0;
        }

        // Full carry propagation
        let mut c = self.h[1] >> 26;
        self.h[1] &= 0x03ff_ffff;
        self.h[2] += c;
        c = self.h[2] >> 26;
        self.h[2] &= 0x03ff_ffff;
        self.h[3] += c;
        c = self.h[3] >> 26;
        self.h[3] &= 0x03ff_ffff;
        self.h[4] += c;
        c = self.h[4] >> 26;
        self.h[4] &= 0x03ff_ffff;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= 0x03ff_ffff;
        self.h[1] += c;

        // Compute g = h + 5 - 2^130; select g iff no underflow
        let mut g0 = self.h[0].wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = self.h[1].wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = self.h[2].wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = self.h[3].wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = self.h[4].wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 31).wrapping_sub(1);
        let nmask = !mask;
        let h0 = (g0 & mask) | (self.h[0] & nmask);
        let h1 = (g1 & mask) | (self.h[1] & nmask);
        let h2 = (g2 & mask) | (self.h[2] & nmask);
        let h3 = (g3 & mask) | (self.h[3] & nmask);
        let h4 = (g4 & mask) | (self.h[4] & nmask);

        // Pack h into 4x32-bit little-endian words and add pad mod 2^128
        let f0 = (h0 | (h1 << 26)) as u64 + self.pad[0] as u64;
        let f1 = ((h1 >> 6) | (h2 << 20)) as u64 + self.pad[1] as u64 + (f0 >> 32);
        let f2 = ((h2 >> 12) | (h3 << 14)) as u64 + self.pad[2] as u64 + (f1 >> 32);
        let f3 = ((h3 >> 18) | (h4 << 8)) as u64 + self.pad[3] as u64 + (f2 >> 32);

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

fn compute_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    zeroize(&mut block0);

    let mut poly = Poly1305::new(&otk);
    zeroize(&mut otk);

    poly.update(aad);
    poly.pad16();
    poly.update(ct);
    poly.pad16();
    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(ct.len() as u64).to_le_bytes());
    poly.finalize()
}

/// RFC 8439 ChaCha20-Poly1305 IETF AEAD encryption.
/// Returns `ciphertext || tag(16B)`.
pub fn aead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; plaintext.len() + 16];
    out[..plaintext.len()].copy_from_slice(plaintext);
    chacha20_xor(key, 1, nonce, &mut out[..plaintext.len()]);
    let tag = compute_aead_tag(key, nonce, aad, &out[..plaintext.len()]);
    out[plaintext.len()..].copy_from_slice(&tag);
    out
}

/// RFC 8439 ChaCha20-Poly1305 IETF AEAD decryption with constant-time tag verification.
/// Input must be `ciphertext || tag(16B)`.
pub fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, VelvetError> {
    if ct_and_tag.len() < 16 {
        return Err(VelvetError::AuthFailed);
    }
    let ct_len = ct_and_tag.len() - 16;
    let ct = &ct_and_tag[..ct_len];
    let tag = &ct_and_tag[ct_len..];

    let expected = compute_aead_tag(key, nonce, aad, ct);
    if !ct_eq(&expected, tag) {
        return Err(VelvetError::AuthFailed);
    }

    let mut pt = ct.to_vec();
    chacha20_xor(key, 1, nonce, &mut pt);
    Ok(pt)
}
