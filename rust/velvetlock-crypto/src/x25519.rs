use crate::error::VelvetError;
use crate::zeroize::{is_all_zero, zeroize, zeroize_u64};

const MASK51: u64 = (1u64 << 51) - 1;
const BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Field element modulo p = 2^255 - 19 using five 51-bit limbs.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0, 0, 0, 0, 0]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    #[inline]
    fn from_bytes(b: &[u8; 32]) -> Self {
        let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let w3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);

        // Bit 255 is masked off by `& MASK51` on limb 4 per RFC 7748 section 5.
        Fe([
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ])
    }

    #[inline]
    fn reduce(mut self) -> Self {
        let mut c = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c;
        c = self.0[1] >> 51;
        self.0[1] &= MASK51;
        self.0[2] += c;
        c = self.0[2] >> 51;
        self.0[2] &= MASK51;
        self.0[3] += c;
        c = self.0[3] >> 51;
        self.0[3] &= MASK51;
        self.0[4] += c;
        c = self.0[4] >> 51;
        self.0[4] &= MASK51;
        self.0[0] += c * 19;
        c = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c;
        self
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Fe([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce()
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 4*p before subtracting so every limb stays strictly non-negative.
        const FOUR_P0: u64 = 4 * ((1u64 << 51) - 19);
        const FOUR_P: u64 = 4 * MASK51;
        Fe([
            (self.0[0] + FOUR_P0) - rhs.0[0],
            (self.0[1] + FOUR_P) - rhs.0[1],
            (self.0[2] + FOUR_P) - rhs.0[2],
            (self.0[3] + FOUR_P) - rhs.0[3],
            (self.0[4] + FOUR_P) - rhs.0[4],
        ])
        .reduce()
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;

        let b0 = rhs.0[0] as u128;
        let b1 = rhs.0[1] as u128;
        let b2 = rhs.0[2] as u128;
        let b3 = rhs.0[3] as u128;
        let b4 = rhs.0[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let c0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut c1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut c2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mut r0 = (c0 as u64) & MASK51;
        c1 += c0 >> 51;
        let mut r1 = (c1 as u64) & MASK51;
        c2 += c1 >> 51;
        let mut r2 = (c2 as u64) & MASK51;
        c3 += c2 >> 51;
        let r3 = (c3 as u64) & MASK51;
        c4 += c3 >> 51;
        let r4 = (c4 as u64) & MASK51;

        let t0 = (r0 as u128) + (c4 >> 51) * 19;
        r0 = (t0 as u64) & MASK51;
        r1 += (t0 >> 51) as u64;
        r2 += r1 >> 51;
        r1 &= MASK51;

        Fe([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn square(self) -> Self {
        self.mul(self)
    }

    #[inline]
    fn mul_a24(self) -> Self {
        const A24: u128 = 121665;
        let c0 = (self.0[0] as u128) * A24;
        let mut c1 = (self.0[1] as u128) * A24;
        let mut c2 = (self.0[2] as u128) * A24;
        let mut c3 = (self.0[3] as u128) * A24;
        let mut c4 = (self.0[4] as u128) * A24;

        let mut r0 = (c0 as u64) & MASK51;
        c1 += c0 >> 51;
        let mut r1 = (c1 as u64) & MASK51;
        c2 += c1 >> 51;
        let r2 = (c2 as u64) & MASK51;
        c3 += c2 >> 51;
        let r3 = (c3 as u64) & MASK51;
        c4 += c3 >> 51;
        let r4 = (c4 as u64) & MASK51;

        let t0 = (r0 as u128) + (c4 >> 51) * 19;
        r0 = (t0 as u64) & MASK51;
        r1 += (t0 >> 51) as u64;

        Fe([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn pow2k(mut self, k: u32) -> Self {
        for _ in 0..k {
            self = self.square();
        }
        self
    }

    /// Multiplicative inverse modulo p = 2^255 - 19 via z^(p - 2) = z^(2^255 - 21).
    fn invert(self) -> Self {
        let z2 = self.square();
        let z9 = z2.pow2k(2).mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.square().mul(z9);
        let z_10_0 = z_5_0.pow2k(5).mul(z_5_0);
        let z_20_0 = z_10_0.pow2k(10).mul(z_10_0);
        let z_40_0 = z_20_0.pow2k(20).mul(z_20_0);
        let z_50_0 = z_40_0.pow2k(10).mul(z_10_0);
        let z_100_0 = z_50_0.pow2k(50).mul(z_50_0);
        let z_200_0 = z_100_0.pow2k(100).mul(z_100_0);
        let z_250_0 = z_200_0.pow2k(50).mul(z_50_0);
        z_250_0.pow2k(5).mul(z11)
    }

    /// Constant-time canonical serialization mod 2^255 - 19.
    fn to_bytes(self) -> [u8; 32] {
        let mut t = self.reduce().reduce().0;

        // Compute q = 1 iff t >= 2^255 - 19, else 0.
        let mut q = (t[0] + 19) >> 51;
        q = (t[1] + q) >> 51;
        q = (t[2] + q) >> 51;
        q = (t[3] + q) >> 51;
        q = (t[4] + q) >> 51;

        // Add 19 * q and discard carry out of bit 255 (which subtracts 2^255 - 19 when q == 1).
        t[0] += 19 * q;
        let mut c = t[0] >> 51;
        t[0] &= MASK51;
        t[1] += c;
        c = t[1] >> 51;
        t[1] &= MASK51;
        t[2] += c;
        c = t[2] >> 51;
        t[2] &= MASK51;
        t[3] += c;
        c = t[3] >> 51;
        t[3] &= MASK51;
        t[4] += c;
        t[4] &= MASK51;

        let w0 = t[0] | (t[1] << 51);
        let w1 = (t[1] >> 13) | (t[2] << 38);
        let w2 = (t[2] >> 26) | (t[3] << 25);
        let w3 = (t[3] >> 39) | (t[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }
}

#[inline]
fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap);
    for i in 0..5 {
        let diff = mask & (a.0[i] ^ b.0[i]);
        a.0[i] ^= diff;
        b.0[i] ^= diff;
    }
}

/// Raw RFC 7748 X25519 scalar multiplication (clamps `scalar`).
pub fn x25519_raw(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x_1 = Fe::from_bytes(u_bytes);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap: u64 = 0;

    for t in (0..255).rev() {
        let k_t = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= k_t;
        cswap(swap, &mut x_2, &mut x_3);
        cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.square();
        let b = x_2.sub(z_2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);

        x_3 = da.add(cb).square();
        z_3 = x_1.mul(da.sub(cb).square());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_a24()));
    }

    cswap(swap, &mut x_2, &mut x_3);
    cswap(swap, &mut z_2, &mut z_3);

    let out = x_2.mul(z_2.invert()).to_bytes();

    zeroize(&mut k);
    zeroize_u64(&mut x_2.0);
    zeroize_u64(&mut z_2.0);
    zeroize_u64(&mut x_3.0);
    zeroize_u64(&mut z_3.0);

    out
}

/// Derive X25519 public key from a 32-byte private key using basepoint u = 9.
pub fn x25519_public_from_private(priv_key: &[u8; 32]) -> [u8; 32] {
    x25519_raw(priv_key, &BASEPOINT)
}

/// Compute X25519 Diffie-Hellman shared secret, rejecting all-zero low-order outputs.
pub fn x25519(priv_key: &[u8; 32], peer_pub: &[u8; 32]) -> Result<[u8; 32], VelvetError> {
    let shared = x25519_raw(priv_key, peer_pub);
    if is_all_zero(&shared) {
        return Err(VelvetError::WeakKey);
    }
    Ok(shared)
}
