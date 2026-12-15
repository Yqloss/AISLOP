package com.velvetlock.bb;

/**
 * VelvetLock CLDC 1.1 RFC 7748 X25519 key agreement.
 * Pure 16-limb radix-2^16 integer arithmetic over GF(2^255 - 19).
 * No BigInteger, no generics, no floating-point operations.
 */
public final class X25519 {
    private static final long A24 = 121665L;

    private X25519() {
    }

    private static void reduceCarries(long[] f) {
        for (int i = 0; i < 16; i++) {
            long c = f[i] >> 16;
            f[i] -= c << 16;
            if (i < 15) {
                f[i + 1] += c;
            } else {
                f[0] += c * 38L;
            }
        }
    }

    private static void feAdd(long[] out, long[] a, long[] b) {
        for (int i = 0; i < 16; i++) {
            out[i] = a[i] + b[i];
        }
    }

    private static void feSub(long[] out, long[] a, long[] b) {
        for (int i = 0; i < 16; i++) {
            out[i] = a[i] - b[i];
        }
    }

    private static void feMul(long[] out, long[] a, long[] b) {
        long[] prod = new long[31];
        for (int i = 0; i < 16; i++) {
            long ai = a[i];
            for (int j = 0; j < 16; j++) {
                prod[i + j] += ai * b[j];
            }
        }
        for (int i = 0; i < 15; i++) {
            prod[i] += 38L * prod[i + 16];
        }
        System.arraycopy(prod, 0, out, 0, 16);
        reduceCarries(out);
        reduceCarries(out);
    }

    private static void feMulConst(long[] out, long[] a, long k) {
        for (int i = 0; i < 16; i++) {
            out[i] = a[i] * k;
        }
        reduceCarries(out);
        reduceCarries(out);
    }

    private static void feSq(long[] out, long[] a) {
        feMul(out, a, a);
    }

    private static void feCswap(long[] a, long[] b, long swapBit) {
        long mask = -swapBit;
        for (int i = 0; i < 16; i++) {
            long diff = mask & (a[i] ^ b[i]);
            a[i] ^= diff;
            b[i] ^= diff;
        }
    }

    private static void feDecodeU(long[] out, byte[] in) {
        for (int i = 0; i < 16; i++) {
            int lo = in[i * 2] & 0xFF;
            int hi = in[i * 2 + 1] & 0xFF;
            out[i] = lo | (hi << 8);
        }
        // RFC 7748: mask most significant bit of u-coordinate
        out[15] &= 0x7FFFL;
    }

    private static void feEncodeCanonical(byte[] out, long[] in) {
        long[] t = new long[16];
        System.arraycopy(in, 0, t, 0, 16);
        reduceCarries(t);
        reduceCarries(t);
        reduceCarries(t);

        // Subtract p = 2^255 - 19 up to twice in constant time
        for (int pass = 0; pass < 2; pass++) {
            long[] sub = new long[16];
            long borrow = 0L;
            for (int i = 0; i < 16; i++) {
                long pi = (i == 0) ? 0xFFEDL : ((i == 15) ? 0x7FFFL : 0xFFFFL);
                long diff = t[i] - pi - borrow;
                sub[i] = diff & 0xFFFFL;
                borrow = diff >>> 63;
            }
            long keepMask = -borrow;
            for (int i = 0; i < 16; i++) {
                t[i] = (t[i] & keepMask) | (sub[i] & ~keepMask);
            }
        }

        for (int i = 0; i < 16; i++) {
            out[i * 2]     = (byte) (t[i] & 0xFFL);
            out[i * 2 + 1] = (byte) ((t[i] >>> 8) & 0xFFL);
        }
    }

    // Fermat inversion: z^(p - 2), where p - 2 = 2^255 - 21 (all bits 0..254 set except bits 2 and 4)
    private static void feInv(long[] out, long[] z) {
        long[] acc = new long[16];
        acc[0] = 1L;
        long[] base = new long[16];
        System.arraycopy(z, 0, base, 0, 16);
        long[] tmp = new long[16];
        for (int bit = 0; bit < 255; bit++) {
            if (bit != 2 && bit != 4) {
                feMul(tmp, acc, base);
                System.arraycopy(tmp, 0, acc, 0, 16);
            }
            feSq(tmp, base);
            System.arraycopy(tmp, 0, base, 0, 16);
        }
        System.arraycopy(acc, 0, out, 0, 16);
    }

    public static byte[] scalarMult(byte[] scalar32, byte[] uCoord32) {
        if (scalar32 == null || scalar32.length != 32 || uCoord32 == null || uCoord32.length != 32) {
            throw new IllegalArgumentException("X25519 requires 32-byte inputs");
        }
        byte[] k = new byte[32];
        System.arraycopy(scalar32, 0, k, 0, 32);
        k[0] &= (byte) 248;
        k[31] &= (byte) 127;
        k[31] |= (byte) 64;

        long[] x1 = new long[16];
        feDecodeU(x1, uCoord32);

        long[] x2 = new long[16];
        long[] z2 = new long[16];
        long[] x3 = new long[16];
        long[] z3 = new long[16];
        x2[0] = 1L;
        System.arraycopy(x1, 0, x3, 0, 16);
        z3[0] = 1L;

        long[] a = new long[16];
        long[] aa = new long[16];
        long[] b = new long[16];
        long[] bb = new long[16];
        long[] e = new long[16];
        long[] c = new long[16];
        long[] d = new long[16];
        long[] da = new long[16];
        long[] cb = new long[16];
        long[] t0 = new long[16];
        long[] t1 = new long[16];

        long swap = 0L;
        for (int bit = 254; bit >= 0; bit--) {
            long kt = ((k[bit >>> 3] & 0xFF) >>> (bit & 7)) & 1L;
            swap ^= kt;
            feCswap(x2, x3, swap);
            feCswap(z2, z3, swap);
            swap = kt;

            feAdd(a, x2, z2);
            feSq(aa, a);
            feSub(b, x2, z2);
            feSq(bb, b);
            feSub(e, aa, bb);
            feAdd(c, x3, z3);
            feSub(d, x3, z3);
            feMul(da, d, a);
            feMul(cb, c, b);

            feAdd(t0, da, cb);
            feSq(x3, t0);
            feSub(t0, da, cb);
            feSq(t1, t0);
            feMul(z3, x1, t1);

            feMul(x2, aa, bb);
            feMulConst(t0, e, A24);
            feAdd(t1, aa, t0);
            feMul(z2, e, t1);
        }
        feCswap(x2, x3, swap);
        feCswap(z2, z3, swap);

        long[] zInv = new long[16];
        long[] res = new long[16];
        feInv(zInv, z2);
        feMul(res, x2, zInv);

        byte[] out = new byte[32];
        feEncodeCanonical(out, res);
        Sha256.wipe(k);
        return out;
    }

    public static byte[] publicFromPrivate(byte[] priv32) {
        byte[] base = new byte[32];
        base[0] = 9;
        return scalarMult(priv32, base);
    }

    public static byte[] sharedSecret(byte[] priv32, byte[] peerPub32) {
        byte[] ss = scalarMult(priv32, peerPub32);
        int orAll = 0;
        for (int i = 0; i < 32; i++) {
            orAll |= (ss[i] & 0xFF);
        }
        if (orAll == 0) {
            throw new IllegalArgumentException("Rejected low-order X25519 shared secret");
        }
        return ss;
    }
}
