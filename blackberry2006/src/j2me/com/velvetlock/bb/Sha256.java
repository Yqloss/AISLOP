package com.velvetlock.bb;

/**
 * VelvetLock CLDC 1.1 SHA-256, HMAC-SHA256, HKDF-SHA256, and PBKDF2-HMAC-SHA256.
 * Derives FIPS 180-4 initial vectors and round words from prime roots using
 * integer arithmetic (no floating-point or BigInteger required).
 */
public final class Sha256 {
    private static final int[] INIT_STATE = new int[8];
    private static final int[] ROUND_WORD = new int[64];

    static {
        int[] primes = firstPrimes(64);
        for (int i = 0; i < 8; i++) {
            INIT_STATE[i] = fracSqrt32(primes[i]);
        }
        for (int i = 0; i < 64; i++) {
            ROUND_WORD[i] = fracCbrt32(primes[i]);
        }
    }

    private Sha256() {
    }

    private static int[] firstPrimes(int count) {
        int[] out = new int[count];
        int found = 0;
        int n = 2;
        while (found < count) {
            boolean prime = true;
            for (int d = 2; d * d <= n; d++) {
                if (n % d == 0) {
                    prime = false;
                    break;
                }
            }
            if (prime) {
                out[found++] = n;
            }
            n++;
        }
        return out;
    }

    // Unsigned 128-bit comparison: (aHi, aLo) <= (bHi, bLo)
    private static boolean u128Le(long aHi, long aLo, long bHi, long bLo) {
        long ah = aHi ^ Long.MIN_VALUE;
        long bh = bHi ^ Long.MIN_VALUE;
        if (ah != bh) {
            return ah < bh;
        }
        return (aLo ^ Long.MIN_VALUE) <= (bLo ^ Long.MIN_VALUE);
    }

    // Exact product of two unsigned 64-bit values stored in out[0]=hi, out[1]=lo
    private static void mulU64(long a, long b, long[] out) {
        long a0 = a & 0xFFFFFFFFL;
        long a1 = a >>> 32;
        long b0 = b & 0xFFFFFFFFL;
        long b1 = b >>> 32;

        long p00 = a0 * b0;
        long p01 = a0 * b1;
        long p10 = a1 * b0;
        long p11 = a1 * b1;

        long mid = (p00 >>> 32) + (p01 & 0xFFFFFFFFL) + (p10 & 0xFFFFFFFFL);
        long lo = (p00 & 0xFFFFFFFFL) | (mid << 32);
        long hi = p11 + (p01 >>> 32) + (p10 >>> 32) + (mid >>> 32);
        out[0] = hi;
        out[1] = lo;
    }

    // Compute floor(frac(sqrt(p)) * 2^32) via integer binary search on x^2 <= p * 2^64
    private static int fracSqrt32(int p) {
        long lo = 1L << 32;
        long hi = 1L << 36;
        long[] sq = new long[2];
        while (lo < hi) {
            long mid = (lo + hi + 1L) >>> 1;
            mulU64(mid, mid, sq);
            if (u128Le(sq[0], sq[1], (long) p, 0L)) {
                lo = mid;
            } else {
                hi = mid - 1L;
            }
        }
        return (int) (lo & 0xFFFFFFFFL);
    }

    // Compute floor(frac(cbrt(p)) * 2^32) via integer binary search on x^3 <= p * 2^96
    private static int fracCbrt32(int p) {
        long lo = 1L << 32;
        long hi = 8L << 32;
        long[] sq = new long[2];
        long[] prodHi = new long[2];
        long[] prodLo = new long[2];
        // Target is p * 2^96 = (p << 32) in high 64 bits of 128-bit word, 0 in low 64 bits
        long targetHi = ((long) p) << 32;
        while (lo < hi) {
            long mid = (lo + hi + 1L) >>> 1;
            mulU64(mid, mid, sq);
            // Multiply 128-bit sq by 35-bit mid: check overflow above 128 bits
            mulU64(sq[0], mid, prodHi);
            mulU64(sq[1], mid, prodLo);
            boolean fits;
            if (prodHi[0] != 0L) {
                fits = false;
            } else {
                long sumHi = prodHi[1] + prodLo[0];
                boolean carry = (sumHi ^ Long.MIN_VALUE) < (prodHi[1] ^ Long.MIN_VALUE);
                fits = !carry && u128Le(sumHi, prodLo[1], targetHi, 0L);
            }
            if (fits) {
                lo = mid;
            } else {
                hi = mid - 1L;
            }
        }
        return (int) (lo & 0xFFFFFFFFL);
    }

    private static int ror(int v, int bits) {
        return (v >>> bits) | (v << (32 - bits));
    }

    private static void compress(int[] st, byte[] blk, int off, int[] w) {
        for (int i = 0; i < 16; i++) {
            int p = off + (i << 2);
            w[i] = ((blk[p] & 0xFF) << 24)
                 | ((blk[p + 1] & 0xFF) << 16)
                 | ((blk[p + 2] & 0xFF) << 8)
                 | (blk[p + 3] & 0xFF);
        }
        for (int i = 16; i < 64; i++) {
            int s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >>> 3);
            int s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >>> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        int r0 = st[0], r1 = st[1], r2 = st[2], r3 = st[3];
        int r4 = st[4], r5 = st[5], r6 = st[6], r7 = st[7];
        for (int i = 0; i < 64; i++) {
            int ep1 = ror(r4, 6) ^ ror(r4, 11) ^ ror(r4, 25);
            int ch = (r4 & r5) ^ (~r4 & r6);
            int t1 = r7 + ep1 + ch + ROUND_WORD[i] + w[i];
            int ep0 = ror(r0, 2) ^ ror(r0, 13) ^ ror(r0, 22);
            int maj = (r0 & r1) ^ (r0 & r2) ^ (r1 & r2);
            int t2 = ep0 + maj;
            r7 = r6;
            r6 = r5;
            r5 = r4;
            r4 = r3 + t1;
            r3 = r2;
            r2 = r1;
            r1 = r0;
            r0 = t1 + t2;
        }
        st[0] += r0; st[1] += r1; st[2] += r2; st[3] += r3;
        st[4] += r4; st[5] += r5; st[6] += r6; st[7] += r7;
    }

    public static byte[] digest(byte[] input) {
        return digest(input, 0, input.length);
    }

    public static byte[] digest(byte[] input, int offset, int len) {
        int[] st = new int[8];
        System.arraycopy(INIT_STATE, 0, st, 0, 8);
        int[] w = new int[64];

        int pos = offset;
        int end = offset + len;
        while (pos + 64 <= end) {
            compress(st, input, pos, w);
            pos += 64;
        }

        byte[] tail = new byte[128];
        int rem = end - pos;
        if (rem > 0) {
            System.arraycopy(input, pos, tail, 0, rem);
        }
        tail[rem] = (byte) 0x80;
        int padBlocks = (rem + 9 <= 64) ? 64 : 128;
        long bitLen = ((long) len) << 3;
        for (int i = 0; i < 8; i++) {
            tail[padBlocks - 1 - i] = (byte) ((bitLen >>> (i * 8)) & 0xFF);
        }
        compress(st, tail, 0, w);
        if (padBlocks == 128) {
            compress(st, tail, 64, w);
        }

        byte[] out = new byte[32];
        for (int i = 0; i < 8; i++) {
            out[i * 4]     = (byte) (st[i] >>> 24);
            out[i * 4 + 1] = (byte) (st[i] >>> 16);
            out[i * 4 + 2] = (byte) (st[i] >>> 8);
            out[i * 4 + 3] = (byte) st[i];
        }
        return out;
    }

    public static byte[] hmac(byte[] key, byte[] msg) {
        byte[] kBlock = new byte[64];
        if (key.length > 64) {
            byte[] hashed = digest(key);
            System.arraycopy(hashed, 0, kBlock, 0, 32);
        } else {
            System.arraycopy(key, 0, kBlock, 0, key.length);
        }
        byte[] innerInput = new byte[64 + msg.length];
        byte[] outerPad = new byte[64 + 32];
        for (int i = 0; i < 64; i++) {
            innerInput[i] = (byte) (kBlock[i] ^ 0x36);
            outerPad[i] = (byte) (kBlock[i] ^ 0x5C);
        }
        System.arraycopy(msg, 0, innerInput, 64, msg.length);
        byte[] innerHash = digest(innerInput);
        System.arraycopy(innerHash, 0, outerPad, 64, 32);
        byte[] mac = digest(outerPad);
        wipe(kBlock);
        wipe(innerInput);
        wipe(outerPad);
        return mac;
    }

    public static byte[] hkdf(byte[] salt, byte[] ikm, byte[] info, int outLen) {
        byte[] realSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
        byte[] prk = hmac(realSalt, ikm);
        byte[] okm = new byte[outLen];
        byte[] prev = new byte[0];
        int written = 0;
        int counter = 1;
        while (written < outLen) {
            byte[] step = new byte[prev.length + info.length + 1];
            System.arraycopy(prev, 0, step, 0, prev.length);
            System.arraycopy(info, 0, step, prev.length, info.length);
            step[step.length - 1] = (byte) counter;
            prev = hmac(prk, step);
            int take = Math.min(32, outLen - written);
            System.arraycopy(prev, 0, okm, written, take);
            written += take;
            counter++;
        }
        wipe(prk);
        return okm;
    }

    public static byte[] pbkdf2(byte[] password, byte[] salt, int iterations, int dkLen) {
        int blocks = (dkLen + 31) / 32;
        byte[] out = new byte[dkLen];
        int pos = 0;
        for (int blk = 1; blk <= blocks; blk++) {
            byte[] saltBlk = new byte[salt.length + 4];
            System.arraycopy(salt, 0, saltBlk, 0, salt.length);
            saltBlk[salt.length]     = (byte) (blk >>> 24);
            saltBlk[salt.length + 1] = (byte) (blk >>> 16);
            saltBlk[salt.length + 2] = (byte) (blk >>> 8);
            saltBlk[salt.length + 3] = (byte) blk;
            byte[] u = hmac(password, saltBlk);
            byte[] t = new byte[32];
            System.arraycopy(u, 0, t, 0, 32);
            for (int iter = 1; iter < iterations; iter++) {
                u = hmac(password, u);
                for (int j = 0; j < 32; j++) {
                    t[j] ^= u[j];
                }
            }
            int take = Math.min(32, dkLen - pos);
            System.arraycopy(t, 0, out, pos, take);
            pos += take;
        }
        return out;
    }

    public static void wipe(byte[] buf) {
        if (buf != null) {
            for (int i = 0; i < buf.length; i++) {
                buf[i] = 0;
            }
        }
    }
}
