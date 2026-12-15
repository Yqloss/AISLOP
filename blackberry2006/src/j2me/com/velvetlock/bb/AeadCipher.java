package com.velvetlock.bb;

/**
 * VelvetLock CLDC 1.1 RFC 8439 ChaCha20-Poly1305 IETF AEAD.
 * Pure primitive int[] / long[] arithmetic with constant-time tag verification.
 */
public final class AeadCipher {
    // ASCII "expand 32-byte k"
    private static final int SIGMA0 = 0x61707865;
    private static final int SIGMA1 = 0x3320646E;
    private static final int SIGMA2 = 0x79622D32;
    private static final int SIGMA3 = 0x6B206574;

    private AeadCipher() {
    }

    private static int loadLe32(byte[] b, int off) {
        return (b[off] & 0xFF)
             | ((b[off + 1] & 0xFF) << 8)
             | ((b[off + 2] & 0xFF) << 16)
             | ((b[off + 3] & 0xFF) << 24);
    }

    private static void storeLe32(byte[] b, int off, int v) {
        b[off]     = (byte) (v & 0xFF);
        b[off + 1] = (byte) ((v >>> 8) & 0xFF);
        b[off + 2] = (byte) ((v >>> 16) & 0xFF);
        b[off + 3] = (byte) ((v >>> 24) & 0xFF);
    }

    private static void storeLe64(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) {
            b[off + i] = (byte) ((v >>> (i * 8)) & 0xFFL);
        }
    }

    private static int rol(int v, int bits) {
        return (v << bits) | (v >>> (32 - bits));
    }

    private static void qround(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] = rol(s[d] ^ s[a], 16);
        s[c] += s[d]; s[b] = rol(s[b] ^ s[c], 12);
        s[a] += s[b]; s[d] = rol(s[d] ^ s[a], 8);
        s[c] += s[d]; s[b] = rol(s[b] ^ s[c], 7);
    }

    private static void chachaBlock(byte[] key32, int counter, byte[] nonce12, byte[] out64) {
        int[] init = new int[16];
        init[0] = SIGMA0;
        init[1] = SIGMA1;
        init[2] = SIGMA2;
        init[3] = SIGMA3;
        for (int i = 0; i < 8; i++) {
            init[4 + i] = loadLe32(key32, i * 4);
        }
        init[12] = counter;
        init[13] = loadLe32(nonce12, 0);
        init[14] = loadLe32(nonce12, 4);
        init[15] = loadLe32(nonce12, 8);

        int[] w = new int[16];
        System.arraycopy(init, 0, w, 0, 16);
        for (int r = 0; r < 10; r++) {
            qround(w, 0, 4, 8, 12);
            qround(w, 1, 5, 9, 13);
            qround(w, 2, 6, 10, 14);
            qround(w, 3, 7, 11, 15);
            qround(w, 0, 5, 10, 15);
            qround(w, 1, 6, 11, 12);
            qround(w, 2, 7, 8, 13);
            qround(w, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) {
            storeLe32(out64, i * 4, w[i] + init[i]);
        }
    }

    private static byte[] chachaXor(byte[] key32, int initCounter, byte[] nonce12, byte[] input, int inOff, int len) {
        byte[] out = new byte[len];
        byte[] ks = new byte[64];
        int ctr = initCounter;
        int pos = 0;
        while (pos < len) {
            chachaBlock(key32, ctr++, nonce12, ks);
            int take = Math.min(64, len - pos);
            for (int i = 0; i < take; i++) {
                out[pos + i] = (byte) (input[inOff + pos + i] ^ ks[i]);
            }
            pos += take;
        }
        Sha256.wipe(ks);
        return out;
    }

    private static byte[] poly1305(byte[] otk32, byte[] aad, byte[] ct) {
        long r0 = (loadLe32(otk32, 0) & 0x03FFFFFFL);
        long r1 = ((loadLe32(otk32, 3) >>> 2) & 0x03FFFF03L);
        long r2 = ((loadLe32(otk32, 6) >>> 4) & 0x03FFC0FFL);
        long r3 = ((loadLe32(otk32, 9) >>> 6) & 0x03F03FFFL);
        long r4 = ((loadLe32(otk32, 12) >>> 8) & 0x000FFFFFL);

        long s1 = r1 * 5L;
        long s2 = r2 * 5L;
        long s3 = r3 * 5L;
        long s4 = r4 * 5L;

        long[] h = new long[5];

        // Build RFC 8439 Poly1305 MAC data stream in 16-byte blocks
        int aadPad = (16 - (aad.length & 15)) & 15;
        int ctPad = (16 - (ct.length & 15)) & 15;
        int totalLen = aad.length + aadPad + ct.length + ctPad + 16;
        byte[] macInput = new byte[totalLen];
        int p = 0;
        System.arraycopy(aad, 0, macInput, p, aad.length);
        p += aad.length + aadPad;
        System.arraycopy(ct, 0, macInput, p, ct.length);
        p += ct.length + ctPad;
        storeLe64(macInput, p, (long) aad.length);
        storeLe64(macInput, p + 8, (long) ct.length);

        for (int off = 0; off < totalLen; off += 16) {
            long t0 = loadLe32(macInput, off) & 0xFFFFFFFFL;
            long t1 = loadLe32(macInput, off + 4) & 0xFFFFFFFFL;
            long t2 = loadLe32(macInput, off + 8) & 0xFFFFFFFFL;
            long t3 = loadLe32(macInput, off + 12) & 0xFFFFFFFFL;

            h[0] += t0 & 0x3FFFFFFL;
            h[1] += ((t0 >>> 26) | (t1 << 6)) & 0x3FFFFFFL;
            h[2] += ((t1 >>> 20) | (t2 << 12)) & 0x3FFFFFFL;
            h[3] += ((t2 >>> 14) | (t3 << 18)) & 0x3FFFFFFL;
            h[4] += (t3 >>> 8) | (1L << 24);

            long d0 = h[0] * r0 + h[1] * s4 + h[2] * s3 + h[3] * s2 + h[4] * s1;
            long d1 = h[0] * r1 + h[1] * r0 + h[2] * s4 + h[3] * s3 + h[4] * s2;
            long d2 = h[0] * r2 + h[1] * r1 + h[2] * r0 + h[3] * s4 + h[4] * s3;
            long d3 = h[0] * r3 + h[1] * r2 + h[2] * r1 + h[3] * r0 + h[4] * s4;
            long d4 = h[0] * r4 + h[1] * r3 + h[2] * r2 + h[3] * r1 + h[4] * r0;

            long c;
            c = d0 >>> 26; h[0] = d0 & 0x3FFFFFFL; d1 += c;
            c = d1 >>> 26; h[1] = d1 & 0x3FFFFFFL; d2 += c;
            c = d2 >>> 26; h[2] = d2 & 0x3FFFFFFL; d3 += c;
            c = d3 >>> 26; h[3] = d3 & 0x3FFFFFFL; d4 += c;
            c = d4 >>> 26; h[4] = d4 & 0x3FFFFFFL; h[0] += c * 5L;
            c = h[0] >>> 26; h[0] &= 0x3FFFFFFL; h[1] += c;
        }

        // Full carry propagation
        long c;
        c = h[1] >>> 26; h[1] &= 0x3FFFFFFL; h[2] += c;
        c = h[2] >>> 26; h[2] &= 0x3FFFFFFL; h[3] += c;
        c = h[3] >>> 26; h[3] &= 0x3FFFFFFL; h[4] += c;
        c = h[4] >>> 26; h[4] &= 0x3FFFFFFL; h[0] += c * 5L;
        c = h[0] >>> 26; h[0] &= 0x3FFFFFFL; h[1] += c;

        // Compute h + 5 - 2^130
        long g0 = h[0] + 5L; c = g0 >>> 26; g0 &= 0x3FFFFFFL;
        long g1 = h[1] + c;  c = g1 >>> 26; g1 &= 0x3FFFFFFL;
        long g2 = h[2] + c;  c = g2 >>> 26; g2 &= 0x3FFFFFFL;
        long g3 = h[3] + c;  c = g3 >>> 26; g3 &= 0x3FFFFFFL;
        long g4 = h[4] + c - (1L << 26);

        // If g4 < 0 (bit 63 == 1), keep h; else use g
        long keepH = -(g4 >>> 63);
        long useG = ~keepH;
        h[0] = (h[0] & keepH) | (g0 & useG);
        h[1] = (h[1] & keepH) | (g1 & useG);
        h[2] = (h[2] & keepH) | (g2 & useG);
        h[3] = (h[3] & keepH) | (g3 & useG);
        h[4] = (h[4] & keepH) | (g4 & useG);

        // Assemble 128-bit integer and add second half of one-time key
        long f0 = (h[0] | (h[1] << 26)) & 0xFFFFFFFFL;
        long f1 = ((h[1] >>> 6) | (h[2] << 20)) & 0xFFFFFFFFL;
        long f2 = ((h[2] >>> 12) | (h[3] << 14)) & 0xFFFFFFFFL;
        long f3 = ((h[3] >>> 18) | (h[4] << 8)) & 0xFFFFFFFFL;

        f0 += loadLe32(otk32, 16) & 0xFFFFFFFFL;
        f1 += (loadLe32(otk32, 20) & 0xFFFFFFFFL) + (f0 >>> 32);
        f2 += (loadLe32(otk32, 24) & 0xFFFFFFFFL) + (f1 >>> 32);
        f3 += (loadLe32(otk32, 28) & 0xFFFFFFFFL) + (f2 >>> 32);

        byte[] tag = new byte[16];
        storeLe32(tag, 0, (int) f0);
        storeLe32(tag, 4, (int) f1);
        storeLe32(tag, 8, (int) f2);
        storeLe32(tag, 12, (int) f3);
        return tag;
    }

    public static byte[] encrypt(byte[] key32, byte[] nonce12, byte[] aad, byte[] plaintext) {
        if (key32.length != 32 || nonce12.length != 12) {
            throw new IllegalArgumentException("Invalid key/nonce length");
        }
        byte[] block0 = new byte[64];
        chachaBlock(key32, 0, nonce12, block0);
        byte[] otk = new byte[32];
        System.arraycopy(block0, 0, otk, 0, 32);
        Sha256.wipe(block0);

        byte[] ct = chachaXor(key32, 1, nonce12, plaintext, 0, plaintext.length);
        byte[] tag = poly1305(otk, aad != null ? aad : new byte[0], ct);
        Sha256.wipe(otk);

        byte[] out = new byte[ct.length + 16];
        System.arraycopy(ct, 0, out, 0, ct.length);
        System.arraycopy(tag, 0, out, ct.length, 16);
        return out;
    }

    public static byte[] decrypt(byte[] key32, byte[] nonce12, byte[] aad, byte[] ctWithTag) {
        if (key32.length != 32 || nonce12.length != 12 || ctWithTag.length < 16) {
            throw new IllegalArgumentException("Invalid AEAD input");
        }
        int ctLen = ctWithTag.length - 16;
        byte[] ct = new byte[ctLen];
        System.arraycopy(ctWithTag, 0, ct, 0, ctLen);

        byte[] block0 = new byte[64];
        chachaBlock(key32, 0, nonce12, block0);
        byte[] otk = new byte[32];
        System.arraycopy(block0, 0, otk, 0, 32);
        Sha256.wipe(block0);

        byte[] expected = poly1305(otk, aad != null ? aad : new byte[0], ct);
        Sha256.wipe(otk);

        int diff = 0;
        for (int i = 0; i < 16; i++) {
            diff |= (expected[i] ^ ctWithTag[ctLen + i]) & 0xFF;
        }
        if (diff != 0) {
            throw new SecurityException("ChaCha20-Poly1305 authentication failed");
        }
        return chachaXor(key32, 1, nonce12, ct, 0, ctLen);
    }
}
