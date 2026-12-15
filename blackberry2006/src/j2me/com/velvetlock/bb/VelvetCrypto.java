package com.velvetlock.bb;

import java.util.Hashtable;
import java.util.Random;

/**
 * VelvetLock Protocol v1 (VL1) high-level cryptographic state machine
 * written in strict Java ME CLDC 1.1 (no generics, no BigInteger, no javax.crypto).
 */
public final class VelvetCrypto {
    public static final int MAX_SKIP = 64;
    public static final int FLAG_X3DH_INIT = 0x01;
    public static final int FLAG_CHAFF = 0x02;

    private static final int[] BUCKETS = { 256, 1024, 4096, 16384, 65536 };
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();

    private static final String[] EMOJI_TABLE = {
        "\uD83D\uDD12", "\uD83E\uDD8A", "\uD83C\uDF19", "\uD83C\uDF39",
        "\u26A1",       "\uD83C\uDF53", "\uD83E\uDD8B", "\uD83D\uDC8E",
        "\uD83D\uDD25", "\u2744\uFE0F", "\uD83D\uDC31", "\uD83D\uDC30",
        "\uD83C\uDF80", "\uD83C\uDF52", "\uD83C\uDF0C", "\uD83D\uDD2E",
        "\uD83D\uDDDD\uFE0F", "\uD83D\uDEE1\uFE0F", "\uD83C\uDFA7", "\uD83C\uDF38",
        "\uD83D\uDD4A\uFE0F", "\uD83D\uDDA4", "\uD83D\uDCAB", "\uD83C\uDF77",
        "\uD83E\uDDF8", "\uD83C\uDFAD", "\uD83D\uDC51", "\uD83C\uDF0A",
        "\uD83C\uDF40", "\uD83E\uDD84", "\uD83D\uDC8C", "\uD83D\uDD14"
    };

    private static byte[] rngState = Sha256.digest(
        ascii("VL1:BB2006:ENTROPY:" + System.currentTimeMillis() + ":" + Runtime.getRuntime().freeMemory())
    );
    private static long rngCounter = 1L;

    public interface KeySource {
        byte[] nextPrivateKey();
    }

    private VelvetCrypto() {
    }

    public static synchronized void stirEntropy(byte[] extra) {
        byte[] combined = concat(rngState, extra);
        rngState = Sha256.digest(combined);
        Sha256.wipe(combined);
    }

    public static synchronized byte[] randomBytes(int len) {
        byte[] out = new byte[len];
        Random r = new Random(System.currentTimeMillis() ^ (rngCounter * 0x9E3779B97F4A7C15L));
        int written = 0;
        while (written < len) {
            byte[] seed = new byte[32 + 16];
            System.arraycopy(rngState, 0, seed, 0, 32);
            writeLongBe(seed, 32, rngCounter++);
            writeLongBe(seed, 40, r.nextLong() ^ System.currentTimeMillis());
            byte[] block = Sha256.digest(seed);
            rngState = Sha256.digest(concat(block, ascii("VL1:RNG")));
            int take = Math.min(32, len - written);
            System.arraycopy(block, 0, out, written, take);
            written += take;
            Sha256.wipe(seed);
            Sha256.wipe(block);
        }
        return out;
    }

    public static byte[] ascii(String s) {
        int n = s.length();
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) {
            b[i] = (byte) s.charAt(i);
        }
        return b;
    }

    public static byte[] toUtf8(String s) {
        try {
            return s.getBytes("UTF-8");
        } catch (Exception e) {
            return ascii(s);
        }
    }

    public static String fromUtf8(byte[] b) {
        try {
            return new String(b, "UTF-8");
        } catch (Exception e) {
            return new String(b);
        }
    }

    public static String toHex(byte[] b) {
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            int v = b[i] & 0xFF;
            out[i * 2] = HEX_CHARS[v >>> 4];
            out[i * 2 + 1] = HEX_CHARS[v & 0x0F];
        }
        return new String(out);
    }

    public static byte[] fromHex(String h) {
        int len = h.length();
        if ((len & 1) != 0) {
            throw new IllegalArgumentException("Odd hex string length");
        }
        byte[] out = new byte[len / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(h.charAt(i * 2), 16);
            int lo = Character.digit(h.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex char");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    public static byte[] concat3(byte[] a, byte[] b, byte[] c) {
        byte[] out = new byte[a.length + b.length + c.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        System.arraycopy(c, 0, out, a.length + b.length, c.length);
        return out;
    }

    public static byte[] slice(byte[] src, int off, int len) {
        byte[] out = new byte[len];
        System.arraycopy(src, off, out, 0, len);
        return out;
    }

    public static boolean bytesEqual(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= (a[i] ^ b[i]) & 0xFF;
        }
        return diff == 0;
    }

    public static int compareBytes(byte[] a, byte[] b) {
        int n = Math.min(a.length, b.length);
        for (int i = 0; i < n; i++) {
            int ua = a[i] & 0xFF;
            int ub = b[i] & 0xFF;
            if (ua != ub) {
                return ua - ub;
            }
        }
        return a.length - b.length;
    }

    public static void writeU32Be(byte[] out, int off, int v) {
        out[off]     = (byte) ((v >>> 24) & 0xFF);
        out[off + 1] = (byte) ((v >>> 16) & 0xFF);
        out[off + 2] = (byte) ((v >>> 8) & 0xFF);
        out[off + 3] = (byte) (v & 0xFF);
    }

    public static int readU32Be(byte[] in, int off) {
        return ((in[off] & 0xFF) << 24)
             | ((in[off + 1] & 0xFF) << 16)
             | ((in[off + 2] & 0xFF) << 8)
             | (in[off + 3] & 0xFF);
    }

    public static void writeLongBe(byte[] out, int off, long v) {
        for (int i = 0; i < 8; i++) {
            out[off + i] = (byte) ((v >>> ((7 - i) * 8)) & 0xFFL);
        }
    }

    public static long readLongBe(byte[] in, int off) {
        long v = 0L;
        for (int i = 0; i < 8; i++) {
            v = (v << 8) | (in[off + i] & 0xFFL);
        }
        return v;
    }

    private static int chooseBucket(int payloadLen) {
        int needed = 4 + payloadLen;
        for (int i = 0; i < BUCKETS.length; i++) {
            if (BUCKETS[i] >= needed) {
                return BUCKETS[i];
            }
        }
        return ((needed + 4095) / 4096) * 4096;
    }

    public static byte[] padBucket(byte[] payload, boolean zeroPad) {
        int b = chooseBucket(payload.length);
        byte[] out = new byte[b];
        writeU32Be(out, 0, payload.length);
        System.arraycopy(payload, 0, out, 4, payload.length);
        if (!zeroPad && b > 4 + payload.length) {
            byte[] pad = randomBytes(b - 4 - payload.length);
            System.arraycopy(pad, 0, out, 4 + payload.length, pad.length);
        }
        return out;
    }

    public static byte[] unpadBucket(byte[] buf) {
        if (buf == null || buf.length < 4) {
            throw new IllegalArgumentException("Padded buffer too short");
        }
        int len = readU32Be(buf, 0);
        if (len < 0 || 4 + len > buf.length) {
            throw new IllegalArgumentException("Invalid padded payload length");
        }
        return slice(buf, 4, len);
    }

    public static byte[] mailboxId(byte[] ikPub32) {
        return Sha256.digest(concat(ascii("VL1:MAILBOX:"), ikPub32));
    }

    public static String safetyNumber(byte[] ikA, byte[] ikB) {
        byte[] combined = (compareBytes(ikA, ikB) <= 0) ? concat(ikA, ikB) : concat(ikB, ikA);
        byte[] buf = Sha256.hkdf(new byte[0], combined, ascii("VL1:SAFETY_NUM"), 48);
        StringBuffer sb = new StringBuffer(72);
        for (int g = 0; g < 12; g++) {
            if (g > 0) {
                sb.append(' ');
            }
            long u32 = readU32Be(buf, g * 4) & 0xFFFFFFFFL;
            long val = u32 % 100000L;
            String s = Long.toString(val);
            for (int pad = s.length(); pad < 5; pad++) {
                sb.append('0');
            }
            sb.append(s);
        }
        return sb.toString();
    }

    public static String[] safetyEmojis(byte[] ikA, byte[] ikB) {
        byte[] combined = (compareBytes(ikA, ikB) <= 0) ? concat(ikA, ikB) : concat(ikB, ikA);
        byte[] ebuf = Sha256.digest(concat(ascii("VL1:SAFETY_EMOJI:"), combined));
        String[] out = new String[8];
        for (int i = 0; i < 8; i++) {
            out[i] = EMOJI_TABLE[(ebuf[i] & 0xFF) % 32];
        }
        return out;
    }

    public static byte[][] kdfRk(byte[] rk, byte[] dhOut) {
        byte[] okm = Sha256.hkdf(rk, dhOut, ascii("VL1:RATCHET_RK"), 64);
        byte[][] pair = new byte[2][];
        pair[0] = slice(okm, 0, 32);
        pair[1] = slice(okm, 32, 32);
        Sha256.wipe(okm);
        return pair;
    }

    public static byte[][] kdfCk(byte[] ck) {
        byte[][] pair = new byte[2][];
        pair[0] = Sha256.hmac(ck, new byte[] { 0x01 });
        pair[1] = Sha256.hmac(ck, new byte[] { 0x02 });
        return pair;
    }

    public static byte[] msgNonce(byte[] mk) {
        return Sha256.hkdf(new byte[0], mk, ascii("VL1:MSG_NONCE"), 12);
    }

    public static byte[] x3dhRootKey(
            byte[] myIkPriv, byte[] myEkOrSpkPriv,
            byte[] peerIkPub, byte[] peerSpkOrEkPub,
            byte[] psk32, boolean isInitiator) {
        byte[] psk = (psk32 != null && psk32.length == 32) ? psk32 : new byte[32];
        byte[] dh1;
        byte[] dh2;
        byte[] dh3;
        if (isInitiator) {
            dh1 = X25519.sharedSecret(myIkPriv, peerSpkOrEkPub);
            dh2 = X25519.sharedSecret(myEkOrSpkPriv, peerIkPub);
            dh3 = X25519.sharedSecret(myEkOrSpkPriv, peerSpkOrEkPub);
        } else {
            dh1 = X25519.sharedSecret(myEkOrSpkPriv, peerIkPub);
            dh2 = X25519.sharedSecret(myIkPriv, peerSpkOrEkPub);
            dh3 = X25519.sharedSecret(myEkOrSpkPriv, peerSpkOrEkPub);
        }
        byte[] ikm = new byte[128];
        System.arraycopy(dh1, 0, ikm, 0, 32);
        System.arraycopy(dh2, 0, ikm, 32, 32);
        System.arraycopy(dh3, 0, ikm, 64, 32);
        System.arraycopy(psk, 0, ikm, 96, 32);
        byte[] rk0 = Sha256.hkdf(new byte[32], ikm, ascii("VL1:X3DH_INIT"), 32);
        Sha256.wipe(dh1);
        Sha256.wipe(dh2);
        Sha256.wipe(dh3);
        Sha256.wipe(ikm);
        return rk0;
    }

    public static final class RatchetSession {
        public byte[] rk;
        public byte[] dhsPriv;
        public byte[] dhsPub;
        public byte[] dhrPub;
        public byte[] cks;
        public byte[] ckr;
        public int ns;
        public int nr;
        public int pn;
        public boolean zeroPad;
        private final Hashtable skipped = new Hashtable();

        public static RatchetSession initAlice(
                byte[] aliceIkPriv, byte[] aliceEkPriv,
                byte[] bobIkPub, byte[] bobSpkPub,
                byte[] psk32, boolean zeroPad) {
            RatchetSession s = new RatchetSession();
            s.zeroPad = zeroPad;
            byte[] rk0 = x3dhRootKey(aliceIkPriv, aliceEkPriv, bobIkPub, bobSpkPub, psk32, true);
            s.dhsPriv = slice(aliceEkPriv, 0, 32);
            s.dhsPub = X25519.publicFromPrivate(s.dhsPriv);
            s.dhrPub = slice(bobSpkPub, 0, 32);
            byte[] dh = X25519.sharedSecret(s.dhsPriv, s.dhrPub);
            byte[][] next = kdfRk(rk0, dh);
            s.rk = next[0];
            s.cks = next[1];
            Sha256.wipe(rk0);
            Sha256.wipe(dh);
            return s;
        }

        public static RatchetSession initBob(
                byte[] bobIkPriv, byte[] bobSpkPriv,
                byte[] aliceIkPub, byte[] aliceEkPub,
                byte[] psk32, boolean zeroPad) {
            RatchetSession s = new RatchetSession();
            s.zeroPad = zeroPad;
            s.rk = x3dhRootKey(bobIkPriv, bobSpkPriv, aliceIkPub, aliceEkPub, psk32, false);
            s.dhsPriv = slice(bobSpkPriv, 0, 32);
            s.dhsPub = X25519.publicFromPrivate(s.dhsPriv);
            return s;
        }

        public byte[] encrypt(byte[] payload) {
            if (cks == null) {
                throw new IllegalStateException("Sending chain not initialized");
            }
            byte[][] step = kdfCk(cks);
            byte[] mk = step[0];
            Sha256.wipe(cks);
            cks = step[1];

            byte[] header = new byte[40];
            System.arraycopy(dhsPub, 0, header, 0, 32);
            writeU32Be(header, 32, pn);
            writeU32Be(header, 36, ns);
            ns++;

            byte[] nonce = msgNonce(mk);
            byte[] padded = padBucket(payload, zeroPad);
            byte[] ct = AeadCipher.encrypt(mk, nonce, header, padded);
            Sha256.wipe(mk);
            Sha256.wipe(nonce);
            Sha256.wipe(padded);
            return concat(header, ct);
        }

        public byte[] decrypt(byte[] ratchetMsg, KeySource keySource) {
            if (ratchetMsg == null || ratchetMsg.length < 40 + 16) {
                throw new IllegalArgumentException("Ratchet message too short");
            }
            byte[] header = slice(ratchetMsg, 0, 40);
            byte[] dhPub = slice(header, 0, 32);
            int msgPn = readU32Be(header, 32);
            int msgN = readU32Be(header, 36);
            byte[] ct = slice(ratchetMsg, 40, ratchetMsg.length - 40);

            String skipKey = toHex(dhPub) + ":" + msgN;
            byte[] savedMk = (byte[]) skipped.get(skipKey);
            if (savedMk != null) {
                byte[] nonce = msgNonce(savedMk);
                byte[] padded = AeadCipher.decrypt(savedMk, nonce, header, ct);
                skipped.remove(skipKey);
                Sha256.wipe(savedMk);
                Sha256.wipe(nonce);
                byte[] plain = unpadBucket(padded);
                Sha256.wipe(padded);
                return plain;
            }

            // Copy state for atomic commit on successful AEAD verification
            byte[] nRk = rk != null ? slice(rk, 0, 32) : null;
            byte[] nDhsPriv = dhsPriv != null ? slice(dhsPriv, 0, 32) : null;
            byte[] nDhsPub = dhsPub != null ? slice(dhsPub, 0, 32) : null;
            byte[] nDhrPub = dhrPub != null ? slice(dhrPub, 0, 32) : null;
            byte[] nCks = cks != null ? slice(cks, 0, 32) : null;
            byte[] nCkr = ckr != null ? slice(ckr, 0, 32) : null;
            int nNs = ns;
            int nNr = nr;
            int nPn = pn;
            Hashtable newSkipped = new Hashtable();

            if (nDhrPub == null || !bytesEqual(dhPub, nDhrPub)) {
                if (nCkr != null) {
                    if (msgPn < nNr || msgPn - nNr > MAX_SKIP) {
                        throw new IllegalArgumentException("Too many skipped keys in previous chain");
                    }
                    while (nNr < msgPn) {
                        byte[][] skStep = kdfCk(nCkr);
                        newSkipped.put(toHex(nDhrPub) + ":" + nNr, skStep[0]);
                        nCkr = skStep[1];
                        nNr++;
                    }
                }
                nPn = nNs;
                nNs = 0;
                nNr = 0;
                nDhrPub = dhPub;

                byte[] dh1 = X25519.sharedSecret(nDhsPriv, nDhrPub);
                byte[][] rStep = kdfRk(nRk, dh1);
                nRk = rStep[0];
                nCkr = rStep[1];
                Sha256.wipe(dh1);

                nDhsPriv = (keySource != null) ? keySource.nextPrivateKey() : randomBytes(32);
                nDhsPub = X25519.publicFromPrivate(nDhsPriv);
                byte[] dh2 = X25519.sharedSecret(nDhsPriv, nDhrPub);
                byte[][] sStep = kdfRk(nRk, dh2);
                nRk = sStep[0];
                nCks = sStep[1];
                Sha256.wipe(dh2);
            }

            if (msgN < nNr || msgN - nNr > MAX_SKIP) {
                throw new IllegalArgumentException("Invalid or excessive message skip");
            }
            while (nNr < msgN) {
                byte[][] skStep = kdfCk(nCkr);
                newSkipped.put(toHex(nDhrPub) + ":" + nNr, skStep[0]);
                nCkr = skStep[1];
                nNr++;
            }

            byte[][] step = kdfCk(nCkr);
            byte[] mk = step[0];
            nCkr = step[1];
            nNr++;

            byte[] nonce = msgNonce(mk);
            byte[] padded = AeadCipher.decrypt(mk, nonce, header, ct);
            byte[] plain = unpadBucket(padded);
            Sha256.wipe(mk);
            Sha256.wipe(nonce);
            Sha256.wipe(padded);

            // Commit new state after AEAD verified
            rk = nRk;
            dhsPriv = nDhsPriv;
            dhsPub = nDhsPub;
            dhrPub = nDhrPub;
            cks = nCks;
            ckr = nCkr;
            ns = nNs;
            nr = nNr;
            pn = nPn;
            java.util.Enumeration keys = newSkipped.keys();
            while (keys.hasMoreElements()) {
                Object k = keys.nextElement();
                skipped.put(k, newSkipped.get(k));
            }
            return plain;
        }

        public void wipe() {
            Sha256.wipe(rk);
            Sha256.wipe(dhsPriv);
            Sha256.wipe(dhsPub);
            Sha256.wipe(dhrPub);
            Sha256.wipe(cks);
            Sha256.wipe(ckr);
            java.util.Enumeration vals = skipped.elements();
            while (vals.hasMoreElements()) {
                Sha256.wipe((byte[]) vals.nextElement());
            }
            skipped.clear();
        }
    }

    public static final class UnsealedEnvelope {
        public final int version;
        public final int flags;
        public final byte[] senderIkPub;
        public final byte[] body;

        public UnsealedEnvelope(int version, int flags, byte[] senderIkPub, byte[] body) {
            this.version = version;
            this.flags = flags;
            this.senderIkPub = senderIkPub;
            this.body = body;
        }
    }

    public static byte[] sealEnvelope(
            byte[] recipientIkPub32, byte[] senderIkPub32,
            int flags, byte[] innerBody,
            byte[] ephPrivOrNull, boolean zeroPad) {
        byte[] ephPriv = (ephPrivOrNull != null) ? ephPrivOrNull : randomBytes(32);
        byte[] ephPub = X25519.publicFromPrivate(ephPriv);
        byte[] inner = new byte[34 + innerBody.length];
        inner[0] = 0x01;
        inner[1] = (byte) (flags & 0xFF);
        System.arraycopy(senderIkPub32, 0, inner, 2, 32);
        System.arraycopy(innerBody, 0, inner, 34, innerBody.length);

        byte[] shared = X25519.sharedSecret(ephPriv, recipientIkPub32);
        byte[] salt = concat(ephPub, recipientIkPub32);
        byte[] okm = Sha256.hkdf(salt, shared, ascii("VL1:SEALED_SENDER"), 44);
        byte[] sealKey = slice(okm, 0, 32);
        byte[] sealNonce = slice(okm, 32, 12);
        byte[] mbox = mailboxId(recipientIkPub32);
        byte[] aad = concat3(ascii("VL1S"), ephPub, mbox);
        byte[] padded = padBucket(inner, zeroPad);
        byte[] ct = AeadCipher.encrypt(sealKey, sealNonce, aad, padded);

        Sha256.wipe(shared);
        Sha256.wipe(okm);
        Sha256.wipe(sealKey);
        Sha256.wipe(sealNonce);
        Sha256.wipe(padded);
        if (ephPrivOrNull == null) {
            Sha256.wipe(ephPriv);
        }
        return concat3(ascii("VL1S"), ephPub, ct);
    }

    public static UnsealedEnvelope unsealEnvelope(byte[] recipientIkPriv32, byte[] sealedBlob) {
        if (sealedBlob == null || sealedBlob.length < 36 + 16) {
            throw new IllegalArgumentException("Sealed blob too short");
        }
        if (sealedBlob[0] != 'V' || sealedBlob[1] != 'L' || sealedBlob[2] != '1' || sealedBlob[3] != 'S') {
            throw new IllegalArgumentException("Invalid VL1S magic");
        }
        byte[] ephPub = slice(sealedBlob, 4, 32);
        byte[] ct = slice(sealedBlob, 36, sealedBlob.length - 36);
        byte[] recipientIkPub = X25519.publicFromPrivate(recipientIkPriv32);
        byte[] mbox = mailboxId(recipientIkPub);
        byte[] shared = X25519.sharedSecret(recipientIkPriv32, ephPub);
        byte[] salt = concat(ephPub, recipientIkPub);
        byte[] okm = Sha256.hkdf(salt, shared, ascii("VL1:SEALED_SENDER"), 44);
        byte[] sealKey = slice(okm, 0, 32);
        byte[] sealNonce = slice(okm, 32, 12);
        byte[] aad = concat3(ascii("VL1S"), ephPub, mbox);
        byte[] padded = AeadCipher.decrypt(sealKey, sealNonce, aad, ct);
        byte[] inner = unpadBucket(padded);

        Sha256.wipe(shared);
        Sha256.wipe(okm);
        Sha256.wipe(sealKey);
        Sha256.wipe(sealNonce);
        Sha256.wipe(padded);

        if (inner.length < 34 || inner[0] != 0x01) {
            throw new IllegalArgumentException("Invalid inner VL1S envelope");
        }
        int flags = inner[1] & 0xFF;
        byte[] senderIk = slice(inner, 2, 32);
        byte[] body = slice(inner, 34, inner.length - 34);
        return new UnsealedEnvelope(inner[0] & 0xFF, flags, senderIk, body);
    }

    public static byte[] onionWrapDeliver(
            byte[] relayPub32, byte[] destMailbox32,
            byte[] innerBlob, byte[] ephPrivOrNull) {
        byte[] ephPriv = (ephPrivOrNull != null) ? ephPrivOrNull : randomBytes(32);
        byte[] ephPub = X25519.publicFromPrivate(ephPriv);
        byte[] shared = X25519.sharedSecret(ephPriv, relayPub32);
        byte[] okm = Sha256.hkdf(concat(ephPub, relayPub32), shared, ascii("VL1:ONION_HOP"), 44);
        byte[] key = slice(okm, 0, 32);
        byte[] nonce = slice(okm, 32, 12);
        byte[] aad = concat(ascii("VL1O"), ephPub);
        byte[] plain = concat3(new byte[] { 0x02 }, destMailbox32, innerBlob);
        byte[] ct = AeadCipher.encrypt(key, nonce, aad, plain);
        Sha256.wipe(shared);
        Sha256.wipe(okm);
        Sha256.wipe(key);
        Sha256.wipe(nonce);
        if (ephPrivOrNull == null) {
            Sha256.wipe(ephPriv);
        }
        return concat3(ascii("VL1O"), ephPub, ct);
    }

    public static byte[] onionUnwrap(byte[] relayPriv32, byte[] onionBlob) {
        if (onionBlob == null || onionBlob.length < 36 + 16) {
            throw new IllegalArgumentException("Onion blob too short");
        }
        if (onionBlob[0] != 'V' || onionBlob[1] != 'L' || onionBlob[2] != '1' || onionBlob[3] != 'O') {
            throw new IllegalArgumentException("Invalid VL1O magic");
        }
        byte[] ephPub = slice(onionBlob, 4, 32);
        byte[] ct = slice(onionBlob, 36, onionBlob.length - 36);
        byte[] relayPub = X25519.publicFromPrivate(relayPriv32);
        byte[] shared = X25519.sharedSecret(relayPriv32, ephPub);
        byte[] okm = Sha256.hkdf(concat(ephPub, relayPub), shared, ascii("VL1:ONION_HOP"), 44);
        byte[] key = slice(okm, 0, 32);
        byte[] nonce = slice(okm, 32, 12);
        byte[] aad = concat(ascii("VL1O"), ephPub);
        byte[] plain = AeadCipher.decrypt(key, nonce, aad, ct);
        Sha256.wipe(shared);
        Sha256.wipe(okm);
        Sha256.wipe(key);
        Sha256.wipe(nonce);
        return plain;
    }

    public static byte[] vaultEncrypt(String password, byte[] salt16, int iterations, byte[] nonce12, byte[] plaintext) {
        byte[] header = new byte[36];
        header[0] = 'V'; header[1] = 'L'; header[2] = '1'; header[3] = 'V';
        System.arraycopy(salt16, 0, header, 4, 16);
        writeU32Be(header, 20, iterations);
        System.arraycopy(nonce12, 0, header, 24, 12);
        byte[] key = Sha256.pbkdf2(toUtf8(password), salt16, iterations, 32);
        byte[] ct = AeadCipher.encrypt(key, nonce12, header, plaintext);
        Sha256.wipe(key);
        return concat(header, ct);
    }

    public static byte[] vaultDecrypt(String password, byte[] vaultBlob) {
        if (vaultBlob == null || vaultBlob.length < 36 + 16) {
            throw new IllegalArgumentException("Vault blob too short");
        }
        if (vaultBlob[0] != 'V' || vaultBlob[1] != 'L' || vaultBlob[2] != '1' || vaultBlob[3] != 'V') {
            throw new IllegalArgumentException("Invalid VL1V magic");
        }
        byte[] header = slice(vaultBlob, 0, 36);
        byte[] salt16 = slice(vaultBlob, 4, 16);
        int iterations = readU32Be(vaultBlob, 20);
        byte[] nonce12 = slice(vaultBlob, 24, 12);
        byte[] ct = slice(vaultBlob, 36, vaultBlob.length - 36);
        byte[] key = Sha256.pbkdf2(toUtf8(password), salt16, iterations, 32);
        byte[] plain = AeadCipher.decrypt(key, nonce12, header, ct);
        Sha256.wipe(key);
        return plain;
    }
}
