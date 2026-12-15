import com.velvetlock.bb.AeadCipher;
import com.velvetlock.bb.BbStickers;
import com.velvetlock.bb.Sha256;
import com.velvetlock.bb.VelvetBbMidlet;
import com.velvetlock.bb.VelvetBbNet;
import com.velvetlock.bb.VelvetCrypto;
import com.velvetlock.bb.X25519;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.util.Hashtable;
import javax.microedition.lcdui.Graphics;

/**
 * Host CLI & interop runner exercising the exact CLDC 1.1 / MIDP 2.0 BlackBerry classes.
 */
public final class VelvetBbRunner {
    private static final String DEFAULT_VECTORS = "/home/yqloss/Projects/AISLOP/spec/vectors.json";

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            System.err.println("Usage: velvetlock-bb2006 <selftest|send|recv|demo-screen> [options]");
            System.exit(1);
        }
        String cmd = args[0];
        if ("selftest".equals(cmd)) {
            String path = getArg(args, "--vectors", DEFAULT_VECTORS);
            runSelftest(path);
        } else if ("send".equals(cmd)) {
            runSend(args);
        } else if ("recv".equals(cmd)) {
            runRecv(args);
        } else if ("demo-screen".equals(cmd)) {
            String id = getArg(args, "--sticker", "velvet_blackberry_2006");
            runDemoScreen(id);
        } else {
            System.err.println("Unknown command: " + cmd);
            System.exit(1);
        }
    }

    private static String getArg(String[] args, String flag, String defVal) {
        for (int i = 1; i < args.length - 1; i++) {
            if (flag.equals(args[i])) {
                return args[i + 1];
            }
        }
        return defVal;
    }

    private static boolean hasFlag(String[] args, String flag) {
        for (int i = 1; i < args.length; i++) {
            if (flag.equals(args[i])) {
                return true;
            }
        }
        return false;
    }

    private static String readFileUtf8(String path) throws IOException {
        FileInputStream fis = new FileInputStream(path);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = fis.read(buf)) != -1) {
            baos.write(buf, 0, n);
        }
        fis.close();
        return new String(baos.toByteArray(), "UTF-8");
    }

    private static String jsonStr(String json, String key, int fromIdx) {
        String needle = "\"" + key + "\"";
        int idx = json.indexOf(needle, fromIdx);
        if (idx < 0) {
            throw new RuntimeException("Missing JSON key: " + key);
        }
        int colon = json.indexOf(':', idx + needle.length());
        int q1 = json.indexOf('"', colon + 1);
        StringBuffer sb = new StringBuffer();
        int i = q1 + 1;
        while (i < json.length()) {
            char c = json.charAt(i);
            if (c == '\\') {
                char nxt = json.charAt(i + 1);
                if (nxt == '"' || nxt == '\\' || nxt == '/') {
                    sb.append(nxt);
                    i += 2;
                } else if (nxt == 'n') {
                    sb.append('\n');
                    i += 2;
                } else if (nxt == 'u') {
                    int cp = Integer.parseInt(json.substring(i + 2, i + 6), 16);
                    sb.append((char) cp);
                    i += 6;
                } else {
                    sb.append(nxt);
                    i += 2;
                }
            } else if (c == '"') {
                break;
            } else {
                sb.append(c);
                i++;
            }
        }
        return sb.toString();
    }

    private static int jsonInt(String json, String key, int fromIdx) {
        String needle = "\"" + key + "\"";
        int idx = json.indexOf(needle, fromIdx);
        int colon = json.indexOf(':', idx + needle.length());
        int i = colon + 1;
        while (i < json.length() && (json.charAt(i) == ' ' || json.charAt(i) == '\n' || json.charAt(i) == '\r' || json.charAt(i) == '\t')) {
            i++;
        }
        int start = i;
        while (i < json.length() && (Character.isDigit(json.charAt(i)) || json.charAt(i) == '-')) {
            i++;
        }
        return Integer.parseInt(json.substring(start, i));
    }

    private static void assertEq(String label, String expected, String actual) {
        if (!expected.equals(actual)) {
            throw new RuntimeException("Mismatch [" + label + "]: expected=" + expected + " actual=" + actual);
        }
    }

    private static void runSelftest(String vectorsPath) throws Exception {
        String json = readFileUtf8(vectorsPath);

        // 1. SHA-256
        assertEq("sha256_empty", jsonStr(json, "sha256_empty", 0), VelvetCrypto.toHex(Sha256.digest(new byte[0])));
        assertEq("sha256_abc", jsonStr(json, "sha256_abc", 0), VelvetCrypto.toHex(Sha256.digest(VelvetCrypto.ascii("abc"))));

        // 2. HMAC-SHA256
        int hmacPos = json.indexOf("\"hmac_sha256\"");
        assertEq("hmac_sha256",
            jsonStr(json, "mac", hmacPos),
            VelvetCrypto.toHex(Sha256.hmac(
                VelvetCrypto.fromHex(jsonStr(json, "key", hmacPos)),
                VelvetCrypto.fromHex(jsonStr(json, "data", hmacPos)))));

        // 3. HKDF-SHA256
        int hkdfPos = json.indexOf("\"hkdf_sha256\"");
        assertEq("hkdf_sha256",
            jsonStr(json, "okm", hkdfPos),
            VelvetCrypto.toHex(Sha256.hkdf(
                VelvetCrypto.fromHex(jsonStr(json, "salt", hkdfPos)),
                VelvetCrypto.fromHex(jsonStr(json, "ikm", hkdfPos)),
                VelvetCrypto.fromHex(jsonStr(json, "info", hkdfPos)),
                jsonInt(json, "len", hkdfPos))));

        // 4. X25519 RFC 7748
        int xPos = json.indexOf("\"x25519_rfc7748\"");
        byte[] privA = VelvetCrypto.fromHex(jsonStr(json, "priv_a", xPos));
        byte[] privB = VelvetCrypto.fromHex(jsonStr(json, "priv_b", xPos));
        byte[] pubA = X25519.publicFromPrivate(privA);
        byte[] pubB = X25519.publicFromPrivate(privB);
        assertEq("x25519_pub_a", jsonStr(json, "pub_a", xPos), VelvetCrypto.toHex(pubA));
        assertEq("x25519_pub_b", jsonStr(json, "pub_b", xPos), VelvetCrypto.toHex(pubB));
        assertEq("x25519_shared_ab", jsonStr(json, "shared", xPos), VelvetCrypto.toHex(X25519.sharedSecret(privA, pubB)));
        assertEq("x25519_shared_ba", jsonStr(json, "shared", xPos), VelvetCrypto.toHex(X25519.sharedSecret(privB, pubA)));

        // 5. ChaCha20-Poly1305 RFC 8439
        int aeadPos = json.indexOf("\"chacha20_poly1305_rfc8439\"");
        byte[] aKey = VelvetCrypto.fromHex(jsonStr(json, "key", aeadPos));
        byte[] aNonce = VelvetCrypto.fromHex(jsonStr(json, "nonce", aeadPos));
        byte[] aAad = VelvetCrypto.fromHex(jsonStr(json, "aad", aeadPos));
        byte[] aPt = VelvetCrypto.fromHex(jsonStr(json, "plaintext", aeadPos));
        byte[] aCt = AeadCipher.encrypt(aKey, aNonce, aAad, aPt);
        assertEq("aead_ct", jsonStr(json, "ciphertext_and_tag", aeadPos), VelvetCrypto.toHex(aCt));
        assertEq("aead_dec", VelvetCrypto.toHex(aPt), VelvetCrypto.toHex(AeadCipher.decrypt(aKey, aNonce, aAad, aCt)));

        // 6. PBKDF2-HMAC-SHA256
        int pbPos = json.indexOf("\"pbkdf2_sha256\"");
        assertEq("pbkdf2",
            jsonStr(json, "dk", pbPos),
            VelvetCrypto.toHex(Sha256.pbkdf2(
                VelvetCrypto.toUtf8(jsonStr(json, "password", pbPos)),
                VelvetCrypto.fromHex(jsonStr(json, "salt", pbPos)),
                jsonInt(json, "iterations", pbPos),
                32)));

        // 7. Identity, Mailbox, Safety Numbers
        int idPos = json.indexOf("\"identity\"");
        byte[] aliceIkPriv = VelvetCrypto.fromHex(jsonStr(json, "alice_ik_priv", idPos));
        byte[] aliceIkPub = X25519.publicFromPrivate(aliceIkPriv);
        byte[] bobIkPriv = VelvetCrypto.fromHex(jsonStr(json, "bob_ik_priv", idPos));
        byte[] bobIkPub = X25519.publicFromPrivate(bobIkPriv);
        byte[] bobSpkPriv = VelvetCrypto.fromHex(jsonStr(json, "bob_spk_priv", idPos));
        byte[] bobSpkPub = X25519.publicFromPrivate(bobSpkPriv);
        assertEq("alice_ik_pub", jsonStr(json, "alice_ik_pub", idPos), VelvetCrypto.toHex(aliceIkPub));
        assertEq("alice_mailbox", jsonStr(json, "alice_mailbox", idPos), VelvetCrypto.toHex(VelvetCrypto.mailboxId(aliceIkPub)));
        assertEq("bob_ik_pub", jsonStr(json, "bob_ik_pub", idPos), VelvetCrypto.toHex(bobIkPub));
        assertEq("bob_spk_pub", jsonStr(json, "bob_spk_pub", idPos), VelvetCrypto.toHex(bobSpkPub));
        assertEq("bob_mailbox", jsonStr(json, "bob_mailbox", idPos), VelvetCrypto.toHex(VelvetCrypto.mailboxId(bobIkPub)));
        assertEq("safety_number", jsonStr(json, "safety_number", idPos), VelvetCrypto.safetyNumber(aliceIkPub, bobIkPub));
        assertEq("safety_number_sym", jsonStr(json, "safety_number", idPos), VelvetCrypto.safetyNumber(bobIkPub, aliceIkPub));

        // 8. Double Ratchet 4-message ping-pong
        int rPos = json.indexOf("\"ratchet\"");
        byte[] aliceEkPriv = VelvetCrypto.fromHex(jsonStr(json, "alice_ek_priv", rPos));
        byte[] aliceEkPub = VelvetCrypto.fromHex(jsonStr(json, "alice_ek_pub", rPos));
        final byte[] aliceDh1Priv = VelvetCrypto.fromHex(jsonStr(json, "alice_dh1_priv", rPos));
        final byte[] bobDh1Priv = VelvetCrypto.fromHex(jsonStr(json, "bob_dh1_priv", rPos));
        byte[] pqPsk = VelvetCrypto.fromHex(jsonStr(json, "pq_psk", rPos));

        assertEq("rk0", jsonStr(json, "rk0", rPos),
            VelvetCrypto.toHex(VelvetCrypto.x3dhRootKey(aliceIkPriv, aliceEkPriv, bobIkPub, bobSpkPub, pqPsk, true)));

        VelvetCrypto.RatchetSession alice = VelvetCrypto.RatchetSession.initAlice(
            aliceIkPriv, aliceEkPriv, bobIkPub, bobSpkPub, pqPsk, true);
        VelvetCrypto.RatchetSession bob = VelvetCrypto.RatchetSession.initBob(
            bobIkPriv, bobSpkPriv, aliceIkPub, aliceEkPub, pqPsk, true);

        final byte[][] bobKeys = new byte[][] { bobDh1Priv, Sha256.digest(VelvetCrypto.ascii("velvetlock-test-bob-dh2")) };
        final int[] bobKeyIdx = new int[] { 0 };
        VelvetCrypto.KeySource bobKeySrc = new VelvetCrypto.KeySource() {
            public byte[] nextPrivateKey() { return bobKeys[bobKeyIdx[0]++]; }
        };
        VelvetCrypto.KeySource aliceKeySrc = new VelvetCrypto.KeySource() {
            public byte[] nextPrivateKey() { return aliceDh1Priv; }
        };

        int msgSearch = json.indexOf("\"messages\"", rPos);
        for (int i = 0; i < 4; i++) {
            int dirPos = json.indexOf("\"dir\"", msgSearch);
            String dir = jsonStr(json, "dir", dirPos);
            String pt = jsonStr(json, "plaintext", dirPos);
            String wire = jsonStr(json, "wire", dirPos);
            if ("a2b".equals(dir)) {
                byte[] enc = alice.encrypt(VelvetCrypto.toUtf8(pt));
                assertEq("ratchet_m" + i, wire, VelvetCrypto.toHex(enc));
                byte[] dec = bob.decrypt(enc, bobKeySrc);
                assertEq("ratchet_dec_m" + i, pt, VelvetCrypto.fromUtf8(dec));
            } else {
                byte[] enc = bob.encrypt(VelvetCrypto.toUtf8(pt));
                assertEq("ratchet_m" + i, wire, VelvetCrypto.toHex(enc));
                byte[] dec = alice.decrypt(enc, aliceKeySrc);
                assertEq("ratchet_dec_m" + i, pt, VelvetCrypto.fromUtf8(dec));
            }
            msgSearch = dirPos + 10;
        }

        // 9. Sealed Sender
        int sPos = json.indexOf("\"sealed_sender\"");
        byte[] sEphPriv = VelvetCrypto.fromHex(jsonStr(json, "eph_priv", sPos));
        byte[] sInner = VelvetCrypto.fromHex(jsonStr(json, "inner_ratchet_msg", sPos));
        String expectedSealed = jsonStr(json, "sealed_blob", sPos);
        byte[] sealed = VelvetCrypto.sealEnvelope(bobIkPub, aliceIkPub, 1, sInner, sEphPriv, true);
        assertEq("sealed_blob", expectedSealed, VelvetCrypto.toHex(sealed));
        VelvetCrypto.UnsealedEnvelope unsealed = VelvetCrypto.unsealEnvelope(bobIkPriv, sealed);
        assertEq("unsealed_sender", VelvetCrypto.toHex(aliceIkPub), VelvetCrypto.toHex(unsealed.senderIkPub));
        assertEq("unsealed_body", VelvetCrypto.toHex(sInner), VelvetCrypto.toHex(unsealed.body));

        // 10. Onion Layer
        int oPos = json.indexOf("\"onion\"");
        byte[] relayPriv = VelvetCrypto.fromHex(jsonStr(json, "relay_priv", oPos));
        byte[] relayPub = VelvetCrypto.fromHex(jsonStr(json, "relay_pub", oPos));
        byte[] oEphPriv = VelvetCrypto.fromHex(jsonStr(json, "eph_priv", oPos));
        byte[] oDest = VelvetCrypto.fromHex(jsonStr(json, "dest_mailbox", oPos));
        String expectedOnion = jsonStr(json, "onion_blob", oPos);
        byte[] onion = VelvetCrypto.onionWrapDeliver(relayPub, oDest, sealed, oEphPriv);
        assertEq("onion_blob", expectedOnion, VelvetCrypto.toHex(onion));
        byte[] unwrapped = VelvetCrypto.onionUnwrap(relayPriv, onion);
        if (unwrapped[0] != 0x02) {
            throw new RuntimeException("Unexpected onion cmd");
        }
        assertEq("onion_dest", VelvetCrypto.toHex(oDest), VelvetCrypto.toHex(VelvetCrypto.slice(unwrapped, 1, 32)));
        assertEq("onion_inner", expectedSealed, VelvetCrypto.toHex(VelvetCrypto.slice(unwrapped, 33, unwrapped.length - 33)));

        // 11. Local Vault
        int vPos = json.indexOf("\"vault\"");
        String vPass = jsonStr(json, "password", vPos);
        byte[] vSalt = VelvetCrypto.fromHex(jsonStr(json, "salt", vPos));
        int vIters = jsonInt(json, "iterations", vPos);
        byte[] vNonce = VelvetCrypto.fromHex(jsonStr(json, "nonce", vPos));
        String vPlain = jsonStr(json, "plaintext", vPos);
        String expectedVault = jsonStr(json, "vault_blob", vPos);
        byte[] vault = VelvetCrypto.vaultEncrypt(vPass, vSalt, vIters, vNonce, VelvetCrypto.toUtf8(vPlain));
        assertEq("vault_blob", expectedVault, VelvetCrypto.toHex(vault));
        assertEq("vault_dec", vPlain, VelvetCrypto.fromUtf8(VelvetCrypto.vaultDecrypt(vPass, vault)));

        // 12. Exercise authentic MIDP 2.0 BlackBerry MIDlet + 320x240 LCD Canvas painting
        VelvetBbMidlet midlet = new VelvetBbMidlet();
        midlet.hostStart();
        midlet.getCanvas().setStickerById("flirty_velvet_kiss");
        Graphics g = midlet.getCanvas().hostRenderToGraphics();
        if (g == null || g.getDrawOpCount() < 10) {
            throw new RuntimeException("MIDlet canvas did not draw");
        }
        midlet.hostDestroy(true);

        System.out.println("BB2006_SELFTEST_OK");
    }

    private static void runSend(String[] args) throws Exception {
        String host = getArg(args, "--host", "127.0.0.1");
        int port = Integer.parseInt(getArg(args, "--port", "7777"));
        byte[] myIkPriv = VelvetCrypto.fromHex(getArg(args, "--ik", ""));
        byte[] myIkPub = X25519.publicFromPrivate(myIkPriv);
        byte[] peerIkPub = VelvetCrypto.fromHex(getArg(args, "--peer-ik", ""));
        String peerSpkHex = getArg(args, "--peer-spk", "");
        byte[] peerSpkPub = peerSpkHex.length() > 0 ? VelvetCrypto.fromHex(peerSpkHex) : peerIkPub;
        String payload = getArg(args, "--payload", "{}");
        String pskHex = getArg(args, "--psk", "");
        byte[] psk = pskHex.length() > 0 ? VelvetCrypto.fromHex(pskHex) : new byte[32];
        boolean useOnion = hasFlag(args, "--onion");
        boolean waitReply = hasFlag(args, "--wait-reply");
        int timeoutSec = Integer.parseInt(getArg(args, "--timeout", "10"));

        VelvetBbNet net = new VelvetBbNet(host, port, timeoutSec * 1000);
        try {
            if (waitReply) {
                net.register(VelvetCrypto.mailboxId(myIkPub));
            }
            byte[] ekPriv = VelvetCrypto.randomBytes(32);
            VelvetCrypto.RatchetSession session = VelvetCrypto.RatchetSession.initAlice(
                myIkPriv, ekPriv, peerIkPub, peerSpkPub, psk, false);
            byte[] ratchetMsg = session.encrypt(VelvetCrypto.toUtf8(payload));
            byte[] sealed = VelvetCrypto.sealEnvelope(
                peerIkPub, myIkPub, VelvetCrypto.FLAG_X3DH_INIT, ratchetMsg, null, false);
            byte[] destMbox = VelvetCrypto.mailboxId(peerIkPub);

            if (useOnion) {
                byte[] relayPub = net.fetchRelayPubKey();
                byte[] onion = VelvetCrypto.onionWrapDeliver(relayPub, destMbox, sealed, null);
                net.sendOnion(onion);
            } else {
                net.sendBlob(destMbox, 3600, sealed);
            }

            if (waitReply) {
                while (true) {
                    byte[] frame = net.readFrame();
                    if (frame[0] == VelvetBbNet.TYPE_DELIVER && frame.length > 17) {
                        byte[] blob = VelvetCrypto.slice(frame, 17, frame.length - 17);
                        VelvetCrypto.UnsealedEnvelope env = VelvetCrypto.unsealEnvelope(myIkPriv, blob);
                        if ((env.flags & VelvetCrypto.FLAG_CHAFF) != 0) {
                            continue;
                        }
                        byte[] replyPlain = session.decrypt(env.body, null);
                        System.out.println("REPLY_DECRYPTED:" + VelvetCrypto.toHex(env.senderIkPub) + ":" + VelvetCrypto.fromUtf8(replyPlain));
                        break;
                    }
                }
            } else {
                net.waitAck();
                System.out.println("SENT_OK");
            }
            session.wipe();
        } finally {
            net.close();
        }
    }

    private static void runRecv(String[] args) throws Exception {
        String host = getArg(args, "--host", "127.0.0.1");
        int port = Integer.parseInt(getArg(args, "--port", "7777"));
        byte[] myIkPriv = VelvetCrypto.fromHex(getArg(args, "--ik", ""));
        byte[] myIkPub = X25519.publicFromPrivate(myIkPriv);
        String spkHex = getArg(args, "--spk", "");
        byte[] mySpkPriv = spkHex.length() > 0 ? VelvetCrypto.fromHex(spkHex) : myIkPriv;
        String pskHex = getArg(args, "--psk", "");
        byte[] psk = pskHex.length() > 0 ? VelvetCrypto.fromHex(pskHex) : new byte[32];
        int count = Integer.parseInt(getArg(args, "--count", "1"));
        String replyPayload = getArg(args, "--reply", null);
        int timeoutSec = Integer.parseInt(getArg(args, "--timeout", "10"));

        Hashtable sessions = new Hashtable();
        VelvetBbNet net = new VelvetBbNet(host, port, timeoutSec * 1000);
        try {
            net.register(VelvetCrypto.mailboxId(myIkPub));
            int received = 0;
            while (received < count) {
                byte[] frame = net.readFrame();
                if (frame[0] != VelvetBbNet.TYPE_DELIVER || frame.length <= 17) {
                    continue;
                }
                byte[] blob = VelvetCrypto.slice(frame, 17, frame.length - 17);
                VelvetCrypto.UnsealedEnvelope env = VelvetCrypto.unsealEnvelope(myIkPriv, blob);
                if ((env.flags & VelvetCrypto.FLAG_CHAFF) != 0) {
                    continue;
                }
                String senderHex = VelvetCrypto.toHex(env.senderIkPub);
                VelvetCrypto.RatchetSession session = (VelvetCrypto.RatchetSession) sessions.get(senderHex);
                if (session == null || (env.flags & VelvetCrypto.FLAG_X3DH_INIT) != 0) {
                    byte[] senderEkPub = VelvetCrypto.slice(env.body, 0, 32);
                    session = VelvetCrypto.RatchetSession.initBob(
                        myIkPriv, mySpkPriv, env.senderIkPub, senderEkPub, psk, false);
                    sessions.put(senderHex, session);
                }
                byte[] plain = session.decrypt(env.body, null);
                System.out.println("DECRYPTED:" + senderHex + ":" + VelvetCrypto.fromUtf8(plain));
                received++;

                if (replyPayload != null && received == count) {
                    byte[] replyRatchet = session.encrypt(VelvetCrypto.toUtf8(replyPayload));
                    byte[] replySealed = VelvetCrypto.sealEnvelope(
                        env.senderIkPub, myIkPub, 0, replyRatchet, null, false);
                    net.sendBlob(VelvetCrypto.mailboxId(env.senderIkPub), 3600, replySealed);
                    net.waitAck();
                }
            }
        } finally {
            net.close();
        }
    }

    private static void runDemoScreen(String stickerId) {
        BbStickers.StickerDef st = BbStickers.find(stickerId);
        String[] f0 = BbStickers.renderAsciiRows(st, 0);
        String[] f1 = BbStickers.renderAsciiRows(st, 1);
        System.out.println("+-----------------------------------------------------------------+");
        System.out.println("|  BlackBerry 8700c (2006)  |  VelvetLock OS 4.1  | EDGE 5/5      |");
        System.out.println("+-----------------------------------------------------------------+");
        System.out.println("|  [LOCK] X25519 + Double Ratchet + Sealed Sender + PQ-PSK        |");
        System.out.println("|  Sticker: " + st.id + " (" + st.pack + ") - " + st.caption);
        System.out.println("+--------------------------------+--------------------------------+");
        for (int r = 0; r < 16; r++) {
            System.out.println("|" + f0[r] + "|" + f1[r] + "|");
        }
        System.out.println("+--------------------------------+--------------------------------+");
        System.out.println("|  [Trackwheel: Scroll]   [Enter: Send]   [Alt+Del: PanicWipe]    |");
        System.out.println("+-----------------------------------------------------------------+");
    }
}
