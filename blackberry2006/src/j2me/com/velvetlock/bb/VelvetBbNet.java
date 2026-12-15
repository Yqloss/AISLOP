package com.velvetlock.bb;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import javax.microedition.io.Connector;
import javax.microedition.io.SocketConnection;

/**
 * VelvetLock VL1 binary relay transport over MIDP 2.0 Generic Connection Framework.
 * Uses authentic BlackBerry Direct TCP URL suffix ";deviceside=true".
 */
public final class VelvetBbNet {
    public static final byte TYPE_REGISTER = 0x01;
    public static final byte TYPE_SEND = 0x02;
    public static final byte TYPE_DELIVER = 0x03;
    public static final byte TYPE_ACK = 0x04;
    public static final byte TYPE_PING = 0x05;
    public static final byte TYPE_PONG = 0x06;
    public static final byte TYPE_RELAY_INFO_REQ = 0x0A;
    public static final byte TYPE_RELAY_INFO_RESP = 0x0B;
    public static final byte TYPE_ONION_SEND = 0x0F;

    private final SocketConnection conn;
    private final DataInputStream in;
    private final DataOutputStream out;

    public VelvetBbNet(String host, int port, int timeoutMs) throws IOException {
        String url = "socket://" + host + ":" + port + ";deviceside=true";
        this.conn = (SocketConnection) Connector.open(url, Connector.READ_WRITE, true);
        try {
            this.conn.setSocketOption(Connector.OPT_SO_TIMEOUT, timeoutMs);
        } catch (Exception ignored) {
            // Optional on real CLDC handsets without custom timeout option
        }
        this.in = conn.openDataInputStream();
        this.out = conn.openDataOutputStream();
    }

    public synchronized void writeFrame(byte[] frame) throws IOException {
        out.writeInt(frame.length);
        out.write(frame);
        out.flush();
    }

    public byte[] readFrame() throws IOException {
        int len = in.readInt();
        if (len <= 0 || len > 1048576) {
            throw new IOException("Invalid VL1 frame length: " + len);
        }
        byte[] buf = new byte[len];
        in.readFully(buf);
        return buf;
    }

    public void register(byte[] mailboxId32) throws IOException {
        byte[] frame = new byte[33];
        frame[0] = TYPE_REGISTER;
        System.arraycopy(mailboxId32, 0, frame, 1, 32);
        writeFrame(frame);
    }

    public void sendBlob(byte[] destMailbox32, int ttlSecs, byte[] blob) throws IOException {
        byte[] frame = new byte[37 + blob.length];
        frame[0] = TYPE_SEND;
        System.arraycopy(destMailbox32, 0, frame, 1, 32);
        VelvetCrypto.writeU32Be(frame, 33, ttlSecs);
        System.arraycopy(blob, 0, frame, 37, blob.length);
        writeFrame(frame);
    }

    public void sendOnion(byte[] onionBlob) throws IOException {
        byte[] frame = new byte[1 + onionBlob.length];
        frame[0] = TYPE_ONION_SEND;
        System.arraycopy(onionBlob, 0, frame, 1, onionBlob.length);
        writeFrame(frame);
    }

    public byte[] fetchRelayPubKey() throws IOException {
        writeFrame(new byte[] { TYPE_RELAY_INFO_REQ });
        while (true) {
            byte[] f = readFrame();
            if (f.length >= 33 && f[0] == TYPE_RELAY_INFO_RESP) {
                return VelvetCrypto.slice(f, 1, 32);
            }
        }
    }

    public int waitAck() throws IOException {
        while (true) {
            byte[] f = readFrame();
            if (f.length >= 10 && f[0] == TYPE_ACK) {
                return f[9] & 0xFF;
            }
        }
    }

    public void close() {
        try { in.close(); } catch (Exception ignored) {}
        try { out.close(); } catch (Exception ignored) {}
        try { conn.close(); } catch (Exception ignored) {}
    }
}
