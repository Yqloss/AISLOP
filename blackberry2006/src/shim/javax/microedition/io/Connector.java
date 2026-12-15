package javax.microedition.io;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * MIDP 2.0 Generic Connection Framework (GCF) Connector backed by java.net.Socket.
 * Supports "socket://host:port" URLs (plus optional BlackBerry ";deviceside=true" suffix).
 */
public class Connector {
    public static final int READ = 1;
    public static final int WRITE = 2;
    public static final int READ_WRITE = 3;

    /** Extended host-shim socket option code for read timeout (milliseconds). */
    public static final byte OPT_SO_TIMEOUT = 10;

    private Connector() {
    }

    public static Connection open(String name) throws IOException {
        return open(name, READ_WRITE, false);
    }

    public static Connection open(String name, int mode) throws IOException {
        return open(name, mode, false);
    }

    public static Connection open(String name, int mode, boolean timeouts) throws IOException {
        if (name == null || !name.startsWith("socket://")) {
            throw new IllegalArgumentException("Unsupported GCF URL: " + name);
        }
        String rest = name.substring("socket://".length());
        // Strip BlackBerry transport parameters like ";deviceside=true"
        int semi = rest.indexOf(';');
        if (semi >= 0) {
            rest = rest.substring(0, semi);
        }
        int colon = rest.lastIndexOf(':');
        if (colon <= 0 || colon >= rest.length() - 1) {
            throw new IllegalArgumentException("Invalid socket URL (expected host:port): " + name);
        }
        String host = rest.substring(0, colon);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        int port;
        try {
            port = Integer.parseInt(rest.substring(colon + 1));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid port in socket URL: " + name);
        }
        Socket sock = new Socket();
        sock.connect(new InetSocketAddress(host, port), 10000);
        return new HostSocketConnection(sock);
    }

    private static final class HostSocketConnection implements SocketConnection {
        private final Socket socket;
        private InputStream in;
        private OutputStream out;

        HostSocketConnection(Socket socket) {
            this.socket = socket;
        }

        public InputStream openInputStream() throws IOException {
            if (in == null) {
                in = socket.getInputStream();
            }
            return in;
        }

        public DataInputStream openDataInputStream() throws IOException {
            return new DataInputStream(openInputStream());
        }

        public OutputStream openOutputStream() throws IOException {
            if (out == null) {
                out = socket.getOutputStream();
            }
            return out;
        }

        public DataOutputStream openDataOutputStream() throws IOException {
            return new DataOutputStream(openOutputStream());
        }

        public void setSocketOption(byte option, int value) throws IllegalArgumentException, IOException {
            if (option == DELAY) {
                socket.setTcpNoDelay(value == 0);
            } else if (option == LINGER) {
                socket.setSoLinger(value > 0, value > 0 ? value : 0);
            } else if (option == KEEPALIVE) {
                socket.setKeepAlive(value != 0);
            } else if (option == RCVBUF) {
                socket.setReceiveBufferSize(value);
            } else if (option == SNDBUF) {
                socket.setSendBufferSize(value);
            } else if (option == OPT_SO_TIMEOUT) {
                socket.setSoTimeout(value);
            } else {
                throw new IllegalArgumentException("Unknown socket option: " + option);
            }
        }

        public int getSocketOption(byte option) throws IllegalArgumentException, IOException {
            if (option == DELAY) {
                return socket.getTcpNoDelay() ? 0 : 1;
            } else if (option == LINGER) {
                int l = socket.getSoLinger();
                return l < 0 ? 0 : l;
            } else if (option == KEEPALIVE) {
                return socket.getKeepAlive() ? 1 : 0;
            } else if (option == RCVBUF) {
                return socket.getReceiveBufferSize();
            } else if (option == SNDBUF) {
                return socket.getSendBufferSize();
            } else if (option == OPT_SO_TIMEOUT) {
                return socket.getSoTimeout();
            }
            throw new IllegalArgumentException("Unknown socket option: " + option);
        }

        public String getLocalAddress() throws IOException {
            return socket.getLocalAddress().getHostAddress();
        }

        public int getLocalPort() throws IOException {
            return socket.getLocalPort();
        }

        public String getAddress() throws IOException {
            return socket.getInetAddress().getHostAddress();
        }

        public int getPort() throws IOException {
            return socket.getPort();
        }

        public void close() throws IOException {
            socket.close();
        }
    }
}
