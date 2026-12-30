package pl.camerasystem.adapter;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Shared LAN discovery, handshake and LoginDev exchange used by GUI and CLI. */
public final class LanCameraLogin {
    private static final byte[] DISCOVERY = HexFormat.of().parseHex("f1300000");
    private static final byte[] HANDSHAKE = HexFormat.of().parseHex(
            "f14100144748424200000000000841d64248434450000000");
    private static final byte[] ACK = HexFormat.of().parseHex("f1d10006d1070001aaaa");
    private static final byte[] HEARTBEAT = HexFormat.of().parseHex("f1e00000");
    private static final byte[] LOGIN_PREFIX = HexFormat.of().parseHex("d1010000a0afafaf0001");
    private static final byte[] TRAILER = HexFormat.of().parseHex("f4f3f2f1");
    private static final Pattern RESULT = Pattern.compile("\\\"result\\\"\\s*:\\s*(-?\\d+)");

    private LanCameraLogin() { }

    /** Performs discovery and the F1 handshake only; sends no credentials or LoginDev. */
    public static String discoverAndHandshake(String host) throws Exception {
        return discoverAndHandshake(host, null);
    }

    public static String discoverAndHandshake(String host, InetAddress localAddress) throws Exception {
        InetAddress address = InetAddress.getByName(host);
        StringBuilder report = new StringBuilder();
        try (DatagramSocket socket = openSocket(localAddress)) {
            send(socket, InetAddress.getByName("255.255.255.255"), 32108, DISCOVERY);
            report.append("sent LAN discovery F1 30 to broadcast:32108; waiting for camera reply ...\n");
            DatagramPacket first = receiveHandshakeReply(socket, address, 3_000);
            if (first == null)
                return report.append("no camera discovery reply; handshake not started.\n").toString();
            int cameraPort = first.getPort();
            report.append("discovery reply from UDP/").append(cameraPort).append("\n");
            if (startsWith(first, (byte) 0xf1, (byte) 0x41)) {
                send(socket, address, cameraPort, HANDSHAKE);
                report.append("received F1 41; sent handshake confirmation\n");
            }
            boolean gotF143 = startsWith(first, (byte) 0xf1, (byte) 0x43);
            long deadline = System.nanoTime() + 3_000_000_000L;
            while (!gotF143 && System.nanoTime() < deadline) {
                DatagramPacket reply = receiveFrom(socket, address, cameraPort, remainingMillis(deadline));
                if (reply == null) break;
                gotF143 = startsWith(reply, (byte) 0xf1, (byte) 0x43);
            }
            report.append(gotF143 ? "received F1 43 handshake response\n" : "no F1 43 response\n");
            boolean gotF142 = false;
            deadline = System.nanoTime() + 1_500_000_000L;
            while (!gotF142 && System.nanoTime() < deadline) {
                DatagramPacket reply = receiveFrom(socket, address, cameraPort, remainingMillis(deadline));
                if (reply == null) break;
                gotF142 = startsWith(reply, (byte) 0xf1, (byte) 0x42);
            }
            report.append(gotF142 ? "received F1 42 completion\n" : "no F1 42 completion\n");
        }
        return report.toString();
    }

    /** Performs the observed F1 discovery/handshake, LoginDev, and then AppointDev. */
    public static String login(String host, int port, String password) throws Exception {
        return login(host, port, password, null);
    }

    public static String login(String host, int port, String password, InetAddress localAddress) throws Exception {
        if (port < 1 || port > 65535) throw new IllegalArgumentException("Invalid UDP port: " + port);
        if (password == null || password.isBlank()) throw new IllegalArgumentException("Camera password is empty");
        String loginJson = "{\"cmd\":\"LoginDev\",\"pwd\":\"" + escape(password) + "\"}";
        return login(host, password, loginJson, localAddress);
    }

    public static String login(String host, String password, String loginJson,
                               InetAddress localAddress) throws Exception {
        if (password == null || password.isBlank()) throw new IllegalArgumentException("Camera password is empty");
        if (loginJson == null || !loginJson.trim().startsWith("{") || !loginJson.trim().endsWith("}"))
            throw new IllegalArgumentException("LoginDev JSON must be a JSON object");
        if (!Pattern.compile("\\\"cmd\\\"\\s*:\\s*\\\"LoginDev\\\"").matcher(loginJson).find())
            throw new IllegalArgumentException("LoginDev JSON must contain cmd=LoginDev");

        StringBuilder report = new StringBuilder();
        InetAddress address = InetAddress.getByName(host);
        try (DatagramSocket socket = openSocket(localAddress)) {
            send(socket, InetAddress.getByName("255.255.255.255"), 32108, DISCOVERY);
            report.append("sent LAN discovery F1 30 to broadcast:32108; listening for camera reply ...\n");

            DatagramPacket first = receiveHandshakeReply(socket, address, 3_000);
            if (first == null)
                return report.append("no camera discovery reply; no unicast handshake or LoginDev sent.\n").toString();
            int cameraPort = first.getPort();
            report.append("discovery reply from UDP/").append(cameraPort).append("\n");
            if (startsWith(first, (byte) 0xf1, (byte) 0x41)) {
                send(socket, address, cameraPort, HANDSHAKE);
                report.append("received F1 41; sent handshake confirmation to UDP/").append(cameraPort).append("\n");
            }

            boolean gotF143 = startsWith(first, (byte) 0xf1, (byte) 0x43);
            long deadline = System.nanoTime() + 3_000_000_000L;
            while (!gotF143 && System.nanoTime() < deadline) {
                DatagramPacket reply = receiveFrom(socket, address, cameraPort, remainingMillis(deadline));
                if (reply == null) break;
                gotF143 = startsWith(reply, (byte) 0xf1, (byte) 0x43);
            }
            if (!gotF143) return report.append("no F1 43 response; LoginDev not sent.\n").toString();
            report.append("received F1 43 handshake response\n");

            boolean gotF142 = false;
            deadline = System.nanoTime() + 1500_000_000L;
            while (!gotF142 && System.nanoTime() < deadline) {
                DatagramPacket reply = receiveFrom(socket, address, cameraPort, remainingMillis(deadline));
                if (reply == null) break;
                gotF142 = startsWith(reply, (byte) 0xf1, (byte) 0x42);
            }
            if (!gotF142) return report.append("no F1 42 completion; LoginDev not sent.\n").toString();
            report.append("received F1 42 completion\n");

            for (int i = 0; i < 3; i++) send(socket, address, cameraPort, HEARTBEAT);
            send(socket, address, cameraPort, ACK);
            byte[] loginHeader = loginHeader();
            report.append("send LoginDev ...\n");
            sendFrame(socket, address, cameraPort, loginHeader, loginJson);
            String loginResponse = receiveJson(socket, address, cameraPort, 8_000);
            if (loginResponse == null)
                return report.append("LoginDev: no JSON response within 8000 ms; AppointDev not sent.\n").toString();
            int loginResult = number(RESULT, loginResponse, Integer.MIN_VALUE);
            report.append("LoginDev response: result=")
                    .append(loginResult == Integer.MIN_VALUE ? "not present" : loginResult).append('\n');
            if (loginResult != 0)
                return report.append("LoginDev was not accepted; AppointDev not sent.\n").toString();

            long appointmentTime = Instant.now().getEpochSecond() + 3600;
            String appoint = "{\"cmd\":\"AppointDev\",\"state\":3,\"zone\":1,\"zone_s\":3600,\"time\":"
                    + appointmentTime + ",\"pwd\":\"" + escape(password) + "\"}";
            byte[] appointHeader = loginHeader.clone();
            appointHeader[3] = 1;
            sendFrame(socket, address, cameraPort, appointHeader, appoint);
            report.append("LoginDev accepted; sent AppointDev.\n");
            return report.toString();
        }
    }

    private static DatagramSocket openSocket(InetAddress localAddress) throws Exception {
        DatagramSocket socket = new DatagramSocket(null);
        try {
            socket.bind(new InetSocketAddress(localAddress, 0));
            socket.setBroadcast(true);
            return socket;
        } catch (Exception error) {
            socket.close();
            throw error;
        }
    }

    private static byte[] loginHeader() {
        byte[] header = new byte[26];
        System.arraycopy(LOGIN_PREFIX, 0, header, 0, LOGIN_PREFIX.length);
        byte[] id = new byte[4];
        new SecureRandom().nextBytes(id);
        System.arraycopy(id, 0, header, LOGIN_PREFIX.length, id.length);
        return header;
    }

    private static void sendFrame(DatagramSocket socket, InetAddress address, int port,
                                  byte[] header, String json) throws Exception {
        byte[] content = json.getBytes(StandardCharsets.UTF_8);
        int frameLength = header.length + Integer.BYTES + content.length + TRAILER.length;
        ByteBuffer frame = ByteBuffer.allocate(4 + frameLength).order(ByteOrder.BIG_ENDIAN);
        frame.put((byte) 0xf1).put((byte) 0xd0).putShort((short) frameLength).put(header);
        frame.order(ByteOrder.LITTLE_ENDIAN).putInt(content.length).put(content).put(TRAILER);
        byte[] bytes = frame.array();
        socket.send(new DatagramPacket(bytes, bytes.length, new InetSocketAddress(address, port)));
    }

    private static void send(DatagramSocket socket, InetAddress address, int port, byte[] bytes) throws Exception {
        socket.send(new DatagramPacket(bytes, bytes.length, new InetSocketAddress(address, port)));
    }

    private static DatagramPacket receiveFrom(DatagramSocket socket, InetAddress address, int port,
                                              int timeoutMillis) throws Exception {
        long deadline = System.nanoTime() + timeoutMillis * 1_000_000L;
        byte[] buffer = new byte[8192];
        while (System.nanoTime() < deadline) {
            socket.setSoTimeout(remainingMillis(deadline));
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                socket.receive(packet);
            } catch (SocketTimeoutException timeout) {
                return null;
            }
            if (packet.getAddress().equals(address) && packet.getPort() == port) return packet;
        }
        return null;
    }

    private static DatagramPacket receiveHandshakeReply(DatagramSocket socket, InetAddress address,
                                                        int timeoutMillis) throws Exception {
        long deadline = System.nanoTime() + timeoutMillis * 1_000_000L;
        byte[] buffer = new byte[8192];
        long nextDiscovery = System.nanoTime() + 100_000_000L;
        while (System.nanoTime() < deadline) {
            long now = System.nanoTime();
            socket.setSoTimeout((int) Math.max(1, Math.min(100,
                    Math.min(Integer.MAX_VALUE, (deadline - now) / 1_000_000L))));
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                socket.receive(packet);
            } catch (SocketTimeoutException timeout) {
                now = System.nanoTime();
                if (now >= nextDiscovery && now < deadline) {
                    send(socket, InetAddress.getByName("255.255.255.255"), 32108, DISCOVERY);
                    nextDiscovery = now + 100_000_000L;
                }
                continue;
            }
            if (packet.getAddress().equals(address)
                    && (startsWith(packet, (byte) 0xf1, (byte) 0x41)
                    || startsWith(packet, (byte) 0xf1, (byte) 0x43))) return packet;
        }
        return null;
    }

    private static String receiveJson(DatagramSocket socket, InetAddress address, int port,
                                      int timeoutMillis) throws Exception {
        long deadline = System.nanoTime() + timeoutMillis * 1_000_000L;
        while (System.nanoTime() < deadline) {
            DatagramPacket packet = receiveFrom(socket, address, port, remainingMillis(deadline));
            if (packet == null) return null;
            String payload = new String(packet.getData(), packet.getOffset(), packet.getLength(),
                    StandardCharsets.ISO_8859_1);
            int start = payload.indexOf('{');
            int end = payload.lastIndexOf('}');
            if (start >= 0 && end > start) return payload.substring(start, end + 1);
        }
        return null;
    }

    private static boolean startsWith(DatagramPacket packet, byte a, byte b) {
        return packet.getLength() >= 2 && packet.getData()[packet.getOffset()] == a
                && packet.getData()[packet.getOffset() + 1] == b;
    }

    private static int remainingMillis(long deadline) {
        return (int) Math.max(1, Math.min(Integer.MAX_VALUE,
                (deadline - System.nanoTime()) / 1_000_000L));
    }

    private static int number(Pattern pattern, String text, int fallback) {
        Matcher matcher = pattern.matcher(text);
        return matcher.find() ? Integer.parseInt(matcher.group(1)) : fallback;
    }

    private static String escape(String text) {
        return text.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
