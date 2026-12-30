package pl.camerasystem.adapter;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Collections;
import java.util.HexFormat;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Stateful LAN session. The same UDP socket/local port is kept across separate UI actions. */
public final class LanCameraSession implements AutoCloseable {
    private static final byte[] DISCOVERY = HexFormat.of().parseHex("f1300000");
    private static final byte[] HANDSHAKE = HexFormat.of().parseHex("f14100144748424200000000000841d64248434450000000");
    private static final byte[] ACK = HexFormat.of().parseHex("f1d10006d1070001aaaa");
    private static final byte[] HEARTBEAT = HexFormat.of().parseHex("f1e00000");
    private static final byte[] PREFIX = HexFormat.of().parseHex("d1010000a0afafaf0001");
    private static final byte[] TRAILER = HexFormat.of().parseHex("f4f3f2f1");
    private static final Pattern RESULT = Pattern.compile("\\\"result\\\"\\s*:\\s*(-?\\d+)");
    private static final Pattern SENSITIVE = Pattern.compile("(?i)(\\\"(?:pwd|password|token|user_?id|uid|dev_?id|device_?id|sn|serial|mac|uuid)\\\"\\s*:\\s*\\\")[^\\\"]*(\\\")");

    private final InetAddress camera;
    private final InetAddress local;
    private final InetAddress broadcast;
    private final DatagramSocket socket;
    private final Consumer<String> log;
    private int cameraPort = -1;
    private boolean handshakeComplete;
    private boolean pendingF141;
    private boolean pendingF143;
    private Integer lastLoginResult;
    private boolean loginAccepted;
    private byte[] loginHeader;
    private int sequence = 2;

    public LanCameraSession(String cameraHost, InetAddress localAddress, Consumer<String> logger) throws Exception {
        this.camera = InetAddress.getByName(cameraHost);
        this.local = localAddress == null ? routeLocalAddress(this.camera) : localAddress;
        this.broadcast = subnetBroadcast(this.local);
        this.log = logger == null ? ignored -> { } : logger;
        socket = new DatagramSocket(null);
        socket.setBroadcast(true);
        socket.bind(new InetSocketAddress(localAddress, 0));
        log.accept("Sesja UDP otwarta; lokalny endpoint=" + socket.getLocalSocketAddress()
                + "; kamera=" + camera.getHostAddress() + "; broadcast=" + broadcast.getHostAddress());
    }

    public synchronized String broadcast() throws Exception {
        send(broadcast, 32108, DISCOVERY, "DISCOVERY F1 30");
        long deadline = System.nanoTime() + 3_000_000_000L;
        long next = System.nanoTime() + 100_000_000L;
        int found = 0;
        while (System.nanoTime() < deadline) {
            long now = System.nanoTime();
            if (now >= next) {
                send(broadcast, 32108, DISCOVERY, "DISCOVERY retry F1 30");
                next = now + 100_000_000L;
            }
            DatagramPacket p = receive(Math.min(100, millisLeft(deadline)));
            if (p == null) continue;
            if (!p.getAddress().equals(camera)) {
                log.accept("Datagram spoza wskazanego adresu kamery — pominięty.");
                continue;
            }
            found++;
            if (is(p, 0xf1, 0x41) || is(p, 0xf1, 0x43)) cameraPort = p.getPort();
            if (is(p, 0xf1, 0x41)) pendingF141 = true;
            if (is(p, 0xf1, 0x43)) pendingF143 = true;
        }
        String result = found == 0 ? "Broadcast zakończony: nie odebrano odpowiedzi kamery."
                : "Broadcast zakończony: odebrano " + found + " odpowiedzi; port odpowiedzi=" + cameraPort + ".";
        log.accept(result);
        return result;
    }

    public synchronized String handshake() throws Exception {
        if (cameraPort < 0) throw new IllegalStateException("Najpierw wykonaj broadcast i odbierz odpowiedź F1 41/F1 43.");
        boolean sentConfirmation = false;
        boolean got43 = pendingF143;
        boolean got42 = false;
        if (pendingF141) {
            send(camera, cameraPort, HANDSHAKE, "HANDSHAKE confirmation F1 41");
            sentConfirmation = true;
            pendingF141 = false;
        }
        pendingF143 = false;
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (System.nanoTime() < deadline && !(got43 && got42)) {
            DatagramPacket p = receive(millisLeft(deadline));
            if (p == null) break;
            if (!fromCamera(p)) continue;
            if (is(p, 0xf1, 0x41) && !sentConfirmation) {
                send(camera, cameraPort, HANDSHAKE, "HANDSHAKE confirmation F1 41");
                sentConfirmation = true;
            } else if (is(p, 0xf1, 0x43)) got43 = true;
            else if (is(p, 0xf1, 0x42)) got42 = true;
        }
        handshakeComplete = got43 && got42;
        String result = "Handshake: F1 43=" + got43 + ", F1 42=" + got42 + ".";
        log.accept(result);
        return result;
    }

    public synchronized String heartbeatAndAck() throws Exception {
        requireHandshake();
        for (int i = 1; i <= 3; i++) send(camera, cameraPort, HEARTBEAT, "HEARTBEAT " + i + "/3");
        send(camera, cameraPort, ACK, "ACK");
        return "Wysłano trzy heartbeat i ACK; nasłuchuję odpowiedzi przez 1500 ms." + collect(1500);
    }

    public synchronized String login(String loginJson, String password) throws Exception {
        requireHandshake();
        if (password == null || password.isBlank()) throw new IllegalArgumentException("Brak hasła w lokalnej konfiguracji.");
        if (loginJson == null || !loginJson.contains("\"cmd\"" ) || !loginJson.contains("LoginDev"))
            throw new IllegalArgumentException("JSON musi zawierać cmd=LoginDev.");
        loginHeader = newHeader(0);
        lastLoginResult = null;
        sendFrame(loginJson, loginHeader, "LoginDev");
        String replies = collect(8000);
        loginAccepted = lastLoginResult != null && lastLoginResult == 0;
        String result = lastLoginResult == null ? "brak pola result" : lastLoginResult.toString();
        return "LoginDev odpowiedź result=" + result + "." + replies;
    }

    public synchronized String appoint(String password) throws Exception {
        requireHandshake();
        if (loginHeader == null || !loginAccepted) throw new IllegalStateException("Najpierw wykonaj LoginDev i potwierdź result=0.");
        if (password == null || password.isBlank()) throw new IllegalArgumentException("Brak hasła w lokalnej konfiguracji.");
        long t = Instant.now().getEpochSecond() + 3600;
        String json = "{\"cmd\":\"AppointDev\",\"state\":3,\"zone\":1,\"zone_s\":3600,\"time\":" + t
                + ",\"pwd\":\"" + escape(password) + "\"}";
        byte[] header = loginHeader.clone();
        header[3] = 1;
        sendFrame(json, header, "AppointDev");
        return "AppointDev wysłany." + collect(2500);
    }

    public synchronized String sendJson(String json, String expectedCommand) throws Exception {
        requireHandshake();
        if (loginHeader == null) throw new IllegalStateException("Najpierw zaloguj się.");
        if (!json.contains("\"cmd\"") || !json.contains(expectedCommand))
            throw new IllegalArgumentException("JSON musi zawierać cmd=" + expectedCommand + ".");
        sendFrame(json, newHeader(sequence++), expectedCommand);
        return expectedCommand + " wysłany." + collect(2500);
    }

    public synchronized String endpoint() { return socket.isClosed() ? "zamknięta" : socket.getLocalSocketAddress().toString(); }

    private String collect(int timeout) throws Exception {
        long deadline = System.nanoTime() + timeout * 1_000_000L;
        int count = 0;
        while (System.nanoTime() < deadline) {
            DatagramPacket p = receive(millisLeft(deadline));
            if (p == null) break;
            if (fromCamera(p)) count++;
        }
        return "\nOdebrano datagramów kamery: " + count + ".";
    }

    private DatagramPacket receive(int timeout) throws Exception {
        socket.setSoTimeout(Math.max(1, timeout));
        byte[] data = new byte[65_507];
        DatagramPacket p = new DatagramPacket(data, data.length);
        try { socket.receive(p); }
        catch (SocketTimeoutException ignored) { return null; }
        log.accept("RX " + p.getAddress().getHostAddress() + ":" + p.getPort() + " | " + describe(p));
        String text = new String(data, 0, p.getLength(), StandardCharsets.ISO_8859_1);
        Matcher result = RESULT.matcher(text);
        if (result.find()) {
            try { lastLoginResult = Integer.parseInt(result.group(1)); } catch (NumberFormatException ignored) { }
        }
        return p;
    }

    private boolean fromCamera(DatagramPacket p) { return p.getAddress().equals(camera) && p.getPort() == cameraPort; }

    private void send(InetAddress host, int port, byte[] bytes, String label) throws Exception {
        socket.send(new DatagramPacket(bytes, bytes.length, new InetSocketAddress(host, port)));
        log.accept("TX " + label + " -> " + host.getHostAddress() + ":" + port + " | " + bytes.length + " B");
    }

    private void sendFrame(String json, byte[] header, String label) throws Exception {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        int n = header.length + 4 + body.length + TRAILER.length;
        ByteBuffer b = ByteBuffer.allocate(4 + n).order(ByteOrder.BIG_ENDIAN);
        b.put((byte) 0xf1).put((byte) 0xd0).putShort((short) n).put(header);
        b.order(ByteOrder.LITTLE_ENDIAN).putInt(body.length).put(body).put(TRAILER);
        send(camera, cameraPort, b.array(), label + " (treść pominięta w logu)");
    }

    private static byte[] newHeader(int seq) {
        byte[] header = new byte[26];
        System.arraycopy(PREFIX, 0, header, 0, PREFIX.length);
        byte[] random = new byte[4];
        new SecureRandom().nextBytes(random);
        System.arraycopy(random, 0, header, PREFIX.length, random.length);
        header[2] = (byte) (seq >>> 8); header[3] = (byte) seq;
        return header;
    }

    private static String describe(DatagramPacket p) {
        byte[] d = p.getData(); int o = p.getOffset(), n = p.getLength();
        String frame = n >= 2 ? String.format("%02X%02X", d[o] & 255, d[o+1] & 255) : "short";
        String text = new String(d, o, n, StandardCharsets.ISO_8859_1);
        int start = text.indexOf('{'), end = text.lastIndexOf('}');
        if (start >= 0 && end > start) {
            String json = SENSITIVE.matcher(text.substring(start, end + 1)).replaceAll("$1[REDACTED]$2");
            return "frame=" + frame + ", length=" + n + " B, JSON=" + json;
        }
        return "frame=" + frame + ", length=" + n + " B; treść binarna pominięta (bezpieczny log)";
    }

    private static boolean is(DatagramPacket p, int a, int b) {
        return p.getLength() >= 2 && (p.getData()[p.getOffset()] & 255) == a && (p.getData()[p.getOffset()+1] & 255) == b;
    }

    private void requireHandshake() {
        if (socket.isClosed()) throw new IllegalStateException("Sesja jest zamknięta.");
        if (!handshakeComplete || cameraPort < 0) throw new IllegalStateException("Najpierw wykonaj broadcast i handshake.");
    }

    private static int millisLeft(long deadline) { return (int) Math.max(1, Math.min(1000, (deadline-System.nanoTime())/1_000_000L)); }
    private static String escape(String text) { return text.replace("\\", "\\\\").replace("\"", "\\\""); }

    private static InetAddress routeLocalAddress(InetAddress camera) throws Exception {
        try (DatagramSocket probe = new DatagramSocket()) {
            probe.connect(camera, 9);
            return probe.getLocalAddress();
        }
    }

    private static InetAddress subnetBroadcast(InetAddress local) throws Exception {
        if (local != null) {
            for (NetworkInterface nic : Collections.list(NetworkInterface.getNetworkInterfaces()))
                for (var address : nic.getInterfaceAddresses())
                    if (address.getAddress().equals(local) && address.getBroadcast() != null) return address.getBroadcast();
        }
        return InetAddress.getByName("255.255.255.255");
    }

    @Override public synchronized void close() {
        if (!socket.isClosed()) { socket.close(); log.accept("Sesja UDP zamknięta."); }
    }
}
