package pl.camerasystem.desktop;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import pl.camerasystem.adapter.LanCameraLogin;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.SocketTimeoutException;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Authenticated, local-LAN control endpoint for triggering camera discovery and handshake. */
final class DesktopControlServer implements AutoCloseable {
    private static final int PORT = 8766;
    private final String token = createToken();
    private final String cameraHost;
    private final Consumer<String> logSink;
    private final HttpServer server;
    private final ExecutorService executor = Executors.newFixedThreadPool(8, r -> {
        Thread thread = new Thread(r, "desktop-control-http");
        thread.setDaemon(true);
        return thread;
    });
    private final Map<String, UdpTunnelSession> tunnelSessions = new ConcurrentHashMap<>();

    DesktopControlServer(String cameraHost, Consumer<String> logSink) throws IOException {
        this.cameraHost = cameraHost;
        this.logSink = logSink;
        server = HttpServer.create(new InetSocketAddress("0.0.0.0", PORT), 0);
        server.createContext("/health", this::handleHealth);
        server.createContext("/handshake", this::handleHandshake);
        server.createContext("/live/start", this::handleLiveStart);
        server.createContext("/udp/exchange", this::handleUdpExchange);
        server.createContext("/tunnel/open", this::handleTunnelOpen);
        server.createContext("/tunnel/send", this::handleTunnelSend);
        server.createContext("/tunnel/receive", this::handleTunnelReceive);
        server.createContext("/tunnel/close", this::handleTunnelClose);
        server.setExecutor(executor);
        server.start();
    }

    String token() { return token; }
    int port() { return PORT; }

    String localAddresses() {
        List<String> addresses = new ArrayList<>();
        try {
            for (NetworkInterface network : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!network.isUp() || network.isLoopback()) continue;
                for (InetAddress address : Collections.list(network.getInetAddresses())) {
                    if (address instanceof Inet4Address && !address.isLoopbackAddress())
                        addresses.add(address.getHostAddress());
                }
            }
        } catch (Exception ignored) {
            return "Nie udało się odczytać adresów interfejsów";
        }
        return addresses.isEmpty() ? "Brak aktywnych adresów IPv4" : String.join(", ", addresses);
    }

    private void handleHealth(HttpExchange exchange) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            respond(exchange, 405, "{\"error\":\"method_not_allowed\"}");
            return;
        }
        if (!authorized(exchange)) {
            respond(exchange, 403, "{\"error\":\"forbidden\"}");
            return;
        }
        respond(exchange, 200, "{\"ok\":true,\"service\":\"camera-desktop\"}");
    }

    private void handleHandshake(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            respond(exchange, 405, "{\"error\":\"method_not_allowed\"}");
            return;
        }
        if (!authorized(exchange)) {
            respond(exchange, 403, "{\"error\":\"forbidden\"}");
            return;
        }
        String length = exchange.getRequestHeaders().getFirst("Content-Length");
        if (length != null && !"0".equals(length)) {
            respond(exchange, 400, "{\"error\":\"empty_body_required\"}");
            return;
        }
        try {
            String report = LanCameraLogin.discoverAndHandshake(cameraHost);
            respond(exchange, 200, "{\"ok\":true,\"report\":\"" + jsonEscape(report) + "\"}");
        } catch (Exception error) {
            respond(exchange, 500, "{\"ok\":false,\"error\":\"handshake_failed\"}");
        }
    }

    private void handleTunnelOpen(HttpExchange exchange) throws IOException {
        if (!requirePostAndAuth(exchange)) return;
        try {
            expireTunnelSessions();
            if (tunnelSessions.size() >= 8) { respond(exchange, 429, "{\"error\":\"session_limit\"}"); return; }
            String body = readBody(exchange, 4096);
            Matcher localMatcher = Pattern.compile("\\\"localAddress\\\"\\s*:\\s*\\\"([^\\\"]+)\\\"").matcher(body);
            InetAddress local = localMatcher.find() ? InetAddress.getByName(localMatcher.group(1)) : null;
            UdpTunnelSession session = new UdpTunnelSession(cameraHost, local, logSink);
            tunnelSessions.put(session.id(), session);
            respond(exchange, 200, "{\"ok\":true,\"session\":\"" + session.id() + "\",\"camera\":\""
                    + session.camera().getHostAddress() + "\",\"localAddress\":\"" + session.localAddress()
                    + "\",\"broadcastAddress\":\"" + session.broadcastAddress().getHostAddress()
                    + "\",\"localPort\":" + session.localPort() + "}");
        } catch (Exception error) { respond(exchange, 400, "{\"error\":\"tunnel_open_failed\"}"); }
    }

    private void handleTunnelSend(HttpExchange exchange) throws IOException {
        if (!requirePostAndAuth(exchange)) return;
        try {
            String body = readBody(exchange, 140_000);
            String id = stringField(body, "session");
            int port = intField(body, "port", -1);
            boolean broadcast = booleanField(body, "broadcast");
            int timeout = intField(body, "timeoutMs", 1500);
            int quiet = intField(body, "quietMs", 250);
            int max = intField(body, "maxReplies", 64);
            String hex = stringField(body, "hex");
            if (hex.isEmpty() || (hex.length() & 1) != 0 || hex.length() > 131_014)
                throw new IllegalArgumentException("hex_out_of_range");
            validateWaits(timeout, quiet, max);
            UdpTunnelSession session = tunnelSession(id);
            List<UdpTunnelSession.Reply> replies = session.send(port, broadcast, HexFormat.of().parseHex(hex), timeout, quiet, max);
            respond(exchange, 200, tunnelResponse(session, replies));
        } catch (IllegalArgumentException error) {
            respond(exchange, 400, "{\"error\":\"invalid_tunnel_request\"}");
        } catch (Exception error) { respond(exchange, 502, "{\"error\":\"tunnel_exchange_failed\"}"); }
    }

    private void handleTunnelReceive(HttpExchange exchange) throws IOException {
        if (!requirePostAndAuth(exchange)) return;
        try {
            String body = readBody(exchange, 4096);
            UdpTunnelSession session = tunnelSession(stringField(body, "session"));
            int timeout = intField(body, "timeoutMs", 10_000);
            int quiet = intField(body, "quietMs", 250);
            int max = intField(body, "maxReplies", 64);
            validateWaits(timeout, quiet, max);
            List<UdpTunnelSession.Reply> replies = session.receive(timeout, quiet, max);
            respond(exchange, 200, tunnelResponse(session, replies));
        } catch (IllegalArgumentException error) { respond(exchange, 400, "{\"error\":\"invalid_tunnel_request\"}"); }
        catch (Exception error) { respond(exchange, 404, "{\"error\":\"tunnel_session_unavailable\"}"); }
    }

    private void handleTunnelClose(HttpExchange exchange) throws IOException {
        if (!requirePostAndAuth(exchange)) return;
        try {
            String id = stringField(readBody(exchange, 4096), "session");
            UdpTunnelSession session = tunnelSessions.remove(id);
            if (session == null) { respond(exchange, 404, "{\"error\":\"tunnel_session_not_found\"}"); return; }
            session.close();
            respond(exchange, 200, "{\"ok\":true}");
        } catch (Exception error) { respond(exchange, 400, "{\"error\":\"invalid_tunnel_request\"}"); }
    }

    private boolean requirePostAndAuth(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) { respond(exchange, 405, "{\"error\":\"method_not_allowed\"}"); return false; }
        if (!authorized(exchange)) { respond(exchange, 403, "{\"error\":\"forbidden\"}"); return false; }
        return true;
    }

    private static String readBody(HttpExchange exchange, int limit) throws IOException {
        byte[] body = exchange.getRequestBody().readNBytes(limit + 1);
        if (body.length > limit) throw new IOException("request_too_large");
        return new String(body, StandardCharsets.UTF_8);
    }

    private UdpTunnelSession tunnelSession(String id) {
        if (id == null || id.isBlank()) throw new IllegalArgumentException("session_required");
        expireTunnelSessions();
        UdpTunnelSession session = tunnelSessions.get(id);
        if (session == null) throw new IllegalArgumentException("session_not_found");
        return session;
    }

    private void expireTunnelSessions() {
        long cutoff = System.nanoTime() - java.util.concurrent.TimeUnit.MINUTES.toNanos(10);
        tunnelSessions.forEach((id, session) -> {
            if (session.lastUsed() < cutoff && tunnelSessions.remove(id, session)) session.close();
        });
    }

    private static void validateWaits(int timeout, int quiet, int max) {
        if (timeout < 0 || timeout > 25_000 || quiet < 0 || quiet > 5_000 || max < 1 || max > 256)
            throw new IllegalArgumentException("wait_or_count_out_of_range");
    }

    private static String stringField(String body, String name) {
        Matcher matcher = Pattern.compile("\\\"" + Pattern.quote(name) + "\\\"\\s*:\\s*\\\"([^\\\"]*)\\\"").matcher(body);
        return matcher.find() ? matcher.group(1) : "";
    }

    private static int intField(String body, String name, int fallback) {
        Matcher matcher = Pattern.compile("\\\"" + Pattern.quote(name) + "\\\"\\s*:\\s*(\\d+)").matcher(body);
        return matcher.find() ? Integer.parseInt(matcher.group(1)) : fallback;
    }

    private static boolean booleanField(String body, String name) {
        Matcher matcher = Pattern.compile("\\\"" + Pattern.quote(name) + "\\\"\\s*:\\s*(true|false)", Pattern.CASE_INSENSITIVE).matcher(body);
        return matcher.find() && Boolean.parseBoolean(matcher.group(1));
    }

    private static String tunnelResponse(UdpTunnelSession session, List<UdpTunnelSession.Reply> replies) {
        StringBuilder json = new StringBuilder("{\"ok\":true,\"localPort\":").append(session.localPort())
                .append(",\"cameraPort\":").append(session.cameraPort())
                .append(",\"replyCount\":").append(replies.size()).append(",\"replies\":[");
        for (int i = 0; i < replies.size(); i++) { if (i > 0) json.append(','); json.append(replies.get(i).toJson()); }
        return json.append("]}").toString();
    }

    /** Legacy one-shot endpoint. Prefer /tunnel/open + /tunnel/send + /tunnel/receive for persistent sessions. */
    private void handleUdpExchange(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            respond(exchange, 405, "{\"error\":\"method_not_allowed\"}");
            return;
        }
        if (!authorized(exchange)) {
            respond(exchange, 403, "{\"error\":\"forbidden\"}");
            return;
        }
        byte[] body = exchange.getRequestBody().readNBytes(16_385);
        if (body.length > 16_384) {
            respond(exchange, 413, "{\"error\":\"request_too_large\"}");
            return;
        }
        try {
            String json = new String(body, StandardCharsets.UTF_8);
            java.util.regex.Matcher hexMatcher = java.util.regex.Pattern
                    .compile("\\\"hex\\\"\\s*:\\s*\\\"([0-9a-fA-F]+)\\\"").matcher(json);
            java.util.regex.Matcher timeoutMatcher = java.util.regex.Pattern
                    .compile("\\\"timeoutMs\\\"\\s*:\\s*(\\d+)").matcher(json);
            if (!hexMatcher.find() || hexMatcher.group(1).length() % 2 != 0) {
                respond(exchange, 400, "{\"error\":\"hex_required\"}");
                return;
            }
            byte[] request = HexFormat.of().parseHex(hexMatcher.group(1));
            if (request.length == 0 || request.length > 8_000) {
                respond(exchange, 400, "{\"error\":\"datagram_size_out_of_range\"}");
                return;
            }
            int timeoutMs = 1_500;
            if (timeoutMatcher.find()) timeoutMs = Integer.parseInt(timeoutMatcher.group(1));
            if (timeoutMs < 100 || timeoutMs > 10_000) {
                respond(exchange, 400, "{\"error\":\"timeout_out_of_range\"}");
                return;
            }
            Properties props = new Properties();
            Path config = Path.of("camera.local.properties");
            if (!Files.isRegularFile(config)) config = Path.of("..", "camera.local.properties");
            try (InputStream input = Files.newInputStream(config)) { props.load(input); }
            int port = Integer.parseInt(props.getProperty("camera.port", "11221"));
            if (port < 1 || port > 65535) throw new IllegalArgumentException();
            InetAddress camera = InetAddress.getByName(cameraHost);
            try (DatagramSocket socket = new DatagramSocket()) {
                socket.setSoTimeout(timeoutMs);
                socket.send(new DatagramPacket(request, request.length, new InetSocketAddress(camera, port)));
                byte[] response = new byte[65_507];
                DatagramPacket packet = new DatagramPacket(response, response.length);
                socket.receive(packet);
                if (!packet.getAddress().equals(camera) || packet.getPort() != port) {
                    respond(exchange, 502, "{\"error\":\"unexpected_udp_peer\"}");
                    return;
                }
                String result = "{\"ok\":true,\"sourcePort\":" + packet.getPort()
                        + ",\"hex\":\"" + HexFormat.of().formatHex(packet.getData(), packet.getOffset(), packet.getLength()) + "\"}";
                respond(exchange, 200, result);
            }
        } catch (SocketTimeoutException timeout) {
            respond(exchange, 504, "{\"error\":\"camera_timeout\"}");
        } catch (Exception error) {
            respond(exchange, 400, "{\"error\":\"invalid_request_or_camera_unavailable\"}");
        }
    }

    private void handleLiveStart(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            respond(exchange, 405, "{\"error\":\"method_not_allowed\"}");
            return;
        }
        if (!authorized(exchange)) {
            respond(exchange, 403, "{\"error\":\"forbidden\"}");
            return;
        }
        if (exchange.getRequestBody().readNBytes(1).length != 0) {
            respond(exchange, 400, "{\"error\":\"empty_body_required\"}");
            return;
        }
        try {
            Properties props = new Properties();
            Path config = Path.of("camera.local.properties");
            if (!Files.isRegularFile(config)) config = Path.of("..", "camera.local.properties");
            try (InputStream input = Files.newInputStream(config)) { props.load(input); }
            String password = props.getProperty("camera.password");
            int cameraPort = Integer.parseInt(props.getProperty("camera.port", "11221"));
            if (password == null || password.isBlank()) throw new IllegalStateException();
            LiveProbe.start(cameraHost, cameraPort, password, logSink);
            respond(exchange, 202, "{\"ok\":true,\"status\":\"probe_started\",\"capture\":\"analysis-output/live-probe.bin\",\"note\":\"OpenVideo fields are experimental; raw UDP datagrams are recorded.\"}");
        } catch (Exception error) {
            respond(exchange, 500, "{\"ok\":false,\"error\":\"live_probe_failed\"}");
        }
    }

    private static final class LiveProbe {
        private static final AtomicBoolean RUNNING = new AtomicBoolean();

        static void start(String host, int port, String password, Consumer<String> logSink) throws Exception {
            if (!RUNNING.compareAndSet(false, true)) throw new IllegalStateException("Probe already running");
            Thread thread = new Thread(() -> {
                Path output = Path.of("analysis-output", "live-probe.bin");
                try {
                    Files.createDirectories(output.getParent());
                    InetAddress camera = InetAddress.getByName(host);
                    try (DatagramSocket socket = new DatagramSocket()) {
                        socket.setSoTimeout(250);
                        String loginReport = LanCameraLogin.login(host, port, password);
                        logSink.accept("Live probe: wynik handshake/logowania\\n" + loginReport);
                        int userId = new SecureRandom().nextInt(Integer.MAX_VALUE);
                        String json = "{\"cmd\":\"OpenVideo\",\"pwd\":\"" + jsonEscape(password)
                                + "\",\"state\":1,\"stream\":0,\"userid\":" + userId + "}";
                        byte[] body = json.getBytes(StandardCharsets.UTF_8);
                        byte[] header = HexFormat.of().parseHex("d1010010a0afafaf0001");
                        ByteBuffer frame = ByteBuffer.allocate(4 + header.length + 4 + body.length + 4)
                                .order(ByteOrder.BIG_ENDIAN);
                        frame.put((byte) 0xf1).put((byte) 0xd0)
                                .putShort((short) (header.length + 4 + body.length + 4)).put(header)
                                .order(ByteOrder.LITTLE_ENDIAN).putInt(body.length).put(body)
                                .put(new byte[]{(byte) 0xf4, (byte) 0xf3, (byte) 0xf2, (byte) 0xf1});
                        byte[] request = frame.array();
                        socket.send(new DatagramPacket(request, request.length, new InetSocketAddress(camera, port)));
                        long deadline = System.nanoTime() + 30_000_000_000L;
                        int packets = 0;
                        try (var file = Files.newOutputStream(output)) {
                            file.write("CAMERA-LIVE-UDP\n".getBytes(StandardCharsets.US_ASCII));
                            while (System.nanoTime() < deadline) {
                                byte[] data = new byte[65535];
                                DatagramPacket packet = new DatagramPacket(data, data.length);
                                try { socket.receive(packet); } catch (SocketTimeoutException timeout) { continue; }
                                ByteBuffer record = ByteBuffer.allocate(8 + packet.getAddress().getAddress().length + packet.getLength()).order(ByteOrder.BIG_ENDIAN);
                                record.putInt(packet.getAddress().getAddress().length).putInt(packet.getLength())
                                        .put(packet.getAddress().getAddress()).put(packet.getData(), packet.getOffset(), packet.getLength());
                                file.write(record.array());
                                packets++;
                                logSink.accept(formatDatagram(packet, packets));
                            }
                        }
                        logSink.accept("Live probe zakończony. Otrzymano " + packets + " datagramów; zapis: " + output.toAbsolutePath());
                    }
                } catch (Exception ignored) {
                    logSink.accept("Live probe przerwany błędem; sprawdź konfigurację i dostępność kamery/portu.");
                    // Never write credential-bearing exceptions or packet payloads to logs.
                } finally { RUNNING.set(false); }
            }, "camera-live-probe");
            thread.setDaemon(true);
            thread.start();
        }

        private static String formatDatagram(DatagramPacket packet, int number) {
            int offset = packet.getOffset();
            int length = packet.getLength();
            StringBuilder hex = new StringBuilder();
            int preview = Math.min(length, 128);
            for (int i = 0; i < preview; i++) {
                if (i > 0) hex.append(' ');
                hex.append(String.format(java.util.Locale.ROOT, "%02X", packet.getData()[offset + i] & 0xff));
            }
            String text = new String(packet.getData(), offset, length, StandardCharsets.ISO_8859_1);
            int jsonStart = text.indexOf('{');
            int jsonEnd = text.lastIndexOf('}');
            String decoded = jsonStart >= 0 && jsonEnd > jsonStart
                    ? "\n  JSON: " + text.substring(jsonStart, jsonEnd + 1).replaceAll("(?i)(\\\"pwd\\\"\\s*:\\s*\\\")[^\\\"]*", "$1[REDACTED]") : "";
            return "Kamera → datagram #" + number + " | " + packet.getAddress().getHostAddress() + ":"
                    + packet.getPort() + " | " + length + " B\n  HEX (pierwsze " + preview + " B): " + hex
                    + (length > preview ? " …" : "") + decoded;
        }
    }

    private boolean authorized(HttpExchange exchange) {
        String supplied = exchange.getRequestHeaders().getFirst("X-Control-Token");
        return supplied != null && MessageDigest.isEqual(token.getBytes(StandardCharsets.US_ASCII),
                supplied.getBytes(StandardCharsets.US_ASCII));
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, bytes.length);
        try (var output = exchange.getResponseBody()) { output.write(bytes); }
    }

    private static String jsonEscape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r");
    }

    private static String createToken() {
        byte[] bytes = new byte[24];
        new SecureRandom().nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    @Override public void close() {
        server.stop(0);
        executor.shutdownNow();
        tunnelSessions.values().forEach(UdpTunnelSession::close);
        tunnelSessions.clear();
    }
}
