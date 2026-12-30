package pl.camerasystem.androidprobe;

import android.app.Activity;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Color;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class MainActivity extends Activity {
    private static final byte[] DISCOVERY = {(byte) 0xf1, 0x30, 0, 0};
    private static final String CAMERA_IP = "192.168.100.1";
    private static final int SERVER_PORT = 8765;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final String requestToken = makeToken();
    private final Map<String, DatagramSocket> tunnelSockets = new ConcurrentHashMap<>();
    private volatile DatagramSocket pendingHandshakeSocket;
    private volatile boolean running = true;
    private TextView output;
    private TextView communicationLog;
    private TrafficView trafficView;
    private Button probeButton;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(24, 24, 24, 24);

        probeButton = new Button(this);
        probeButton.setText("Wyślij broadcast aż do odpowiedzi");
        layout.addView(probeButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        trafficView = new TrafficView(this);
        layout.addView(trafficView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 190));
        TextView communicationTitle = new TextView(this);
        communicationTitle.setText("Podgląd komunikacji (hasła i tokeny są maskowane)");
        communicationTitle.setPadding(0, 10, 0, 4);
        layout.addView(communicationTitle);
        communicationLog = new TextView(this);
        communicationLog.setTextIsSelectable(true);
        communicationLog.setTextSize(12);
        communicationLog.setPadding(8, 8, 8, 8);
        ScrollView monitorScroll = new ScrollView(this);
        monitorScroll.addView(communicationLog);
        layout.addView(monitorScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        output = new TextView(this);
        output.setText("Naciśnij przycisk, aby ponawiać F1 30 na 255.255.255.255:32108 co 100 ms aż do odpowiedzi kamery lub timeoutu.");
        output.setTextIsSelectable(true);
        output.setPadding(0, 8, 0, 0);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(output);
        layout.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        layout.setGravity(Gravity.TOP);
        setContentView(layout);
        layout.setOnApplyWindowInsetsListener((view, insets) -> {
            view.setPadding(24, 24 + insets.getSystemWindowInsetTop(), 24,
                    24 + insets.getSystemWindowInsetBottom());
            return insets;
        });

        probeButton.setOnClickListener(view -> startProbe());
        output.append("\n\nHTTP API: port " + SERVER_PORT
                + "\nAutoryzacja: X-Probe-Token: " + requestToken
                + "\nPOST /probe i /handshake; POST /tunnel: session, port, hex, timeoutMs, collectMs, quietMs."
                + "\n/tunnel zwraca tablicę replies; pierwsza sesja używa socketu UDP zachowanego z handshake."
                + "\nPOST /tunnel/stream (session, port, hex) utrzymuje połączenie HTTP i przekazuje każdą odpowiedź jako linię JSON; /tunnel/send wysyła kolejne pakiety."
                + "\nSerwer działa, gdy aplikacja jest otwarta.");
        Thread server = new Thread(this::serveRequests, "camera-probe-http");
        server.setDaemon(true);
        server.start();
    }

    private void serveRequests() {
        try (ServerSocket server = new ServerSocket(SERVER_PORT)) {
            server.setSoTimeout(1000);
            while (running) {
                try {
                    Socket client = server.accept();
                    client.setSoTimeout(15_000);
                    Thread requestThread = new Thread(() -> handleRequest(client), "camera-probe-http-request");
                    requestThread.setDaemon(true);
                    requestThread.start();
                } catch (SocketTimeoutException ignored) {
                    // Periodically check whether the activity has stopped.
                }
            }
        } catch (Exception error) {
            runOnUiThread(() -> output.append("\nHTTP server error: " + error.getClass().getSimpleName()));
        }
    }

    private void handleRequest(Socket client) {
        try (Socket socket = client;
             BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
             OutputStream out = socket.getOutputStream()) {
            String requestLine = reader.readLine();
            String suppliedToken = null;
            int contentLength = 0;
            String header;
            while ((header = reader.readLine()) != null && !header.isEmpty()) {
                int colon = header.indexOf(':');
                if (colon > 0) {
                    String name = header.substring(0, colon).trim();
                    String value = header.substring(colon + 1).trim();
                    if (name.equalsIgnoreCase("X-Probe-Token")) suppliedToken = value;
                    if (name.equalsIgnoreCase("Content-Length")) contentLength = Integer.parseInt(value);
                }
            }
            boolean validPath = "POST /probe HTTP/1.1".equals(requestLine)
                    || "POST /handshake HTTP/1.1".equals(requestLine)
                    || "POST /tunnel HTTP/1.1".equals(requestLine)
                    || "POST /tunnel/stream HTTP/1.1".equals(requestLine)
                    || "POST /tunnel/send HTTP/1.1".equals(requestLine);
            if (!validPath || suppliedToken == null || !constantTimeEquals(requestToken, suppliedToken)) {
                writeHttp(out, 403, "Forbidden");
                return;
            }
            if (contentLength < 0 || contentLength > 20_000) {
                writeHttp(out, 400, "{\"error\":\"invalid_content_length\"}");
                return;
            }
            char[] chars = new char[contentLength];
            int offset = 0;
            while (offset < chars.length) {
                int count = reader.read(chars, offset, chars.length - offset);
                if (count < 0) throw new java.io.IOException("Incomplete HTTP body");
                offset += count;
            }
            if (requestLine.equals("POST /tunnel/stream HTTP/1.1")) {
                streamTunnel(client, new String(chars));
                return;
            }
            if (requestLine.equals("POST /tunnel/send HTTP/1.1")) {
                writeHttp(out, 200, sendTunnelPacket(new String(chars)));
                return;
            }
            String report;
            if (requestLine.equals("POST /tunnel HTTP/1.1")) {
                String tunnelRequest = new String(chars);
                monitor("Komputer → tablet → kamera | " + describeTunnelRequest(tunnelRequest), true);
                String tunnelResponse = exchangeTunnel(tunnelRequest);
                monitor("Tablet → komputer | " + summarizeTunnelResponse(tunnelResponse), false);
                writeHttp(out, 200, tunnelResponse);
                return;
            }
            report = requestLine.equals("POST /handshake HTTP/1.1")
                    ? performHandshake() : sendAndListen();
            writeHttp(out, 200, "{\"ok\":true,\"report\":\"" + jsonEscape(report) + "\"}");
            runOnUiThread(() -> output.append("\nŻądanie HTTP probe wykonane; odpowiedź UDP: "
                    + (report.contains("Brak odpowiedzi") ? "brak" : "otrzymano dane")));
        } catch (Exception ignored) {
            // Client disconnects and malformed requests are intentionally not logged.
        }
    }

    private static String jsonField(String json, String name) {
        Matcher matcher = Pattern.compile("\\\"" + Pattern.quote(name) + "\\\"\\s*:\\s*\\\"([^\\\"]*)\\\"").matcher(json);
        return matcher.find() ? matcher.group(1) : "";
    }

    private DatagramSocket tunnelSocket(String session) throws Exception {
        if (session.isBlank() || !session.matches("[A-Za-z0-9_-]{8,64}")) throw new IllegalArgumentException();
        DatagramSocket socket = tunnelSockets.get(session);
        if (socket != null && !socket.isClosed()) return socket;
        synchronized (tunnelSockets) {
            socket = tunnelSockets.get(session);
            if (socket != null && !socket.isClosed()) return socket;
            if (tunnelSockets.size() >= 4) throw new IllegalStateException("session_limit");
            socket = pendingHandshakeSocket;
            if (socket == null || socket.isClosed()) throw new IllegalStateException("handshake_required");
            pendingHandshakeSocket = null;
            socket.setSoTimeout(1000);
            tunnelSockets.put(session, socket);
            return socket;
        }
    }

    private byte[] tunnelPayload(String json) {
        String hex = jsonField(json, "hex");
        if (hex.isEmpty() || (hex.length() & 1) != 0 || hex.length() > 16000) throw new IllegalArgumentException();
        return decodeHex(hex);
    }

    private int tunnelPort(String json) {
        Matcher matcher = Pattern.compile("\\\"port\\\"\\s*:\\s*(\\d+)").matcher(json);
        if (!matcher.find()) throw new IllegalArgumentException();
        int port = Integer.parseInt(matcher.group(1));
        if (port < 1 || port > 65535) throw new IllegalArgumentException();
        return port;
    }

    private String sendTunnelPacket(String json) throws Exception {
        DatagramSocket socket = tunnelSocket(jsonField(json, "session"));
        int port = tunnelPort(json);
        byte[] payload = tunnelPayload(json);
        socket.send(new DatagramPacket(payload, payload.length,
                new InetSocketAddress(InetAddress.getByName(CAMERA_IP), port)));
        monitor("Komputer → tablet → kamera | wysłano " + payload.length + " B na port " + port, true);
        return "{\"ok\":true,\"localPort\":" + socket.getLocalPort() + "}";
    }

    private void streamTunnel(Socket client, String json) throws Exception {
        String session = jsonField(json, "session");
        DatagramSocket socket = tunnelSocket(session);
        int port = tunnelPort(json);
        byte[] payload = tunnelPayload(json);
        socket.send(new DatagramPacket(payload, payload.length,
                new InetSocketAddress(InetAddress.getByName(CAMERA_IP), port)));
        monitor("Komputer → tablet → kamera | uruchomiono strumień UDP " + payload.length + " B na port " + port, true);
        OutputStream out = client.getOutputStream();
        out.write(("HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson; charset=utf-8\r\n"
                + "Transfer-Encoding: chunked\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        out.flush();
        byte[] buffer = new byte[65507];
        try {
            while (running && !client.isClosed() && !socket.isClosed()) {
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(packet);
                } catch (SocketTimeoutException timeout) {
                    continue;
                }
                if (!packet.getAddress().getHostAddress().equals(CAMERA_IP)) continue;
                String line = "{\"address\":\"" + packet.getAddress().getHostAddress()
                        + "\",\"port\":" + packet.getPort() + ",\"hex\":\""
                        + encodeHex(packet.getData(), packet.getOffset(), packet.getLength()) + "\"}\n";
                byte[] bytes = line.getBytes(StandardCharsets.UTF_8);
                out.write((Integer.toHexString(bytes.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
                out.write(bytes);
                out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
                out.flush();
                monitor("Kamera → tablet → komputer | datagram " + packet.getLength() + " B", false);
            }
        } catch (java.io.IOException disconnected) {
            // Client closed the long-lived response.
        }
    }

    private String exchangeTunnel(String json) throws Exception {
        Matcher sessionMatch = Pattern.compile("\\\"session\\\"\\s*:\\s*\\\"([A-Za-z0-9_-]{8,64})\\\"").matcher(json);
        Matcher portMatch = Pattern.compile("\\\"port\\\"\\s*:\\s*(\\d+)").matcher(json);
        Matcher hexMatch = Pattern.compile("\\\"hex\\\"\\s*:\\s*\\\"([0-9a-fA-F]+)\\\"").matcher(json);
        Matcher timeoutMatch = Pattern.compile("\\\"timeoutMs\\\"\\s*:\\s*(\\d+)").matcher(json);
        Matcher collectMatch = Pattern.compile("\\\"collectMs\\\"\\s*:\\s*(\\d+)").matcher(json);
        Matcher quietMatch = Pattern.compile("\\\"quietMs\\\"\\s*:\\s*(\\d+)").matcher(json);
        if (!sessionMatch.find() || !portMatch.find() || !hexMatch.find()
                || (hexMatch.group(1).length() & 1) != 0) throw new IllegalArgumentException();
        String session = sessionMatch.group(1);
        int port = Integer.parseInt(portMatch.group(1));
        int timeout = timeoutMatch.find() ? Integer.parseInt(timeoutMatch.group(1)) : 1500;
        int collectMs = collectMatch.find() ? Integer.parseInt(collectMatch.group(1)) : 1200;
        int quietMs = quietMatch.find() ? Integer.parseInt(quietMatch.group(1)) : 300;
        if (port < 1 || port > 65535 || timeout < 100 || timeout > 10000
                || collectMs < 0 || collectMs > 8000 || quietMs < 100 || quietMs > 1500
                || hexMatch.group(1).length() > 16000) throw new IllegalArgumentException();
        byte[] request = decodeHex(hexMatch.group(1));
        if (request.length == 0) throw new IllegalArgumentException();
        DatagramSocket socket = tunnelSockets.get(session);
        if (socket == null || socket.isClosed()) {
            if (tunnelSockets.size() >= 4) return "{\"error\":\"session_limit\"}";
            socket = pendingHandshakeSocket;
            if (socket == null || socket.isClosed())
                return "{\"ok\":false,\"error\":\"handshake_required\",\"replies\":[]}";
            pendingHandshakeSocket = null;
            tunnelSockets.put(session, socket);
        }
        InetAddress camera = InetAddress.getByName(CAMERA_IP);
        socket.send(new DatagramPacket(request, request.length, new InetSocketAddress(camera, port)));
        long firstDeadline = System.currentTimeMillis() + timeout;
        long collectionDeadline = 0;
        long quietDeadline;
        List<String> replies = new java.util.ArrayList<>();
        int totalBytes = 0;
        try {
            while (replies.size() < 32 && totalBytes < 262_144) {
                long now = System.currentTimeMillis();
                int wait;
                if (replies.isEmpty()) wait = (int) Math.max(1, firstDeadline - now);
                else {
                    quietDeadline = Math.min(collectionDeadline, now + quietMs);
                    wait = (int) Math.max(1, quietDeadline - now);
                }
                socket.setSoTimeout(wait);
                byte[] data = new byte[65507];
                DatagramPacket reply = new DatagramPacket(data, data.length);
                try {
                    socket.receive(reply);
                } catch (SocketTimeoutException timeoutError) {
                    if (replies.isEmpty()) {
                        monitorTextOnly("Kamera → tablet | brak odpowiedzi, timeout");
                        return "{\"ok\":false,\"error\":\"camera_timeout\",\"localPort\":"
                                + socket.getLocalPort() + ",\"replies\":[]}";
                    }
                    break;
                }
                if (!reply.getAddress().equals(camera)) {
                    monitorTextOnly("Odrzucono datagram z nieoczekiwanego adresu");
                    continue;
                }
                if (replies.isEmpty()) collectionDeadline = System.currentTimeMillis() + collectMs;
                totalBytes += reply.getLength();
                String hex = encodeHex(reply.getData(), reply.getOffset(), reply.getLength());
                String summary = describePayload(reply.getData(), reply.getOffset(), reply.getLength());
                replies.add("{\"remotePort\":" + reply.getPort() + ",\"hex\":\"" + hex
                        + "\",\"summary\":\"" + jsonEscape(summary) + "\"}");
                monitor("Kamera → tablet | " + reply.getLength() + " B | " + summary, false);
                if (replies.size() == 1 && collectMs == 0) break;
            }
        } catch (Exception error) {
            throw error;
        }
        if (replies.isEmpty()) return "{\"ok\":false,\"error\":\"camera_timeout\",\"replies\":[]}";
        return "{\"ok\":true,\"localPort\":" + socket.getLocalPort() + ",\"replyCount\":"
                + replies.size() + ",\"replies\":[" + String.join(",", replies) + "],\"hex\":"
                + extractFirstHex(replies.get(0)) + "}";
    }

    private static String extractFirstHex(String replyJson) {
        Matcher matcher = Pattern.compile("\\\"hex\\\":\\\"([0-9a-f]+)\\\"").matcher(replyJson);
        return matcher.find() ? "\"" + matcher.group(1) + "\"" : "\"\"";
    }

    private static byte[] decodeHex(String hex) {
        byte[] result = new byte[hex.length() / 2];
        for (int i = 0; i < result.length; i++)
            result[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        return result;
    }

    private static String encodeHex(byte[] data, int offset, int length) {
        char[] chars = new char[length * 2];
        final char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < length; i++) {
            int value = data[offset + i] & 0xff;
            chars[i * 2] = digits[value >>> 4];
            chars[i * 2 + 1] = digits[value & 15];
        }
        return new String(chars);
    }

    private void monitor(String message, boolean towardCamera) {
        runOnUiThread(() -> {
            if (communicationLog == null) return;
            String line = new java.text.SimpleDateFormat("HH:mm:ss.SSS", Locale.ROOT)
                    .format(new java.util.Date()) + "  " + message + "\n";
            communicationLog.append(line);
            if (communicationLog.length() > 28_000)
                communicationLog.setText(communicationLog.getText().subSequence(communicationLog.length() - 20_000,
                        communicationLog.length()));
            if (trafficView != null) trafficView.activate(towardCamera);
        });
    }

    private void monitorTextOnly(String message) {
        runOnUiThread(() -> {
            if (communicationLog == null) return;
            communicationLog.append(new java.text.SimpleDateFormat("HH:mm:ss.SSS", Locale.ROOT)
                    .format(new java.util.Date()) + "  " + message + "\n");
        });
    }

    private static String describeTunnelRequest(String json) {
        Matcher port = Pattern.compile("\\\"port\\\"\\s*:\\s*(\\d+)").matcher(json);
        Matcher hex = Pattern.compile("\\\"hex\\\"\\s*:\\s*\\\"([0-9a-fA-F]+)\\\"").matcher(json);
        if (!hex.find()) return safePreview(json);
        byte[] packet = decodeHex(hex.group(1));
        return "UDP → kamera:" + (port.find() ? port.group(1) : "?") + " | " + packet.length
                + " B | " + describePayload(packet, 0, packet.length);
    }

    private static String describePayload(byte[] data, int offset, int length) {
        String raw = new String(data, offset, length, StandardCharsets.ISO_8859_1);
        int start = raw.indexOf('{');
        int end = raw.lastIndexOf('}');
        if (start >= 0 && end > start) {
            String json = raw.substring(start, end + 1);
            json = json.replaceAll("(?i)(\\\"(?:pwd|password|token)\\\"\\s*:\\s*\\\")[^\\\"]*(\\\")", "$1[REDACTED]$2")
                    .replaceAll("(?i)(\\\"userid\\\"\\s*:\\s*)\\d+", "$1[REDACTED]");
            return json.length() > 1600 ? json.substring(0, 1600) + "…" : json;
        }
        return "payload=" + hex(data, offset, length, 32);
    }

    private static String safePreview(String text) {
        String safe = text.replaceAll("(?i)(\\\"(?:pwd|password|token)\\\"\\s*:\\s*\\\")[^\\\"]*(\\\")", "$1[REDACTED]$2");
        return safe.length() > 1200 ? safe.substring(0, 1200) + "…" : safe;
    }

    private static String summarizeTunnelResponse(String json) {
        Matcher error = Pattern.compile("\\\"error\\\"\\s*:\\s*\\\"([^\\\"]+)\\\"").matcher(json);
        Matcher count = Pattern.compile("\\\"replyCount\\\"\\s*:\\s*(\\d+)").matcher(json);
        Matcher local = Pattern.compile("\\\"localPort\\\"\\s*:\\s*(\\d+)").matcher(json);
        Matcher hexes = Pattern.compile("\\\"hex\\\"\\s*:\\s*\\\"([0-9a-fA-F]*)\\\"").matcher(json);
        int packets = 0, bytes = 0;
        while (hexes.find()) { packets++; bytes += hexes.group(1).length() / 2; }
        if (error.find()) return "błąd=" + error.group(1) + ", odpowiedzi=" + packets;
        String replyCount = count.find() ? count.group(1) : Integer.toString(packets);
        String sourcePort = local.find() ? local.group(1) : "?";
        return "odebrano " + replyCount + " datagramów (łącznie " + bytes + " B), lokalny port UDP " + sourcePort;
    }

    private static void writeHttp(OutputStream out, int status, String body) throws Exception {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        String response = "HTTP/1.1 " + status + (status == 200 ? " OK" : status == 403 ? " Forbidden" : " Bad Request")
                + "\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: "
                + bytes.length + "\r\nConnection: close\r\n\r\n";
        out.write(response.getBytes(StandardCharsets.US_ASCII));
        out.write(bytes);
        out.flush();
    }

    private static String jsonEscape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r");
    }

    private static boolean constantTimeEquals(String expected, String supplied) {
        return java.security.MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                supplied.getBytes(StandardCharsets.US_ASCII));
    }

    private static String makeToken() {
        byte[] bytes = new byte[24];
        new SecureRandom().nextBytes(bytes);
        StringBuilder token = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) token.append(String.format(Locale.ROOT, "%02x", value & 0xff));
        return token.toString();
    }

    private void startProbe() {
        probeButton.setEnabled(false);
        output.setText("Wysyłam broadcasty i nasłuchuję odpowiedzi…");
        worker.execute(() -> {
            String result;
            try {
                result = sendAndListen();
            } catch (Exception error) {
                result = "Błąd UDP: " + error.getClass().getSimpleName() + ": " + error.getMessage();
            }
            String finalResult = result;
            runOnUiThread(() -> {
                output.append("\n\nManual probe result:\n" + finalResult);
                probeButton.setEnabled(true);
            });
        });
    }

    private String performHandshake() throws Exception {
        StringBuilder report = new StringBuilder();
        byte[] handshake = {(byte) 0xf1, 0x41, 0x00, 0x14, 0x47, 0x48, 0x42, 0x42,
                0, 0, 0, 0, 0, 8, 0x41, (byte) 0xd6, 0x42, 0x48, 0x43, 0x44, 0x50, 0, 0, 0};
        closePendingHandshakeSocket();
        for (DatagramSocket oldSocket : tunnelSockets.values()) oldSocket.close();
        tunnelSockets.clear();
        DatagramSocket socket = new DatagramSocket(null);
        try {
            socket.setBroadcast(true);
            socket.bind(new InetSocketAddress(0));
            InetAddress broadcast = InetAddress.getByName("255.255.255.255");
            long deadline = System.currentTimeMillis() + 5000;
            long nextSend = 0;
            byte[] buffer = new byte[4096];
            DatagramPacket first = null;
            while (System.currentTimeMillis() < deadline && first == null) {
                long now = System.currentTimeMillis();
                if (now >= nextSend) {
                    socket.send(new DatagramPacket(DISCOVERY, DISCOVERY.length,
                            new InetSocketAddress(broadcast, 32108)));
                    nextSend = now + 100;
                }
                socket.setSoTimeout((int) Math.max(1, Math.min(100, nextSend - System.currentTimeMillis())));
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(packet);
                    if (CAMERA_IP.equals(packet.getAddress().getHostAddress()) && packet.getLength() >= 2
                            && packet.getData()[packet.getOffset()] == (byte) 0xf1
                            && packet.getData()[packet.getOffset() + 1] == 0x41) first = packet;
                } catch (SocketTimeoutException ignored) { }
            }
            if (first == null) {
                socket.close();
                return "No F1 41 discovery response within 5 seconds.";
            }
            InetAddress camera = first.getAddress();
            int cameraPort = first.getPort();
            report.append("Discovery F1 41 from ").append(camera.getHostAddress()).append(':').append(cameraPort)
                    .append("; phone UDP port ").append(socket.getLocalPort()).append(". ");
            socket.send(new DatagramPacket(handshake, handshake.length, new InetSocketAddress(camera, cameraPort)));
            report.append("Sent F1 41 confirmation. ");
            long handshakeDeadline = System.currentTimeMillis() + 4000;
            boolean gotF143 = false;
            boolean gotF142 = false;
            while (System.currentTimeMillis() < handshakeDeadline && !gotF142) {
                socket.setSoTimeout((int) Math.max(1, handshakeDeadline - System.currentTimeMillis()));
                DatagramPacket reply = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(reply);
                } catch (SocketTimeoutException timeout) { break; }
                if (!reply.getAddress().equals(camera) || reply.getPort() != cameraPort || reply.getLength() < 2
                        || reply.getData()[reply.getOffset()] != (byte) 0xf1) continue;
                int type = reply.getData()[reply.getOffset() + 1] & 0xff;
                if (type == 0x43) gotF143 = true;
                if (type == 0x42) gotF142 = true;
            }
            report.append("F1 43=").append(gotF143).append(", F1 42=").append(gotF142).append('.');
            if (gotF142) {
                pendingHandshakeSocket = socket;
                report.append(" UDP socket retained for the next /tunnel request.");
            } else {
                socket.close();
            }
        } catch (Exception error) {
            socket.close();
            throw error;
        }
        return report.toString();
    }

    private void closePendingHandshakeSocket() {
        DatagramSocket socket = pendingHandshakeSocket;
        pendingHandshakeSocket = null;
        if (socket != null) socket.close();
    }

    private String sendAndListen() throws Exception {
        StringBuilder report = new StringBuilder();
        int sent = 0;
        int replies = 0;
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.setBroadcast(true);
            socket.bind(new InetSocketAddress(0));
            InetAddress broadcast = InetAddress.getByName("255.255.255.255");
            long started = System.currentTimeMillis();
            long deadline = started + 5000;
            long nextSend = started;
            byte[] buffer = new byte[4096];

            while (System.currentTimeMillis() < deadline && replies == 0) {
                long now = System.currentTimeMillis();
                if (now >= nextSend) {
                    socket.send(new DatagramPacket(DISCOVERY, DISCOVERY.length,
                            new InetSocketAddress(broadcast, 32108)));
                    sent++;
                    nextSend = now + 100;
                }
                long waitUntil = Math.min(deadline, nextSend);
                socket.setSoTimeout((int) Math.max(1, waitUntil - System.currentTimeMillis()));
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(packet);
                    if (CAMERA_IP.equals(packet.getAddress().getHostAddress())) {
                        replies++;
                        report.append(String.format(Locale.ROOT, "Odpowiedź kamery: %s:%d, %d B, payload: %s\n",
                                packet.getAddress().getHostAddress(), packet.getPort(),
                                packet.getLength(), hex(packet.getData(), packet.getOffset(), packet.getLength(), 24)));
                    }
                } catch (SocketTimeoutException retry) {
                    // No reply yet: the next loop iteration sends another broadcast.
                }
            }
            report.insert(0, String.format(Locale.ROOT,
                    "Lokalny port UDP: %d\nWysłano broadcastów: %d\nCzas do odpowiedzi/timeoutu: %.1f s\n",
                    socket.getLocalPort(), sent, (System.currentTimeMillis() - started) / 1000.0));
        }
        if (replies == 0) report.append("Brak odpowiedzi UDP przez 5 s; broadcasty były ponawiane co 100 ms.\n");
        return report.toString();
    }

    private static String hex(byte[] data, int offset, int length, int maxBytes) {
        StringBuilder result = new StringBuilder();
        int end = Math.min(length, maxBytes);
        for (int i = 0; i < end; i++) result.append(String.format(Locale.ROOT, "%02x", data[offset + i] & 0xff));
        if (length > maxBytes) result.append("…");
        return result.toString();
    }

    private final class TrafficView extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private long forwardUntil;
        private long reverseUntil;
        private final float density;

        TrafficView(Activity activity) {
            super(activity);
            density = getResources().getDisplayMetrics().density;
            setBackgroundColor(Color.rgb(17, 24, 39));
        }

        void activate(boolean towardCamera) {
            long until = System.currentTimeMillis() + 1400;
            if (towardCamera) forwardUntil = until;
            else reverseUntil = until;
            invalidate();
        }

        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float w = getWidth(), h = getHeight();
            float y = h * 0.53f;
            float pad = 54 * density;
            float left = pad, right = w - pad, middle = w * 0.5f;
            float boxW = Math.min(96 * density, w * 0.27f), boxH = 48 * density;
            drawRoute(canvas, left + boxW / 2, middle, y - 8 * density, Color.rgb(56, 189, 248));
            drawRoute(canvas, middle, right - boxW / 2, y - 8 * density, Color.rgb(56, 189, 248));
            drawRoute(canvas, right - boxW / 2, middle, y + 8 * density, Color.rgb(251, 146, 60));
            drawRoute(canvas, middle, left + boxW / 2, y + 8 * density, Color.rgb(251, 146, 60));
            drawNode(canvas, left, y, boxW, boxH, "COMPUTER", Color.rgb(37, 99, 235));
            drawNode(canvas, middle, y, boxW, boxH, "TABLET", Color.rgb(124, 58, 237));
            drawNode(canvas, right, y, boxW, boxH, "CAMERA", Color.rgb(5, 150, 105));
            paint.setTextSize(11 * density);
            paint.setColor(Color.rgb(203, 213, 225));
            canvas.drawText("Komputer → tablet → kamera", 12 * density, 20 * density, paint);
            canvas.drawText("Kamera → tablet → komputer", 12 * density, h - 10 * density, paint);
            long now = System.currentTimeMillis();
            boolean active = false;
            if (now < forwardUntil) {
                drawTravelDot(canvas, left + boxW / 2, right - boxW / 2, middle, y - 8 * density,
                        (1400 - (forwardUntil - now)) / 1400f, Color.rgb(56, 189, 248));
                active = true;
            }
            if (now < reverseUntil) {
                drawTravelDot(canvas, right - boxW / 2, left + boxW / 2, middle, y + 8 * density,
                        (1400 - (reverseUntil - now)) / 1400f, Color.rgb(251, 146, 60));
                active = true;
            }
            if (active) postInvalidateDelayed(30);
        }

        private void drawRoute(Canvas canvas, float x1, float x2, float y, int color) {
            paint.setColor(color);
            paint.setStrokeWidth(3 * density);
            paint.setStyle(Paint.Style.STROKE);
            canvas.drawLine(x1, y, x2, y, paint);
            paint.setStyle(Paint.Style.FILL);
            float direction = Math.signum(x2 - x1);
            float tipX = (x1 + x2) / 2;
            Path arrow = new Path();
            arrow.moveTo(tipX + direction * 7 * density, y);
            arrow.lineTo(tipX - direction * 5 * density, y - 6 * density);
            arrow.lineTo(tipX - direction * 5 * density, y + 6 * density);
            arrow.close();
            canvas.drawPath(arrow, paint);
        }

        private void drawNode(Canvas canvas, float x, float y, float width, float height, String label, int color) {
            paint.setColor(color);
            canvas.drawRoundRect(x - width / 2, y - height / 2, x + width / 2, y + height / 2,
                    12 * density, 12 * density, paint);
            paint.setColor(Color.WHITE);
            paint.setTextAlign(Paint.Align.CENTER);
            paint.setTextSize(10 * density);
            canvas.drawText(label, x, y + 4 * density, paint);
            paint.setTextAlign(Paint.Align.LEFT);
        }

        private void drawTravelDot(Canvas canvas, float from, float to, float middle, float y,
                                   float progress, int color) {
            float clamped = Math.max(0, Math.min(1, progress));
            float x;
            if (from < to) {
                float split = (middle - from) / (to - from);
                x = clamped <= split ? from + (middle - from) * clamped / split
                        : middle + (to - middle) * (clamped - split) / (1 - split);
            } else {
                float split = (from - middle) / (from - to);
                x = clamped <= split ? from - (from - middle) * clamped / split
                        : middle - (middle - to) * (clamped - split) / (1 - split);
            }
            paint.setColor(color);
            paint.setShadowLayer(10 * density, 0, 0, color);
            canvas.drawCircle(x, y, 7 * density, paint);
            paint.clearShadowLayer();
        }
    }

    @Override protected void onDestroy() {
        running = false;
        closePendingHandshakeSocket();
        for (DatagramSocket socket : tunnelSockets.values()) socket.close();
        tunnelSockets.clear();
        worker.shutdownNow();
        super.onDestroy();
    }
}
