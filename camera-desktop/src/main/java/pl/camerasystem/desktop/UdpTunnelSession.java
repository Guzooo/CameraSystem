package pl.camerasystem.desktop;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** Persistent, authenticated-API-owned UDP tunnel socket. Payloads are returned only to the caller, never logged. */
final class UdpTunnelSession implements AutoCloseable {
    record Reply(String address, int port, byte[] payload) {
        String toJson() {
            return "{\"address\":\"" + address + "\",\"port\":" + port
                    + ",\"length\":" + payload.length + ",\"hex\":\"" + HexFormat.of().formatHex(payload) + "\"}";
        }
    }

    private final String id = createId();
    private final InetAddress camera;
    private final InetAddress broadcast;
    private final DatagramSocket socket;
    private volatile int cameraPort = -1;
    private final LinkedBlockingQueue<Reply> replies = new LinkedBlockingQueue<>();
    private final Consumer<String> logger;
    private volatile long lastUsed = System.nanoTime();
    private volatile boolean closed;

    UdpTunnelSession(String host, InetAddress localAddress, Consumer<String> logger) throws Exception {
        this.camera = InetAddress.getByName(host);
        this.logger = logger == null ? ignored -> { } : logger;
        InetAddress local = localAddress == null ? selectLocal(camera) : localAddress;
        if (!(local instanceof java.net.Inet4Address))
            throw new IllegalArgumentException("Tunnel requires an IPv4 address on the camera network");
        this.broadcast = subnetBroadcast(local);
        socket = new DatagramSocket(null);
        socket.setBroadcast(true);
        socket.bind(new InetSocketAddress(local, 0));
        Thread receiver = new Thread(this::receiveLoop, "camera-tunnel-rx-" + socket.getLocalPort());
        receiver.setDaemon(true);
        receiver.start();
        this.logger.accept("Tunel otwarty: camera=" + camera.getHostAddress() + ", local=" + socket.getLocalSocketAddress());
    }

    String id() { return id; }
    int localPort() { return socket.getLocalPort(); }
    String localAddress() { return socket.getLocalAddress().getHostAddress(); }
    InetAddress camera() { return camera; }
    InetAddress broadcastAddress() { return broadcast; }
    int cameraPort() { return cameraPort; }
    long lastUsed() { return lastUsed; }

    synchronized List<Reply> send(int port, boolean broadcastRequest, byte[] payload,
                                  int timeoutMs, int quietMs, int maxReplies) throws Exception {
        ensureOpen();
        if (broadcastRequest) validatePort(port);
        else if (port <= 0) port = cameraPort;
        validatePort(port);
        lastUsed = System.nanoTime();
        InetAddress destination = broadcastRequest ? broadcast : camera;
        socket.send(new DatagramPacket(payload, payload.length, new InetSocketAddress(destination, port)));
        logger.accept("Tunel TX -> " + destination.getHostAddress() + ":" + port + " | " + payload.length + " B");
        return collect(timeoutMs, quietMs, maxReplies);
    }

    synchronized List<Reply> receive(int timeoutMs, int quietMs, int maxReplies) throws Exception {
        ensureOpen();
        lastUsed = System.nanoTime();
        return collect(timeoutMs, quietMs, maxReplies);
    }

    private List<Reply> collect(int timeoutMs, int quietMs, int maxReplies) throws InterruptedException {
        List<Reply> result = new ArrayList<>();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        long waitNanos = TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (result.size() < maxReplies && System.nanoTime() < deadline) {
            Reply reply = replies.poll(Math.max(1, waitNanos), TimeUnit.NANOSECONDS);
            if (reply == null) break;
            result.add(reply);
            if (quietMs > 0) waitNanos = Math.min(TimeUnit.MILLISECONDS.toNanos(quietMs), deadline - System.nanoTime());
            else waitNanos = 1;
        }
        return result;
    }

    private void receiveLoop() {
        byte[] buffer = new byte[65_507];
        while (!closed) {
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                socket.receive(packet);
                if (!packet.getAddress().equals(camera)) {
                    logger.accept("Tunel RX od nieoczekiwanego hosta " + packet.getAddress().getHostAddress()
                            + " odrzucony (" + packet.getLength() + " B).");
                    continue;
                }
                byte[] copy = new byte[packet.getLength()];
                System.arraycopy(packet.getData(), packet.getOffset(), copy, 0, copy.length);
                if (copy.length >= 2 && (copy[0] & 255) == 0xf1 && ((copy[1] & 255) == 0x41 || (copy[1] & 255) == 0x43))
                    cameraPort = packet.getPort();
                lastUsed = System.nanoTime();
                replies.offer(new Reply(packet.getAddress().getHostAddress(), packet.getPort(), copy));
                String frame = copy.length >= 2 ? String.format("%02X%02X", copy[0] & 255, copy[1] & 255) : "short";
                logger.accept("Tunel RX od kamery " + packet.getAddress().getHostAddress() + ":" + packet.getPort()
                        + " | frame=" + frame + ", " + copy.length + " B; payload dostępny przez API /tunnel/receive.");
            } catch (Exception e) {
                if (!closed) logger.accept("Tunel RX: błąd odbioru UDP (" + e.getClass().getSimpleName() + ").");
            }
        }
    }

    private void ensureOpen() {
        if (closed || socket.isClosed()) throw new IllegalStateException("Tunnel session is closed");
    }

    static void validatePort(int port) {
        if (port < 1 || port > 65535) throw new IllegalArgumentException("port_out_of_range");
    }

    private static InetAddress selectLocal(InetAddress remote) throws Exception {
        try (DatagramSocket probe = new DatagramSocket()) {
            probe.connect(remote, 9);
            return probe.getLocalAddress();
        }
    }

    private static InetAddress subnetBroadcast(InetAddress local) throws Exception {
        for (var nic : Collections.list(NetworkInterface.getNetworkInterfaces()))
            for (var address : nic.getInterfaceAddresses())
                if (address.getAddress().equals(local) && address.getBroadcast() != null) return address.getBroadcast();
        throw new IllegalArgumentException("No subnet broadcast address found for local interface "
                + local.getHostAddress());
    }

    private static String createId() {
        byte[] value = new byte[24]; new SecureRandom().nextBytes(value); return HexFormat.of().formatHex(value);
    }

    @Override public void close() {
        closed = true; socket.close(); replies.clear();
        logger.accept("Tunel zamknięty (lokalny port UDP " + socket.getLocalPort() + ").");
    }

}
