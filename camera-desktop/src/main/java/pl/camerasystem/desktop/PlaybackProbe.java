package pl.camerasystem.desktop;

import pl.camerasystem.adapter.LanCameraLogin;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;

/** Terminal frontend for the shared LAN handshake and login implementation. */
public final class PlaybackProbe {
    private PlaybackProbe() { }

    public static void main(String[] args) throws Exception {
        Path config = Path.of("camera.local.properties");
        if (!Files.isRegularFile(config)) config = Path.of("..", "camera.local.properties");
        Properties props = new Properties();
        try (InputStream input = Files.newInputStream(config)) { props.load(input); }
        String host = props.getProperty("camera.host", "192.168.100.1");
        String password = props.getProperty("camera.password");
        if (password == null || password.isBlank())
            throw new IllegalStateException("camera.password is missing from " + config);
        List<Integer> ports = args.length == 0
                ? List.of(Integer.parseInt(props.getProperty("camera.port", "11221")))
                : Arrays.stream(args).map(Integer::parseInt).toList();
        System.out.printf("LAN handshake -> LoginDev; host=%s; ports=%s%n", host, ports);
        System.out.println("Credentials are read locally and never printed.");
        for (int port : ports) System.out.print(LanCameraLogin.login(host, port, password));
    }
}
