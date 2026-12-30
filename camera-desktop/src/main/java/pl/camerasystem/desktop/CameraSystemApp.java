package pl.camerasystem.desktop;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import pl.camerasystem.adapter.LanCameraSession;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.Properties;
import java.util.concurrent.Callable;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class CameraSystemApp extends Application {
    private final TextField address = new TextField("192.168.100.1");
    private final ComboBox<InterfaceChoice> networkInterface = new ComboBox<>();
    private final TextArea loginJson = new TextArea("{\n  \"cmd\": \"LoginDev\",\n  \"pwd\": \"${camera.password}\"\n}");
    private final TextArea playbackJson = new TextArea();
    private final TextArea getDevStreamJson = new TextArea("{\n  \"cmd\": \"GetDevStream\",\n  \"pwd\": \"${camera.password}\"\n}");
    private final TextArea log = new TextArea();
    private final Label status = new Label("Gotowa");
    private final TextField controlAddresses = new TextField();
    private final TextField controlToken = new TextField();
    private LanCameraSession session;
    private DesktopControlServer controlServer;
    private Stage mainStage;
    private int userId = 10 + new SecureRandom().nextInt(90);
    private int commandSequence = 2;

    @Override public void start(Stage stage) {
        mainStage = stage;
        stage.setTitle("CameraSystem — kamera");
        address.setText(loadPropertiesQuietly().getProperty("camera.host", "192.168.100.1"));
        loginJson.setPrefRowCount(5);
        playbackJson.setPrefRowCount(7);
        getDevStreamJson.setPrefRowCount(5);
        loginJson.setWrapText(true);
        playbackJson.setWrapText(true);
        getDevStreamJson.setWrapText(true);
        playbackJson.setText("{\n  \"cmd\": \"PlaybackFile\",\n  \"pwd\": \"${camera.password}\",\n"
                + "  \"userid\": " + userId + ",\n  \"state\": 1,\n  \"pos\": 0,\n  \"patch\": \"\"\n}");
        log.setEditable(false);
        log.setWrapText(true);
        log.setStyle("-fx-font-family: monospace; -fx-font-size: 12px;");
        try {
            controlServer = new DesktopControlServer(address.getText().trim(), this::appendLog);
            controlAddresses.setText(controlServer.localAddresses());
            controlToken.setText(controlServer.token());
        } catch (Exception e) { appendLog("Lokalne API: nie uruchomiono (" + e.getClass().getSimpleName() + ")."); }
        populateInterfaces();

        Button open = new Button("Otwórz / nowa sesja");
        Button broadcast = new Button("1. Broadcast");
        Button handshake = new Button("2. Handshake");
        Button ack = new Button("3. Heartbeat + ACK");
        Button login = new Button("4. LoginDev");
        Button appoint = new Button("5. AppointDev");
        Button close = new Button("Zamknij sesję");
        Button sendPlayback = new Button("Wyślij PlaybackFile");
        Button sendStream = new Button("Wyślij GetDevStream");
        open.setOnAction(e -> runAction("Otwórz sesję", open, () -> { resetSession(); ensureSession(); return "Sesja gotowa."; }));
        broadcast.setOnAction(e -> runAction("Broadcast", broadcast, () -> ensureSession().broadcast()));
        handshake.setOnAction(e -> runAction("Handshake", handshake, () -> ensureSession().handshake()));
        ack.setOnAction(e -> runAction("Heartbeat + ACK", ack, () -> ensureSession().heartbeatAndAck()));
        login.setOnAction(e -> runAction("LoginDev", login, () -> {
            Properties p = loadProperties();
            String password = requiredPassword(p);
            return ensureSession().login(resolve(loginJson.getText(), password), password);
        }));
        appoint.setOnAction(e -> runAction("AppointDev", appoint, () -> ensureSession().appoint(requiredPassword(loadProperties()))));
        close.setOnAction(e -> runAction("Zamknięcie sesji", close, () -> { resetSession(); return "Sesja zamknięta."; }));
        sendPlayback.setOnAction(e -> runAction("PlaybackFile", sendPlayback, () -> {
            String json = resolve(playbackJson.getText(), requiredPassword(loadProperties()));
            return ensureSession().sendJson(json, "PlaybackFile");
        }));
        sendStream.setOnAction(e -> runAction("GetDevStream", sendStream, () -> {
            String json = resolve(getDevStreamJson.getText(), requiredPassword(loadProperties()));
            return ensureSession().sendJson(json, "GetDevStream");
        }));

        FlowPane actions = new FlowPane(8, 8, open, broadcast, handshake, ack, login, appoint, close);
        FlowPane commandButtons = new FlowPane(8, 8, sendPlayback, sendStream);
        VBox controls = new VBox(9,
                new Label("Adres kamery"), address,
                new Label("Interfejs lokalny (wybierz adres sieci kamery)"), networkInterface,
                new Label("Każdy etap protokołu jest osobną akcją. Sesja UDP i lokalny port pozostają otwarte."),
                actions, new Label("LoginDev JSON (hasło z camera.local.properties)"), loginJson,
                new Label("GetDevStream JSON"), getDevStreamJson,
                new Label("PlaybackFile JSON"), playbackJson, commandButtons,
                new Label("Sterowanie lokalne / integracja"),
                new Label("API tunelu (X-Control-Token): POST /tunnel/open, /tunnel/send, /tunnel/receive, /tunnel/close"),
                new Label("/open zwraca session, localPort i broadcastAddress; /send przyjmuje session, port, hex, opcjonalnie broadcast=true."),
                new Label("/send zwraca wszystkie odpowiedzi jako hex; /receive pobiera późniejsze pakiety. Socket i lokalny port są trwałe."),
                new Label("Przykładowy discovery: /send z broadcast=true, port=32108 i hex F1300000; potem port odpowiedzi z /send."),
                new Label("Limit sesji bezczynnej: 10 min. Payload do 65 507 B; odpowiedzi nie są zapisywane do logu ani pliku."),
                new Label("Pozostałe API: POST /handshake, POST /live/start, GET /health; HTTP na porcie 8766."),
                new Label("Adresy komputera (port 8766)"), controlAddresses,
                new Label("Token sesji — wymagany nagłówek X-Control-Token"), controlToken);
        controls.setPadding(new Insets(14));
        ScrollPane controlScroll = new ScrollPane(controls);
        controlScroll.setFitToWidth(true);
        controlScroll.setMinWidth(560);
        controlScroll.setPrefWidth(670);

        Button clear = new Button("Wyczyść widok logu");
        Button copy = new Button("Kopiuj log");
        clear.setOnAction(e -> log.clear());
        copy.setOnAction(e -> {
            var clipboard = javafx.scene.input.Clipboard.getSystemClipboard();
            var content = new javafx.scene.input.ClipboardContent(); content.putString(log.getText()); clipboard.setContent(content);
            appendLog("Log skopiowany do schowka.");
        });
        VBox logPanel = new VBox(8, new Label("Dziennik zdarzeń i odpowiedzi kamery (dane wrażliwe są redagowane)"),
                new FlowPane(8, 8, clear, copy), log);
        logPanel.setPadding(new Insets(14));
        VBox.setVgrow(log, Priority.ALWAYS);
        SplitPane split = new SplitPane(controlScroll, logPanel);
        split.setDividerPositions(0.48);
        status.setStyle("-fx-font-size: 14px; -fx-font-weight: bold;");
        VBox root = new VBox(4, status, split);
        root.setPadding(new Insets(10));
        VBox.setVgrow(split, Priority.ALWAYS);
        stage.setScene(new Scene(root, 1450, 900));
        stage.setMinWidth(1050);
        stage.setMinHeight(650);
        stage.show();
        appendLog("UI gotowe. Wybierz interfejs sieci kamery, następnie wykonuj akcje po kolei.");
    }

    private synchronized LanCameraSession ensureSession() throws Exception {
        if (session == null) {
            InetAddress local = selectedLocalAddress();
            session = new LanCameraSession(address.getText().trim(), local, this::appendLog);
        }
        return session;
    }

    private synchronized void resetSession() {
        if (session != null) { session.close(); session = null; }
    }

    private void runAction(String name, Button button, Callable<String> action) {
        button.setDisable(true);
        status.setText(name + " — wykonywanie…");
        Task<String> task = new Task<>() {
            @Override protected String call() throws Exception { return action.call(); }
        };
        task.setOnSucceeded(e -> {
            appendLog("WYNIK " + name + ": " + task.getValue());
            status.setText(name + " — zakończono"); button.setDisable(false);
        });
        task.setOnFailed(e -> {
            Throwable error = task.getException();
            appendLog("BŁĄD " + name + ": " + (error == null ? "nieznany" : error.getClass().getSimpleName() + ": " + error.getMessage()));
            status.setText(name + " — błąd"); button.setDisable(false);
        });
        Thread worker = new Thread(task, "camera-action-" + name.replace(' ', '-'));
        worker.setDaemon(true); worker.start();
    }

    private InetAddress selectedLocalAddress() {
        InterfaceChoice choice = networkInterface.getValue();
        return choice == null ? null : choice.address;
    }

    private void populateInterfaces() {
        networkInterface.getItems().clear();
        networkInterface.getItems().add(new InterfaceChoice("Automatycznie (system)", null));
        try {
            for (NetworkInterface nic : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!nic.isUp()) continue;
                for (InetAddress ip : Collections.list(nic.getInetAddresses()))
                    if (ip instanceof Inet4Address)
                        networkInterface.getItems().add(new InterfaceChoice(nic.getDisplayName() + " — " + ip.getHostAddress(), ip));
            }
        } catch (Exception e) { appendLog("Nie udało się wykryć interfejsów: " + e.getMessage()); }
        networkInterface.getSelectionModel().selectFirst();
        String configured = loadPropertiesQuietly().getProperty("camera.localAddress");
        if (configured != null) networkInterface.getItems().stream()
                .filter(i -> i.address != null && configured.equals(i.address.getHostAddress()))
                .findFirst().ifPresent(i -> networkInterface.getSelectionModel().select(i));
    }

    private static String resolve(String template, String password) {
        String result = template.replace("${camera.password}", jsonEscape(password));
        if (!result.trim().startsWith("{") || !result.trim().endsWith("}")) throw new IllegalArgumentException("Wprowadź obiekt JSON.");
        return result;
    }

    private static String jsonEscape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }

    private static String requiredPassword(Properties properties) {
        String value = properties.getProperty("camera.password");
        if (value == null || value.isBlank()) throw new IllegalStateException("Brak camera.password w lokalnej konfiguracji.");
        return value;
    }

    private static Properties loadProperties() throws Exception {
        Path path = Path.of("camera.local.properties");
        if (!Files.isRegularFile(path)) path = Path.of("..", "camera.local.properties");
        Properties result = new Properties();
        try (var input = Files.newInputStream(path)) { result.load(input); }
        return result;
    }

    private static Properties loadPropertiesQuietly() {
        try { return loadProperties(); } catch (Exception ignored) { return new Properties(); }
    }

    private void appendLog(String message) {
        Platform.runLater(() -> {
            String time = LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss.SSS"));
            String text = message == null ? "(brak treści)" : message;
            for (String line : text.split("\\R", -1)) if (!line.isEmpty()) log.appendText("[" + time + "] " + line + "\n");
            log.positionCaret(log.getLength());
        });
    }

    @Override public void stop() {
        resetSession();
        if (controlServer != null) controlServer.close();
    }

    private static final class InterfaceChoice {
        private final String label; private final InetAddress address;
        private InterfaceChoice(String label, InetAddress address) { this.label = label; this.address = address; }
        @Override public String toString() { return label; }
    }
}
