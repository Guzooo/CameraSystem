package pl.camerasystem.desktop;

import javafx.application.Application;

/** Entry point kept separate so the JVM does not require JavaFX on the module path before main starts. */
public final class CameraSystemLauncher {
    private CameraSystemLauncher() { }

    public static void main(String[] args) {
        Application.launch(CameraSystemApp.class, args);
    }
}
