package net.rim.device.api.ui;

/**
 * Minimal RIM BlackBerry OS 4.1 UiApplication shim for RIM API compatibility.
 */
public class UiApplication {
    private static UiApplication current;
    private boolean eventDispatcherRunning = false;

    public UiApplication() {
        current = this;
    }

    public static UiApplication getUiApplication() {
        if (current == null) {
            current = new UiApplication();
        }
        return current;
    }

    public void enterEventDispatcher() {
        eventDispatcherRunning = true;
    }

    public boolean isEventDispatcherRunning() {
        return eventDispatcherRunning;
    }

    public void invokeLater(Runnable r) {
        if (r != null) {
            r.run();
        }
    }
}
