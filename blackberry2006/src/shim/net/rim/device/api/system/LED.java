package net.rim.device.api.system;

/**
 * RIM BlackBerry OS 4.1 LED Notification Controller API Shim.
 * Controls the iconic top-right BlackBerry notification LED.
 */
public final class LED {
    public static final int STATE_OFF = 0;
    public static final int STATE_ON = 1;
    public static final int STATE_BLINKING = 2;

    public static final int BRIGHTNESS_12 = 12;
    public static final int BRIGHTNESS_25 = 25;
    public static final int BRIGHTNESS_50 = 50;
    public static final int BRIGHTNESS_75 = 75;
    public static final int BRIGHTNESS_100 = 100;

    private static int state = STATE_OFF;
    private static int onTimeMs = 0;
    private static int offTimeMs = 0;
    private static int brightness = BRIGHTNESS_100;

    private LED() {
    }

    public static synchronized void setState(int newState) {
        state = newState;
    }

    public static synchronized int getState() {
        return state;
    }

    public static synchronized void setConfiguration(int onTime, int offTime, int level) {
        onTimeMs = onTime;
        offTimeMs = offTime;
        brightness = level;
        if (onTime <= 0) {
            state = STATE_OFF;
        } else if (offTime <= 0) {
            state = STATE_ON;
        } else {
            state = STATE_BLINKING;
        }
    }

    public static synchronized int getOnTime() {
        return onTimeMs;
    }

    public static synchronized int getOffTime() {
        return offTimeMs;
    }

    public static synchronized int getBrightness() {
        return brightness;
    }

    public static synchronized boolean isPolychromatic() {
        return true; // BlackBerry Pearl 8100 RGB LED / 8700c red LED
    }
}
