package javax.microedition.lcdui;

import java.util.Hashtable;
import javax.microedition.midlet.MIDlet;

public class Display {
    private static final Hashtable displays = new Hashtable();
    private Displayable current;

    private Display() {
    }

    public static Display getDisplay(MIDlet m) {
        if (m == null) {
            throw new NullPointerException("MIDlet is null");
        }
        synchronized (displays) {
            Display d = (Display) displays.get(m);
            if (d == null) {
                d = new Display();
                displays.put(m, d);
            }
            return d;
        }
    }

    public void setCurrent(Displayable nextDisplayable) {
        this.current = nextDisplayable;
        if (nextDisplayable instanceof Canvas) {
            ((Canvas) nextDisplayable).repaint();
        }
    }

    public Displayable getCurrent() {
        return current;
    }

    public boolean isColor() {
        return true;
    }

    public int numColors() {
        return 65536; // Authentic BlackBerry 8700c / Pearl 8100 16-bit TFT
    }

    public boolean vibrate(int duration) {
        return duration >= 0;
    }

    public boolean flashBacklight(int duration) {
        return duration >= 0;
    }
}
