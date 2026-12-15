package javax.microedition.midlet;

import java.util.Hashtable;

/**
 * Lightweight MIDP 2.0 MIDlet shim for compiling and running authentic
 * 2006 J2ME / BlackBerry OS 4.1 MIDlets on a standard JVM.
 */
public abstract class MIDlet {
    private boolean destroyed = false;
    private boolean paused = false;
    private final Hashtable props = new Hashtable();

    protected MIDlet() {
        props.put("MIDlet-Name", "VelvetLock IM");
        props.put("MIDlet-Version", "1.0.0");
        props.put("MIDlet-Vendor", "VelvetLock Project");
        props.put("MicroEdition-Configuration", "CLDC-1.1");
        props.put("MicroEdition-Profile", "MIDP-2.0");
    }

    protected abstract void startApp() throws MIDletStateChangeException;
    protected abstract void pauseApp();
    protected abstract void destroyApp(boolean unconditional) throws MIDletStateChangeException;

    public final void notifyDestroyed() {
        destroyed = true;
    }

    public final void notifyPaused() {
        paused = true;
    }

    public final void resumeRequest() {
        paused = false;
    }

    public final String getAppProperty(String key) {
        if (key == null) return null;
        Object val = props.get(key);
        return (val != null) ? val.toString() : null;
    }

    public void setHostAppProperty(String key, String value) {
        if (key != null && value != null) {
            props.put(key, value);
        }
    }

    public void hostStart() throws MIDletStateChangeException {
        paused = false;
        startApp();
    }

    public void hostPause() {
        paused = true;
        pauseApp();
    }

    public void hostDestroy(boolean unconditional) throws MIDletStateChangeException {
        destroyApp(unconditional);
        destroyed = true;
    }

    public boolean isDestroyed() {
        return destroyed;
    }

    public boolean isPaused() {
        return paused;
    }
}
