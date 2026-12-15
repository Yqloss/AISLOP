package javax.microedition.lcdui;

import java.util.Vector;

public abstract class Displayable {
    private String title;
    private final Vector commands = new Vector();
    private CommandListener listener;
    protected int width = 320;
    protected int height = 240;

    public String getTitle() {
        return title;
    }

    public void setTitle(String s) {
        this.title = s;
    }

    public int getWidth() {
        return width;
    }

    public int getHeight() {
        return height;
    }

    public void setScreenSize(int w, int h) {
        this.width = w;
        this.height = h;
    }

    public void addCommand(Command cmd) {
        if (cmd != null && !commands.contains(cmd)) {
            commands.addElement(cmd);
        }
    }

    public void removeCommand(Command cmd) {
        if (cmd != null) {
            commands.removeElement(cmd);
        }
    }

    public void setCommandListener(CommandListener l) {
        this.listener = l;
    }

    public CommandListener getCommandListener() {
        return listener;
    }

    public Vector getCommands() {
        return commands;
    }

    public boolean isShown() {
        return true;
    }
}
