package javax.microedition.lcdui;

public abstract class Canvas extends Displayable {
    public static final int UP = 1;
    public static final int DOWN = 6;
    public static final int LEFT = 2;
    public static final int RIGHT = 5;
    public static final int FIRE = 8;

    public static final int GAME_A = 9;
    public static final int GAME_B = 10;
    public static final int GAME_C = 11;
    public static final int GAME_D = 12;

    public static final int KEY_NUM0 = 48;
    public static final int KEY_NUM1 = 49;
    public static final int KEY_NUM2 = 50;
    public static final int KEY_NUM3 = 51;
    public static final int KEY_NUM4 = 52;
    public static final int KEY_NUM5 = 53;
    public static final int KEY_NUM6 = 54;
    public static final int KEY_NUM7 = 55;
    public static final int KEY_NUM8 = 56;
    public static final int KEY_NUM9 = 57;
    public static final int KEY_STAR = 42;
    public static final int KEY_POUND = 35;

    private boolean fullScreen = false;
    private Graphics lastGraphics;

    protected Canvas() {
        this.width = 320;
        this.height = 240;
    }

    protected abstract void paint(Graphics g);

    protected void keyPressed(int keyCode) {
    }

    protected void keyReleased(int keyCode) {
    }

    protected void keyRepeated(int keyCode) {
    }

    protected void showNotify() {
    }

    protected void hideNotify() {
    }

    public int getGameAction(int keyCode) {
        switch (keyCode) {
            case -1: return UP;
            case -2: return DOWN;
            case -3: return LEFT;
            case -4: return RIGHT;
            case -5: return FIRE;
            case KEY_NUM2: return UP;
            case KEY_NUM8: return DOWN;
            case KEY_NUM4: return LEFT;
            case KEY_NUM6: return RIGHT;
            case KEY_NUM5: return FIRE;
            default: return 0;
        }
    }

    public void setFullScreenMode(boolean mode) {
        this.fullScreen = mode;
    }

    public boolean isFullScreenMode() {
        return fullScreen;
    }

    public final void repaint() {
        Graphics g = new Graphics(getWidth(), getHeight());
        paint(g);
        lastGraphics = g;
    }

    public final void repaint(int x, int y, int width, int height) {
        repaint();
    }

    public final void serviceRepaints() {
        if (lastGraphics == null) {
            repaint();
        }
    }

    public Graphics hostRenderToGraphics() {
        repaint();
        return lastGraphics;
    }

    public void hostSimulateKeyPress(int keyCode) {
        keyPressed(keyCode);
    }
}
