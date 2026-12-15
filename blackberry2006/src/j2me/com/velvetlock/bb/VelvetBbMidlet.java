package com.velvetlock.bb;

import java.util.Vector;
import javax.microedition.lcdui.Canvas;
import javax.microedition.lcdui.Command;
import javax.microedition.lcdui.CommandListener;
import javax.microedition.lcdui.Display;
import javax.microedition.lcdui.Displayable;
import javax.microedition.lcdui.Font;
import javax.microedition.lcdui.Graphics;
import javax.microedition.midlet.MIDlet;
import javax.microedition.midlet.MIDletStateChangeException;
import net.rim.device.api.system.LED;

/**
 * Authentic 2006 BlackBerry OS 4.1 / MIDP 2.0 VelvetLock IM MIDlet.
 * Designed for BlackBerry 8700c (320x240) and Pearl 8100 (240x260) LCDs
 * with trackwheel navigation, LED notifications, animated 1-bit stickers,
 * and Alt+Del instant RAM key zeroization.
 */
public class VelvetBbMidlet extends MIDlet implements CommandListener {
    private static final Command CMD_STICKER = new Command("Next Sticker", Command.ITEM, 1);
    private static final Command CMD_PANIC = new Command("Panic Wipe", Command.STOP, 2);
    private static final Command CMD_EXIT = new Command("Exit", Command.EXIT, 3);

    private VelvetBbCanvas canvas;

    protected void startApp() throws MIDletStateChangeException {
        if (canvas == null) {
            canvas = new VelvetBbCanvas();
            canvas.addCommand(CMD_STICKER);
            canvas.addCommand(CMD_PANIC);
            canvas.addCommand(CMD_EXIT);
            canvas.setCommandListener(this);
        }
        Display.getDisplay(this).setCurrent(canvas);
        LED.setConfiguration(150, 1850, LED.BRIGHTNESS_75);
        canvas.startAnimator();
    }

    protected void pauseApp() {
        if (canvas != null) {
            canvas.stopAnimator();
        }
        LED.setState(LED.STATE_OFF);
    }

    protected void destroyApp(boolean unconditional) throws MIDletStateChangeException {
        if (canvas != null) {
            canvas.panicWipe();
            canvas.stopAnimator();
        }
        LED.setState(LED.STATE_OFF);
    }

    public void commandAction(Command c, Displayable d) {
        if (c == CMD_STICKER && canvas != null) {
            canvas.nextSticker();
        } else if (c == CMD_PANIC && canvas != null) {
            canvas.panicWipe();
        } else if (c == CMD_EXIT) {
            notifyDestroyed();
        }
    }

    public VelvetBbCanvas getCanvas() {
        return canvas;
    }

    public static final class VelvetBbCanvas extends Canvas implements Runnable {
        private final Vector messages = new Vector();
        private byte[] ikPriv;
        private byte[] ikPub;
        private String mailboxShort;
        private int stickerIndex = 0;
        private int animFrame = 0;
        private boolean wiped = false;
        private volatile boolean running = false;

        public VelvetBbCanvas() {
            ikPriv = VelvetCrypto.randomBytes(32);
            ikPub = X25519.publicFromPrivate(ikPriv);
            mailboxShort = VelvetCrypto.toHex(VelvetCrypto.mailboxId(ikPub)).substring(0, 12);
            messages.addElement("VL1 E2EE ACTIVE (X25519+DR)");
            messages.addElement("Sealed Sender: ON | PQ-PSK");
            messages.addElement("Trackwheel: Scroll Stickers");
        }

        public void setStickerById(String id) {
            for (int i = 0; i < BbStickers.ALL.length; i++) {
                if (BbStickers.ALL[i].id.equals(id)) {
                    stickerIndex = i;
                    return;
                }
            }
        }

        public BbStickers.StickerDef getCurrentSticker() {
            return BbStickers.ALL[stickerIndex];
        }

        public void nextSticker() {
            stickerIndex = (stickerIndex + 1) % BbStickers.ALL.length;
            repaint();
        }

        public void panicWipe() {
            Sha256.wipe(ikPriv);
            Sha256.wipe(ikPub);
            messages.removeAllElements();
            messages.addElement("!! RAM KEYS ZEROIZED !!");
            wiped = true;
            LED.setConfiguration(500, 500, LED.BRIGHTNESS_100);
            repaint();
        }

        public void startAnimator() {
            if (!running) {
                running = true;
                new Thread(this).start();
            }
        }

        public void stopAnimator() {
            running = false;
        }

        public void run() {
            while (running) {
                animFrame ^= 1;
                repaint();
                try {
                    Thread.sleep(450);
                } catch (InterruptedException e) {
                    break;
                }
            }
        }

        protected void keyPressed(int keyCode) {
            int action = getGameAction(keyCode);
            if (action == RIGHT || action == DOWN || keyCode == KEY_NUM6) {
                nextSticker();
            } else if (action == LEFT || action == UP || keyCode == KEY_NUM4) {
                stickerIndex = (stickerIndex + BbStickers.ALL.length - 1) % BbStickers.ALL.length;
                repaint();
            } else if (keyCode == KEY_POUND) {
                panicWipe();
            }
        }

        protected void paint(Graphics g) {
            int w = getWidth();
            int h = getHeight();
            // Deep BlackBerry velvet midnight background
            g.setColor(0x09060F);
            g.fillRect(0, 0, w, h);

            // Top BlackBerry 8700c status bar
            g.setColor(0x1E1030);
            g.fillRect(0, 0, w, 22);
            g.setColor(0xFF3D81);
            g.drawLine(0, 22, w, 22);
            g.setFont(Font.getFont(Font.FACE_SYSTEM, Font.STYLE_BOLD, Font.SIZE_SMALL));
            g.setColor(0xF8FAFC);
            g.drawString("VelvetLock BB4.1 [E2EE]", 4, 4, Graphics.TOP | Graphics.LEFT);
            g.setColor(0x4ADE80);
            g.drawString("EDGE 5/5 BAT 92%", w - 4, 4, Graphics.TOP | Graphics.RIGHT);

            // Mailbox bar
            g.setColor(0xC084FC);
            g.drawString("MBOX:" + (wiped ? "WIPED" : mailboxShort), 6, 28, Graphics.TOP | Graphics.LEFT);

            // Message log area on left
            g.setColor(0xE2E8F0);
            int y = 48;
            for (int i = 0; i < messages.size() && y < h - 32; i++) {
                g.drawString((String) messages.elementAt(i), 6, y, Graphics.TOP | Graphics.LEFT);
                y += 18;
            }

            // Animated 1-bit pixel sticker on right
            BbStickers.StickerDef st = BbStickers.ALL[stickerIndex];
            BbStickers.draw(g, st, animFrame, w - 76, 48, 4);
            g.setColor(st.accentRgb);
            g.drawString(st.id, w - 12, 120, Graphics.TOP | Graphics.RIGHT);

            // Bottom softkey bar
            g.setColor(0x1A0F29);
            g.fillRect(0, h - 22, w, 22);
            g.setColor(0xA855F7);
            g.drawLine(0, h - 22, w, h - 22);
            g.setColor(0xF472B6);
            g.drawString("[Wheel:Sticker] [# :PanicWipe]", 6, h - 18, Graphics.TOP | Graphics.LEFT);
        }
    }
}
