package javax.microedition.lcdui;

import java.util.Vector;

/**
 * MIDP 2.0 Graphics shim backed by an in-memory 32-bit RGB framebuffer
 * (default 320x240 for BlackBerry 8700c or 240x260 for Pearl 8100).
 */
public class Graphics {
    public static final int HCENTER = 1;
    public static final int VCENTER = 2;
    public static final int LEFT = 4;
    public static final int RIGHT = 8;
    public static final int TOP = 16;
    public static final int BOTTOM = 32;
    public static final int BASELINE = 64;

    public static final int SOLID = 0;
    public static final int DOTTED = 1;

    private final int width;
    private final int height;
    private final int[] pixels;
    private int color = 0x000000;
    private int clipX = 0;
    private int clipY = 0;
    private int clipW;
    private int clipH;
    private int translateX = 0;
    private int translateY = 0;
    private Font font = Font.getDefaultFont();
    private int strokeStyle = SOLID;
    private final Vector drawnStrings = new Vector();
    private int drawOps = 0;

    public Graphics(int width, int height) {
        this.width = width;
        this.height = height;
        this.clipW = width;
        this.clipH = height;
        this.pixels = new int[width * height];
    }

    public int getWidth() { return width; }
    public int getHeight() { return height; }
    public int[] getPixels() { return pixels; }
    public int getDrawOpCount() { return drawOps; }
    public Vector getDrawnStrings() { return drawnStrings; }

    public void setColor(int rgb) {
        this.color = rgb & 0x00FFFFFF;
    }

    public void setColor(int r, int g, int b) {
        this.color = ((r & 0xFF) << 16) | ((g & 0xFF) << 8) | (b & 0xFF);
    }

    public int getColor() {
        return color;
    }

    public void setFont(Font f) {
        this.font = (f != null) ? f : Font.getDefaultFont();
    }

    public Font getFont() {
        return font;
    }

    public void setStrokeStyle(int style) {
        this.strokeStyle = style;
    }

    public int getStrokeStyle() {
        return strokeStyle;
    }

    public void translate(int x, int y) {
        translateX += x;
        translateY += y;
    }

    public int getTranslateX() { return translateX; }
    public int getTranslateY() { return translateY; }

    public void setClip(int x, int y, int w, int h) {
        this.clipX = x + translateX;
        this.clipY = y + translateY;
        this.clipW = w;
        this.clipH = h;
    }

    public int getClipX() { return clipX - translateX; }
    public int getClipY() { return clipY - translateY; }
    public int getClipWidth() { return clipW; }
    public int getClipHeight() { return clipH; }

    private void plot(int x, int y) {
        int px = x + translateX;
        int py = y + translateY;
        if (px >= clipX && py >= clipY && px < clipX + clipW && py < clipY + clipH
                && px >= 0 && py >= 0 && px < width && py < height) {
            pixels[py * width + px] = color;
        }
    }

    public void fillRect(int x, int y, int w, int h) {
        drawOps++;
        for (int dy = 0; dy < h; dy++) {
            for (int dx = 0; dx < w; dx++) {
                plot(x + dx, y + dy);
            }
        }
    }

    public void drawRect(int x, int y, int w, int h) {
        drawOps++;
        drawLine(x, y, x + w, y);
        drawLine(x, y + h, x + w, y + h);
        drawLine(x, y, x, y + h);
        drawLine(x + w, y, x + w, y + h);
    }

    public void fillRoundRect(int x, int y, int w, int h, int arcW, int arcH) {
        fillRect(x, y, w, h);
    }

    public void drawRoundRect(int x, int y, int w, int h, int arcW, int arcH) {
        drawRect(x, y, w, h);
    }

    public void fillArc(int x, int y, int w, int h, int startAngle, int arcAngle) {
        fillRect(x, y, w, h);
    }

    public void drawLine(int x1, int y1, int x2, int y2) {
        drawOps++;
        int dx = Math.abs(x2 - x1);
        int dy = Math.abs(y2 - y1);
        int sx = x1 < x2 ? 1 : -1;
        int sy = y1 < y2 ? 1 : -1;
        int err = dx - dy;
        int cx = x1;
        int cy = y1;
        while (true) {
            plot(cx, cy);
            if (cx == x2 && cy == y2) break;
            int e2 = err << 1;
            if (e2 > -dy) { err -= dy; cx += sx; }
            if (e2 < dx) { err += dx; cy += sy; }
        }
    }

    public void drawString(String str, int x, int y, int anchor) {
        if (str == null) return;
        drawOps++;
        drawnStrings.addElement(str);
        int sw = font.stringWidth(str);
        int sh = font.getHeight();
        int dx = x;
        int dy = y;
        if ((anchor & HCENTER) != 0) dx -= sw / 2;
        else if ((anchor & RIGHT) != 0) dx -= sw;
        if ((anchor & BOTTOM) != 0) dy -= sh;
        else if ((anchor & BASELINE) != 0) dy -= (sh - 2);
        // Plot a crisp pixel underline/glyph bar in framebuffer
        int len = str.length();
        for (int i = 0; i < len; i++) {
            char ch = str.charAt(i);
            if (ch != ' ') {
                int gx = dx + i * font.charWidth(ch);
                plot(gx + 1, dy + 2);
                plot(gx + 2, dy + 4);
                plot(gx + 3, dy + 6);
            }
        }
    }
}
