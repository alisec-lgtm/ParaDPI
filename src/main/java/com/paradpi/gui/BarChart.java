package com.paradpi.gui;

import javax.swing.JPanel;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * A small bar chart drawn with plain Java2D (no chart library): one bar per configuration,
 * bar height = median time in ms (shorter is faster), with the time and the speedup written
 * on top. A bar whose alerts differ from the sequential baseline is drawn red.
 */
final class BarChart extends JPanel {

    /** One bar: label under it, median time, speedup vs sequential, correctness. */
    static final class Bar {
        final String label;
        final double medianMs;
        final double speedup;
        final boolean correct;

        Bar(String label, double medianMs, double speedup, boolean correct) {
            this.label = label;
            this.medianMs = medianMs;
            this.speedup = speedup;
            this.correct = correct;
        }
    }

    private static final Color BAR = new Color(0x2A, 0x6F, 0xB0);
    private static final Color BAD = new Color(0xC0, 0x39, 0x2B);
    private static final Color GRID = new Color(0xDD, 0xDD, 0xDD);

    private List<Bar> bars = new ArrayList<>();

    BarChart() {
        setBackground(Color.WHITE);
        setPreferredSize(new Dimension(420, 220));
    }

    /** Replaces the bars (call on the Swing event thread). */
    void setRows(List<Bar> newBars) {
        bars = new ArrayList<>(newBars);
        repaint();
    }

    @Override
    protected void paintComponent(Graphics g0) {
        super.paintComponent(g0);
        Graphics2D g = (Graphics2D) g0.create();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        int w = getWidth();
        int h = getHeight();
        FontMetrics fm = g.getFontMetrics();

        g.setColor(Color.DARK_GRAY);
        g.setFont(g.getFont().deriveFont(Font.BOLD));
        g.drawString("Median time per configuration (ms, lower is faster)", 10, 18);
        g.setFont(g.getFont().deriveFont(Font.PLAIN));
        if (bars.isEmpty()) {
            g.setColor(Color.GRAY);
            g.drawString("No results yet - run a benchmark.", 10, 45);
            g.dispose();
            return;
        }

        int left = 55;
        int right = w - 15;
        int top = 50;
        int bottom = h - 30;
        if (bottom - top < 30 || right - left < 30) {
            g.dispose();
            return; // too small to draw
        }
        double max = 0;
        for (Bar b : bars) {
            max = Math.max(max, b.medianMs);
        }
        max = niceCeiling(max);

        // horizontal grid lines with the time scale
        g.setStroke(new BasicStroke(1f));
        for (int i = 0; i <= 4; i++) {
            int y = bottom - (int) Math.round((bottom - top) * i / 4.0);
            g.setColor(GRID);
            g.drawLine(left, y, right, y);
            g.setColor(Color.GRAY);
            String t = String.format(Locale.ROOT, "%.0f", max * i / 4.0);
            g.drawString(t, left - 6 - fm.stringWidth(t), y + fm.getAscent() / 2 - 1);
        }

        int n = bars.size();
        double slot = (right - left) / (double) n;
        int barWidth = (int) Math.max(8, Math.min(70, slot * 0.6));
        for (int i = 0; i < n; i++) {
            Bar b = bars.get(i);
            int x = left + (int) Math.round(slot * i + (slot - barWidth) / 2);
            int barHeight = (int) Math.round((bottom - top) * b.medianMs / max);
            g.setColor(b.correct ? BAR : BAD);
            g.fillRect(x, bottom - barHeight, barWidth, barHeight);

            g.setColor(Color.DARK_GRAY);
            String time = String.format(Locale.ROOT, "%.0f ms", b.medianMs);
            String speed = String.format(Locale.ROOT, "%.2fx", b.speedup);
            int cx = x + barWidth / 2;
            g.drawString(speed, cx - fm.stringWidth(speed) / 2, bottom - barHeight - 4);
            g.drawString(time, cx - fm.stringWidth(time) / 2, bottom - barHeight - 4 - fm.getHeight());
            String label = fit(b.label, (int) slot - 4, fm);
            g.drawString(label, cx - fm.stringWidth(label) / 2, bottom + fm.getAscent() + 4);
        }
        g.setColor(Color.GRAY);
        g.drawLine(left, bottom, right, bottom);
        String note = "number on bar = speedup vs sequential; red bar = alerts differ from baseline";
        g.drawString(fit(note, w - 20, fm), 10, 34);
        g.dispose();
    }

    /** Rounds up to a round number (1, 1.5, 2, 2.5, 3, 4, 5, 6, 8 or 10 times a power of ten). */
    private static double niceCeiling(double v) {
        if (v <= 0) {
            return 1;
        }
        double p = Math.pow(10, Math.floor(Math.log10(v)));
        for (double m : new double[]{1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10}) {
            if (v <= m * p) {
                return m * p;
            }
        }
        return 10 * p;
    }

    private static String fit(String s, int width, FontMetrics fm) {
        if (fm.stringWidth(s) <= width) {
            return s;
        }
        String t = s;
        while (t.length() > 1 && fm.stringWidth(t + "...") > width) {
            t = t.substring(0, t.length() - 1);
        }
        return t + "...";
    }
}
