package com.paradpi.gui;

import com.formdev.flatlaf.FlatDarkLaf;
import java.awt.*;
import javax.swing.*;
import javax.swing.border.EmptyBorder;

final class Theme {
    static final Color BG = new Color(0x0c111b), CARD = new Color(0x151e2d),
            EDGE = new Color(0x28354a), TEXT = new Color(0xeaf3ff), SOFT = new Color(0xadc2d9),
            MINT = new Color(0x6edbd5), BLUE = new Color(0x91b5ff), RED = new Color(0xff8988);

    static final Color GREEN=new Color(0x52e4b3), VIOLET=new Color(0xc1a3ff), NAV=new Color(0x101725);

    static void install() {
        FlatDarkLaf.setup();
        UIManager.put("defaultFont", new Font("Segoe UI", Font.PLAIN, 14));
        for (String key : new String[]{"Panel","Viewport","ScrollPane","SplitPane","ToolBar"})
            UIManager.put(key+".background", BG);
        for (String key : new String[]{"Label","TextArea","Table","Button","TextField","ComboBox","TableHeader"})
            UIManager.put(key+".foreground",TEXT);
        for (String key : new String[]{"Table","TableHeader","TextArea","Button","ComboBox","TextField","Spinner","List"})
            UIManager.put(key+".background",CARD);
        for (String key : new String[]{"Component.borderColor","Button.borderColor","Button.default.borderColor",
                "TableHeader.separatorColor","TableHeader.bottomSeparatorColor","Table.gridColor","ProgressBar.background"})
            UIManager.put(key,EDGE);
        for (String key : new String[]{"Button.arc","Component.arc","TextComponent.arc","ProgressBar.arc"})
            UIManager.put(key,22);
        UIManager.put("Component.arc",20);
        UIManager.put("Component.focusWidth",1);
        UIManager.put("Component.innerFocusWidth",0);
        UIManager.put("Button.focusedBorderColor",MINT);
        UIManager.put("Button.hoverBorderColor",BLUE);
        UIManager.put("TableHeader.separatorColor",CARD);
        UIManager.put("TableHeader.bottomSeparatorColor",CARD);
        UIManager.put("Table.alternateRowColor",new Color(0x182335));
        UIManager.put("TableHeader.height",32);
        UIManager.put("Component.minimumHeight",34);
        UIManager.put("CheckBox.background",BG);
        UIManager.put("ProgressBar.foreground", MINT);
        UIManager.put("Component.focusColor", MINT);
        UIManager.put("Table.rowHeight", 32);
        UIManager.put("Table.showHorizontalLines", false);
        UIManager.put("Table.selectionBackground", new Color(0x1c4856));
        UIManager.put("TableHeader.foreground",SOFT);
        UIManager.put("ScrollBar.width",10);
        UIManager.put("Button.margin",new Insets(7,12,7,12));
    }

    static JPanel card() {
        JPanel p = new JPanel(new BorderLayout(8,5)) {
            protected void paintComponent(Graphics g) {
                Graphics2D d = graphics(g);
                d.setColor(CARD);
                d.fillRoundRect(0,0,getWidth(),getHeight(),30,30);
                d.setColor(new Color(0x1c293b));
                d.drawRoundRect(0,0,getWidth()-1,getHeight()-1,30,30);
                d.dispose();
            }
        };
        p.setOpaque(false);
        p.setBorder(new EmptyBorder(13,18,13,18));
        return p;
    }

    static Graphics2D graphics(Graphics g) {
        Graphics2D d = (Graphics2D)g.create();
        d.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        d.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        return d;
    }

    static JLabel label(String s,int size,Color c) {
        JLabel l = new JLabel(s);
        l.setFont(l.getFont().deriveFont(size>=15 ? Font.BOLD : Font.PLAIN, (float)size));
        l.setForeground(c);
        return l;
    }

    static JPanel row(Component... items) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT,7,0));
        p.setOpaque(false);
        for (Component item : items) p.add(item);
        return p;
    }

    static JScrollPane scroll(Component c) {
        JScrollPane p = new JScrollPane(c);
        p.setBorder(null);
        p.getViewport().setBackground(CARD);
        p.getVerticalScrollBar().setUnitIncrement(24);
        return p;
    }

    static void primary(JButton b) {
        b.setBackground(MINT);
        b.setForeground(BG);
        b.setFont(b.getFont().deriveFont(Font.BOLD));
    }
}
