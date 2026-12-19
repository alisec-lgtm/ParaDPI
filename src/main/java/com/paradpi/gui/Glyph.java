package com.paradpi.gui;

import java.awt.*;
import javax.swing.Icon;

/** Line icons share the surrounding control's foreground and scale with Swing. */
record Glyph(int id, int size) implements Icon {
    public int getIconWidth(){return size;}
    public int getIconHeight(){return size;}
    public void paintIcon(Component c,Graphics raw,int x,int y){
        Graphics2D g=Theme.graphics(raw);
        g.translate(x,y);
        g.scale(size/24.0,size/24.0);
        g.setColor(c.getForeground());
        g.setStroke(new BasicStroke(1.8f,BasicStroke.CAP_ROUND,BasicStroke.JOIN_ROUND));
        switch(id){
            case 0 -> {for(int i:new int[]{3,14})for(int j:new int[]{3,14})g.drawRoundRect(i,j,7,7,2,2);}
            case 1 -> {
                g.drawPolygon(new int[]{12,22,2},new int[]{3,21,21},3);
                g.drawLine(12,10,12,14);g.drawLine(12,17,12,17);
            }
            case 2 -> {
                g.drawOval(9,2,6,6);g.drawOval(2,16,6,6);g.drawOval(16,16,6,6);
                g.drawLine(12,8,12,12);g.drawLine(5,12,19,12);g.drawLine(5,12,5,16);g.drawLine(19,12,19,16);
            }
            case 3 -> {g.drawLine(3,21,21,21);for(int i=0;i<3;i++)g.drawRoundRect(4+i*6,13-i*5,3,5+i*5,1,1);}
            case 4 -> {for(int i:new int[]{3,14}){g.drawRoundRect(2,i,20,7,3,3);g.drawLine(6,i+3,8,i+3);}}
            case 5 -> {g.drawRoundRect(4,2,16,20,3,3);for(int i:new int[]{7,12,17})g.drawLine(8,i,16,i);}
            case 6 -> {g.drawOval(3,3,18,18);g.drawLine(12,7,12,12);g.drawLine(12,12,16,14);}
            case 7 -> g.drawPolyline(new int[]{1,6,9,14,17,23},new int[]{12,12,3,21,12,12},6);
            case 8 -> {for(int i:new int[]{5,12,19}){int k=i==12?16:8;g.drawLine(2,i,k-3,i);g.drawOval(k-3,i-3,6,6);g.drawLine(k+3,i,22,i);}}
            case 9 -> g.fillPolygon(new int[]{6,20,6},new int[]{3,12,21},3);
            case 10 -> {g.drawRoundRect(5,1,14,22,4,4);g.drawLine(11,19,13,19);}
            case 11 -> {g.drawPolygon(new int[]{2,12,22,12},new int[]{7,2,7,12},4);
                for(int i:new int[]{12,17})g.drawPolyline(new int[]{2,12,22},new int[]{i,i+5,i},3);}
            case 13 -> {g.drawOval(3,3,13,13);g.drawLine(15,15,21,21);g.drawLine(7,9,12,9);}
            case 12 -> {
                g.setColor(Theme.MINT);
                g.fillPolygon(new int[]{2,12,22,21,18,12,6,3},new int[]{5,1,5,13,18,23,18,13},8);
                g.setColor(Theme.BG);g.drawPolyline(new int[]{5,9,11,14,16,19},new int[]{11,11,7,15,11,11},6);
            }
        }
        g.dispose();
    }
}
