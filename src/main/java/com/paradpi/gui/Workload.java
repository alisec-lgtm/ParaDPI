package com.paradpi.gui;

import java.awt.*;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLongArray;
import javax.swing.*;
import static com.paradpi.gui.Theme.*;

/** One snapshot drives both the overview and the scrollable topology. EDT only. */
final class Workload {
    final JLabel title = label("Worker load",17,TEXT);
    final JLabel details = label("Run an inspection to see packet distribution.",13,SOFT);
    final JLabel source = label("No inspection yet",14,MINT);
    final JLabel[] metrics = new JLabel[4];
    final JPanel tiles = new JPanel(new GridLayout(1,4,12,0));
    final JPanel overview = card(), network = card();
    private final Plot bars = new Plot(false), map = new Plot(true);
    private final Timer timer = new Timer(60,e -> refresh());
    private AtomicLongArray counters;
    long[] snapshot(){return values.clone();}
    String unit(){return distributed?"Rank":"Thread";}
    private long[] values = {}, activeUntil = {};
    private boolean distributed;
    private String root;
    private long started;
    private int frame;

    Workload() {
        String[] names = {"Packets inspected","Packets / sec","Alerts","Elapsed (s)"};
        int[] icons={11,7,1,6};
        Color[] accents={MINT,BLUE,new Color(0xffbe70),VIOLET};
        for (int i=0;i<4;i++) {
            JPanel p = card();
            JLabel l=label(names[i],13,SOFT);
            l.setIcon(new Glyph(icons[i],17));
            l.setIconTextGap(8);
            p.add(l,BorderLayout.NORTH);
            metrics[i] = label("—",26,accents[i]);
            p.add(metrics[i]);
            tiles.add(p);
        }
        overview.add(title,BorderLayout.NORTH);
        overview.add(bars);
        overview.add(details,BorderLayout.SOUTH);
        network.add(source,BorderLayout.NORTH);
        network.add(scroll(map));
    }

    AtomicLongArray start(String name,int ranks,int threads) {
        distributed = ranks>1;
        root = distributed ? "Rank 0" : ranks==1 ? "Rank 0 · local" : "PCAP reader";
        int n = distributed ? ranks-1 : threads;
        counters = new AtomicLongArray(n);
        values = new long[n];
        activeUntil = new long[n];
        source.setText(name+"   /   "+(distributed ? n+" worker ranks × "+threads+" threads" : threads+(threads==1?" inspecting thread":" inspecting threads")));
        for (JLabel metric : metrics) metric.setText("—");
        map.setPreferredSize(new Dimension(540,Math.max(220,n*58+55)));
        map.revalidate();
        started = System.nanoTime();
        timer.start();
        refresh();
        return counters;
    }

    private void refresh() {
        frame++;
        for (int i=0;i<values.length;i++) {
            long v = counters.get(i);
            if (v!=values[i]) activeUntil[i] = frame+7;
            values[i]=v;
        }
        double seconds = (System.nanoTime()-started)/1e9;
        long total = Arrays.stream(values).sum();
        if (!distributed) {
            metrics[0].setText(fmt("%,d",total));
            if (seconds>0) metrics[1].setText(fmt("%,.0f",total/seconds));
        }
        metrics[3].setText(fmt("%.2f",seconds));
        update();
    }

    void finish(long[] counts,long alerts,double millis) {
        timer.stop();
        values=counts.clone();
        long packets = Arrays.stream(values).sum();
        metrics[0].setText(fmt("%,d",packets));
        metrics[1].setText(fmt("%,.0f",millis>0 ? packets*1000.0/millis : 0));
        metrics[2].setText(fmt("%,d",alerts));
        metrics[3].setText(fmt("%.3f",millis/1000));
        update();
    }

    void abort() {
        timer.stop();
        values=new long[0];
        for (JLabel l:metrics) l.setText("—");
        source.setText("Inspection incomplete");
        details.setText("No completed result");
        title.setText("Worker load");
        bars.repaint();
        map.repaint();
    }

    private void update() {
        long sum=Arrays.stream(values).sum(), max=Arrays.stream(values).max().orElse(0);
        title.setText((distributed ? "Rank" : "Worker")+" load"+(timer.isRunning()?"   ·   Live":""));
        String unit = distributed && timer.isRunning() ? "sent" : "inspected";
        details.setText(fmt("%,d %s   /   Mean %,.0f   /   Peak %,d   /   Balance %s",sum,unit,
                (double)sum/values.length,max,max==0?"—":fmt("%.1f%%",100.0*sum/values.length/max)));
        details.setToolTipText("Balance = mean packet count divided by the busiest worker’s count.");
        bars.repaint();
        map.repaint();
    }

    static String fmt(String f,Object... args) { return String.format(Locale.US,f,args); }

    private final class Plot extends JPanel {
        private final boolean topology;
        Plot(boolean topology) {
            this.topology=topology;
            setOpaque(false);
        }
        protected void paintComponent(Graphics g) {
            Graphics2D d=graphics(g);
            int w=getWidth(), h=getHeight(), n=values.length;
            d.setFont(getFont().deriveFont(13f));
            d.setColor(SOFT);
            if (n==0) {
                for(int i=1;i<=4;i++){
                    d.setColor(EDGE);
                    d.drawLine(6,h*i/5,w-6,h*i/5);
                }
                d.setColor(CARD);
                d.fillRoundRect(w/2-100,h/2-16,200,32,10,10);
                d.setColor(SOFT);
                center(d,"Run an inspection to begin",w/2,h/2+5);
            } else if (topology) drawMap(d,w,h,n);
            else drawBars(d,w,h,n);
            d.dispose();
        }
        private void drawBars(Graphics2D d,int w,int h,int n) {
            int base=h-23;
            long peak=Math.max(1,Arrays.stream(values).max().orElse(1));
            double step=(w-10.0)/n;
            for(int j=0;j<=4;j++) {
                d.setColor(EDGE);
                int y=base-(base-22)*j/4;
                d.drawLine(5,y,w-5,y);
            }
            for(int i=0;i<n;i++) {
                int x=(int)(5+(i+.5)*step), width=(int)Math.max(2,Math.min(66,step*.64));
                int y=base-(int)((base-22)*values[i]/peak);
                d.setPaint(new GradientPaint(x,y,distributed?VIOLET:MINT,x,base,distributed?new Color(0x6a52d6):new Color(0x1862c1)));
                d.fillRoundRect(x-width/2,y,width,base-y,6,6);
                d.setColor(SOFT);
                if(i%Math.max(1,(int)Math.ceil(32/step))==0) center(d,(distributed?"R":"T")+(i+1),x,h-5);
                String count=fmt("%,d",values[i]);
                if (d.getFontMetrics().stringWidth(count)<step-3) center(d,count,x,y-5);
            }
        }
        private void drawMap(Graphics2D d,int w,int h,int n) {
            int cy=h/2, left=148, right=w*39/100;
            double step=(h-36.0)/n;
            long max=Math.max(1,Arrays.stream(values).max().orElse(1));
            long sum=Arrays.stream(values).sum();
            d.setColor(SOFT);
            d.drawString(timer.isRunning() && distributed ? "Packets dispatched by rank 0" : "Packets inspected",12,18);
            d.setStroke(new BasicStroke(2));
            for (int i=0;i<n;i++) {
                int y=30+(int)((i+.5)*step);
                d.setColor(new Color(0x43678a));
                d.drawLine(left,cy,right,y);
                if(timer.isRunning() && activeUntil[i]>=frame) {
                    double t=((frame+i*2)%8)/8.0;
                    d.setColor(MINT);
                    d.fillOval((int)(left+t*(right-left))-5,(int)(cy+t*(y-cy))-5,10,10);
                }
                d.setColor(BG);
                d.fillRoundRect(right,y-23,w-right-12,46,12,12);
                d.setColor(TEXT);
                d.drawString((distributed?"Rank ":"Thread ")+(i+1),right+13,y);
                String val=fmt("%,d packets     %.1f%%",values[i],sum==0?0:values[i]*100.0/sum);
                d.drawString(val,w-29-d.getFontMetrics().stringWidth(val),y);
                d.setColor(MINT);
                d.fillRoundRect(right+13,y+10,(int)((w-right-40)*values[i]/max),4,4,4);
            }
            d.setColor(new Color(0x194451));
            d.fillRoundRect(10,cy-36,138,72,16,16);
            d.setColor(MINT);
            center(d,root,79,cy-5);
            d.setColor(TEXT);
            center(d,fmt("%,d packets",sum),79,cy+16);
        }
        private void center(Graphics2D d,String text,int x,int y) {
            d.drawString(text,x-d.getFontMetrics().stringWidth(text)/2,y);
        }
    }
}
