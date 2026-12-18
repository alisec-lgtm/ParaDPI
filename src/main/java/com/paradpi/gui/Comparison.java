package com.paradpi.gui;

import com.paradpi.bench.Benchmark;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;
import java.nio.file.*;
import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import static com.paradpi.gui.Theme.*;
import static com.paradpi.gui.Workload.fmt;

/** Every row is normalized to the same local sequential median. */
final class Comparison {
    record Measurement(String label,int threads,double ms,double rate,int alerts,boolean correct) {}
    List<Measurement> snapshot(){return List.copyOf(rows);}
    private final List<Measurement> rows=new ArrayList<>();
    private final DefaultTableModel model=new DefaultTableModel(
            new String[]{"Configuration","Threads","Median ms","Packets/s","vs sequential","Efficiency","Alerts","Check"},0) {
        public boolean isCellEditable(int r,int c) {return false;}
    };
    final JPanel page=card(), preview=card();
    final JLabel origin=label("",13,SOFT), note=label("",13,SOFT);
    final JComboBox<String> metric=new JComboBox<>(new String[]{"Speedup","Median time","Throughput"});
    private final Chart scaling=new Chart(true), all=new Chart(false);
    private double baseline;
    private long packets;

    Comparison() {
        preview.add(label("Thread speedup vs sequential",17,TEXT),BorderLayout.NORTH);
        preview.add(scaling);
        preview.add(origin,BorderLayout.SOUTH);
        JTable table=new JTable(model);
        table.setRowHeight(27);
        table.addComponentListener(new java.awt.event.ComponentAdapter(){
            public void componentResized(java.awt.event.ComponentEvent e){
                if(table.getParent()!=null) table.setAutoResizeMode(table.getParent().getWidth()<755?JTable.AUTO_RESIZE_OFF:JTable.AUTO_RESIZE_ALL_COLUMNS);
            }
        });
        table.getColumnModel().getColumn(0).setPreferredWidth(158);
        JPanel caption=new JPanel(new BorderLayout(10,0));
        caption.setOpaque(false);
        caption.add(metric,BorderLayout.WEST);caption.add(note);
        page.add(caption,BorderLayout.NORTH);
        JSplitPane split=new JSplitPane(JSplitPane.VERTICAL_SPLIT,scroll(all),scroll(table));
        split.setBorder(null);
        split.setResizeWeight(.5);
        split.setDividerLocation(238);
        page.add(split);
        page.add(label("Efficiency = speedup / inspecting threads. Each engine checks alerts against its sequential run.",13,SOFT),BorderLayout.SOUTH);
        metric.addActionListener(e->all.repaint());
        loadExample();
    }

    private void loadExample() {
        try {
            List<String> lines=Files.readAllLines(Path.of("results","benchmark-100k.csv"));
            for (String line:lines.subList(1,lines.size())) {
                String[] f=line.split(",");
                rows.add(new Measurement(name(f[0]),Integer.parseInt(f[1]),Double.parseDouble(f[3]),
                        Double.parseDouble(f[6]),Integer.parseInt(f[10]),Boolean.parseBoolean(f[11])));
            }
            show("Example   /   bundled 100K benchmark");
        } catch(Exception ex) {
            rows.clear();
            show("Run a benchmark to compare configurations");
        }
    }

    private String name(String s) {
        return s.replace("sequential","Sequential").replace("threads=","Threads · ").replace("ranks=","Sim · ranks ");
    }

    void local(Benchmark.Report report,String file) {
        rows.clear();
        packets=report.packets;
        for (Benchmark.Row r:report.rows)
            rows.add(new Measurement(name(r.config),r.inspectingThreads,r.medianMs,r.packetsPerSecond,r.alerts,r.identical));
        show(fmt("%s   /   %,d packets   /   %d runs",file,packets,report.runs));
    }

    void mpi(List<String> lines) {
        List<Measurement> extra=new ArrayList<>();
        for (String line:lines) {
            if (line.startsWith("ranks,")) continue;
            String[] f=line.split(",");
            if (Long.parseLong(f[13])!=packets) throw new IllegalArgumentException("MPI packet count differs");
            int alerts=Integer.parseInt(f[11]);
            extra.add(new Measurement("MPI · ranks "+f[0]+" x "+f[2]+"t",Integer.parseInt(f[3]),
                    Double.parseDouble(f[5]),Double.parseDouble(f[8]),alerts,
                    Boolean.parseBoolean(f[12]) && alerts==rows.get(0).alerts));
        }
        if(extra.size()!=3) throw new IllegalArgumentException("Incomplete MPI benchmark");
        rows.addAll(extra);
        show(origin.getText());
    }

    private void show(String description) {
        origin.setText(description);
        note.setText(description);
        model.setRowCount(0);
        baseline=rows.isEmpty()?0:rows.get(0).ms;
        for(Measurement r:rows) {
            double s=r.ms==0?0:baseline/r.ms;
            model.addRow(new Object[]{r.label,r.threads,fmt("%,.2f",r.ms),fmt("%,.0f",r.rate),fmt("%.2f×",s),
                    fmt("%.1f%%",100*s/r.threads),fmt("%,d",r.alerts),r.correct?"Match":"Mismatch"});
        }
        all.setPreferredSize(new Dimension(495,rows.size()*21+6));
        all.revalidate();
        all.repaint();
        scaling.repaint();
    }

    private final class Chart extends JPanel {
        private final boolean small;
        Chart(boolean small) {this.small=small; setOpaque(false);}
        private double value(Measurement r) {
            return switch(small?0:metric.getSelectedIndex()) {
                case 1 -> r.ms;
                case 2 -> r.rate;
                default -> r.ms==0?0:baseline/r.ms;
            };
        }
        protected void paintComponent(Graphics g) {
            Graphics2D d=graphics(g);
            List<Measurement> data=small?rows.stream().filter(r->r.label.startsWith("Threads")).toList():rows;
            double max=Math.max(.01,data.stream().mapToDouble(this::value).max().orElse(1));
            int w=getWidth(),h=getHeight();
            d.setFont(getFont().deriveFont(13f));
            if(small) {
                int bottom=h-22;
                d.setColor(EDGE);
                for(int j=0;j<=4;j++) d.drawLine(24,bottom-(bottom-24)*j/4,w-24,bottom-(bottom-24)*j/4);
                int px=0,py=0;
                for(int i=0;i<data.size();i++) {
                    Measurement r=data.get(i);
                    int x=34+i*(w-68)/Math.max(1,data.size()-1), y=bottom-(int)((bottom-24)*value(r)/max);
                    d.setStroke(new BasicStroke(3));
                    d.setColor(BLUE);
                    if(i>0) {
                        d.setPaint(new GradientPaint(x,22,new Color(65,154,255,85),x,bottom,new Color(65,154,255,3)));
                        d.fillPolygon(new int[]{px,x,x,px},new int[]{py,y,bottom,bottom},4);
                        d.setColor(BLUE);
                        d.drawLine(px,py,x,y);
                    }
                    d.setColor(r.correct?MINT:RED);
                    d.fillOval(x-5,y-5,10,10);
                    d.setColor(CARD); d.fillOval(x-2,y-2,4,4);
                    d.setColor(TEXT);
                    d.drawString(fmt("%.2f×",value(r)),x-16,y-9);
                    d.setColor(SOFT);
                    d.drawString(r.threads+"T",x-8,h-4);
                    px=x; py=y;
                }
            } else {
                int y=18;
                for(Measurement r:data) {
                    d.setColor(TEXT);
                    d.drawString(r.label,9,y);
                    d.setColor(!r.correct?RED:r.label.startsWith("MPI")?new Color(0xbb9afe):
                            r.label.startsWith("Sim")?BLUE:r.label.startsWith("Seq")?SOFT:MINT);
                    d.fillRoundRect(163,y-12,(int)((w-305)*value(r)/max),14,7,7);
                    d.drawString(fmt(new String[]{"%.2f×","%,.2f ms","%,.0f pkt/s"}[metric.getSelectedIndex()],value(r)),w-130,y);
                    y+=21;
                }
            }
            d.dispose();
        }
    }
}
