package com.paradpi.gui;

import com.paradpi.model.Alert;
import java.awt.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.List;
import java.util.function.Supplier;
import javax.swing.*;
import javax.swing.event.*;
import javax.swing.table.AbstractTableModel;
import static com.paradpi.gui.Theme.*;

final class Explorer extends JPanel {
    private static final int PAGE=200;
    private final JTextField query=new JTextField();
    private final JComboBox<String> protocol=new JComboBox<>(new String[]{"Protocol","HTTP","DNS","TLS","TCP","UDP","ARP","IPv6","ICMP","Other"});
    private final JComboBox<String> status=new JComboBox<>(new String[]{"Status","Alert","No match","Reassembled","Duplicate","Empty","Skipped","Malformed","Parsed"});
    final JLabel coverage=label("Select a capture in Configure.",13,SOFT);
    final JLabel page=label("",13,SOFT);
    private final JButton next=new JButton("Next"),back=new JButton("Previous"),open=new JButton("Wireshark");
    private final JTextArea detail=new JTextArea(),bytes=new JTextArea();
    private final JSplitPane lower;
    private final JPanel tools=new JPanel(new BorderLayout(6,6));
    private final JPanel selectors;
    private final JPanel fields=new JPanel(new BorderLayout(8,6));
    private final Model model=new Model();
    final JTable table=new JTable(model);
    private CaptureIndex data;
    private Path prepared;
    private List<Alert> hits;
    private int offset;
    private int[] visible={};
    private int jump=-1;
    private long serial,selection;
    private volatile long filterId;
    private SwingWorker<CaptureIndex,Integer> loader;
    private final Supplier<String> path;
    private final javax.swing.Timer delay=new javax.swing.Timer(220,e->filter());

    Explorer(Supplier<String> path){
        super(new BorderLayout(0,10));this.path=path;
        query.putClientProperty("JTextField.placeholderText","Search flows, names or rule IDs");
        query.putClientProperty("JTextField.showClearButton",true);
        tools.add(fields);
        fields.add(query);
        JButton refresh=new JButton("Reload");
        selectors=row(protocol,status,refresh,open);
        fields.add(selectors,BorderLayout.EAST);
        tools.add(coverage,BorderLayout.SOUTH);
        add(tools,BorderLayout.NORTH);
        JPanel list=card();
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setRowHeight(27);
        table.setIntercellSpacing(new Dimension(9,1));
        int[] widths={66,135,279,83,65,96,204};
        for(int i=0;i<widths.length;i++)table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        list.add(scroll(table));
        JPanel pager=new JPanel(new BorderLayout());pager.setOpaque(false);
        pager.add(page);pager.add(row(back,next),BorderLayout.EAST);
        list.add(pager,BorderLayout.SOUTH);
        lower=new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,section("Frame details",detail),section("Frame bytes   /   Hex + ASCII",bytes));
        lower.setResizeWeight(.46);lower.setDividerLocation(380);
        lower.setDividerSize(10);
        JSplitPane split=new JSplitPane(JSplitPane.VERTICAL_SPLIT,list,lower);
        split.setResizeWeight(.58);split.setDividerLocation(215);split.setDividerSize(10);
        add(split);
        list.setMinimumSize(new Dimension(150,150));lower.setMinimumSize(new Dimension(100,100));
        query.getDocument().addDocumentListener(new DocumentListener(){
            public void insertUpdate(DocumentEvent e){delay.restart();}
            public void removeUpdate(DocumentEvent e){delay.restart();}
            public void changedUpdate(DocumentEvent e){delay.restart();}
        });
        delay.setRepeats(false);
        protocol.addActionListener(e->filter());status.addActionListener(e->filter());
        next.addActionListener(e->{offset+=PAGE;render();});
        back.addActionListener(e->{offset-=PAGE;render();});
        refresh.addActionListener(e->{prepare(null,null);activate();});
        refresh.setToolTipText("Re-read the configured file without linking earlier alerts");
        open.addActionListener(e->wireshark());
        open.setToolTipText("Open the selected frame in Wireshark if installed");
        table.getSelectionModel().addListSelectionListener(e->{if(!e.getValueIsAdjusting())select();});
        render();
    }
    private JPanel section(String name,JTextArea t){
        JPanel p=card();p.add(label(name,15,TEXT),BorderLayout.NORTH);
        t.setEditable(false);t.setFont(new Font(Font.MONOSPACED,Font.PLAIN,12));t.setBackground(CARD);
        if(t==detail)t.setLineWrap(true);
        p.add(scroll(t));p.setMinimumSize(new Dimension(145,90));return p;
    }

    void adapt(boolean compact){
        table.setAutoResizeMode(compact?JTable.AUTO_RESIZE_OFF:JTable.AUTO_RESIZE_ALL_COLUMNS);
        lower.setDividerLocation(compact?230:390);
        fields.remove(selectors);
        fields.add(selectors,compact?BorderLayout.SOUTH:BorderLayout.EAST);
        open.setText("Wireshark");
        coverage.setFont(coverage.getFont().deriveFont(compact?11f:13f));
    }

    void prepare(Path capture,List<Alert> alerts){
        serial++;filterId++;selection++;
        if(loader!=null)loader.cancel(true);
        loader=null;data=null;prepared=capture;hits=alerts;
        visible=new int[0];offset=0;jump=-1;
        clear();render();
        coverage.setText("Open Packet Explorer to index this capture.");
    }
    private void clear(){
        query.setText("");protocol.setSelectedIndex(0);status.setSelectedIndex(0);delay.stop();
    }
    void jump(int index){clear();jump=index;if(data!=null)filter();}
    void activate(){
        if(loader!=null || data!=null)return;
        try{if(prepared==null)prepared=Path.of(path.get().trim());}
        catch(InvalidPathException e){coverage.setText("Invalid capture path");return;}
        if(!Files.isRegularFile(prepared)){prepared=null;coverage.setText("Choose a capture in Configure.");return;}
        Path file=prepared;
        List<Alert> alerts=hits;
        long task=++serial;
        coverage.setText("Reading "+file.getFileName()+"…");
        loader=new SwingWorker<>(){
            protected CaptureIndex doInBackground() throws Exception{return new CaptureIndex(file,alerts,n->publish(n));}
            protected void process(List<Integer> values){
                if(task==serial)coverage.setText(Workload.fmt("Indexing %,d frames…",values.get(values.size()-1)));
            }
            protected void done(){
                if(task!=serial)return;
                loader=null;
                try{
                    data=get();coverage.setText(data.coverage());coverage.setToolTipText(data.coverage());
                    filter();
                }catch(Exception ex){coverage.setText("Could not index capture. "+(ex.getCause()==null?ex:ex.getCause()).getMessage());}
            }
        };
        loader.execute();
    }
    private void filter(){
        CaptureIndex index=data;
        if(index==null)return;
        String text=query.getText().strip().toLowerCase(Locale.ROOT);
        String proto=(String)protocol.getSelectedItem(),state=(String)status.getSelectedItem();
        long request=++filterId;
        new SwingWorker<int[],Void>(){
            protected int[] doInBackground(){
                int[] output=new int[index.rows.size()];int n=0;
                for(var r:index.rows){
                    if(request!=filterId)return new int[0];
                    if(!"Protocol".equals(proto) && !r.proto().equals(proto) &&
                            (r.flow()==null || !r.flow().protocolName().equals(proto)))continue;
                    if(!"Status".equals(state) && !state.equals(r.status()) && !r.info().startsWith(state))continue;
                    if(!text.isEmpty() && !((r.index()+1)+" "+r.route()+" "+r.proto()+" "+r.fields()+" "+r.info()
                            +" "+index.alerts.getOrDefault((long)r.index(),List.of())).toLowerCase(Locale.ROOT).contains(text))continue;
                    output[n++]=r.index();
                }
                return Arrays.copyOf(output,n);
            }
            protected void done(){
                if(request!=filterId)return;
                try{
                    visible=get();offset=jump>=0 && jump<visible.length?jump/PAGE*PAGE:0;
                    render();jump=-1;
                }catch(Exception e){page.setText("Filter failed");}
            }
        }.execute();
    }

    private void render(){
        model.fireTableDataChanged();
        int n=model.getRowCount();
        back.setEnabled(offset>0);next.setEnabled(offset+n<visible.length);
        open.setEnabled(n>0);
        next.setVisible(visible.length>PAGE);back.setVisible(visible.length>PAGE);
        page.setText(data==null?"":Workload.fmt("%,d–%,d of %,d    ·    %s%s",n==0?0:offset+1,offset+n,visible.length,
                data.file.getFileName(),data.inspected?"":"   /   Preview only"));
        if(n>0){
            int target=jump>=offset && jump<offset+n?jump-offset:0;
            table.setRowSelectionInterval(target,target);
            table.scrollRectToVisible(table.getCellRect(target,0,true));
        }else{detail.setText(data==null?"":"No matching frames.");bytes.setText("");}
    }
    private CaptureIndex.Row current(){
        int i=table.getSelectedRow();
        return data!=null && i>=0 && i<model.getRowCount()?data.rows.get(visible[offset+i]):null;
    }
    private void select(){
        long id=++selection;
        var r=current();if(r==null)return;
        CaptureIndex index=data;
        detail.setText(index.details(r));detail.setCaretPosition(0);
        bytes.setText("");
        new SwingWorker<String,Void>(){
            protected String doInBackground()throws Exception{return index.hex(r);}
            protected void done(){
                if(id!=selection)return;
                try{bytes.setText(get());bytes.setCaretPosition(0);}
                catch(Exception e){bytes.setText("Cannot read frame. Reload the capture.");}
            }
        }.execute();
    }
    private void wireshark(){
        var r=current();if(r==null)return;
        try{
            data.verify();
            String base=System.getenv("ProgramFiles");
            Path exe=Path.of(base==null?"/usr/bin":base,base==null?"wireshark":"Wireshark/Wireshark.exe");
            if(!Files.isRegularFile(exe)){
                JFileChooser chooser=new JFileChooser();
                chooser.setDialogTitle("Locate your installed Wireshark executable");
                if(chooser.showOpenDialog(this)!=JFileChooser.APPROVE_OPTION)return;
                exe=chooser.getSelectedFile().toPath();
                if(!exe.getFileName().toString().matches("(?i)wireshark([.]exe)?"))throw new IOException("Select Wireshark.");
            }
            new ProcessBuilder(exe.toString(),"-r",data.file.toAbsolutePath().toString(),"-g",String.valueOf(r.index()+1)).start();
        }catch(IOException e){JOptionPane.showMessageDialog(this,e.getMessage());}
    }
    private final class Model extends AbstractTableModel {
        private final String[] columns={"Frame","Time UTC","Flow","Protocol","Bytes","Status","Summary"};
        public int getRowCount(){return visible==null?0:Math.min(PAGE,visible.length-offset);}
        public int getColumnCount(){return columns.length;}
        public String getColumnName(int i){return columns[i];}
        public Object getValueAt(int row,int col){
            var r=data.rows.get(visible[offset+row]);
            return switch(col){
                case 0->r.index()+1;case 1->r.timestamp().substring(11).replace("Z","");
                case 2->r.route();case 3->r.proto();case 4->r.length();case 5->r.status();default->r.summary();
            };
        }
    }
}
