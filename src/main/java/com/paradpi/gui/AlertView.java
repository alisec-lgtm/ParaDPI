package com.paradpi.gui;

import com.paradpi.model.Severity;
import java.awt.*;
import java.util.Locale;
import javax.swing.*;
import javax.swing.event.*;
import javax.swing.table.*;
import static com.paradpi.gui.Theme.*;

final class AlertView {
    final JPanel page=card();
    final JTextField search=new JTextField(17);
    final JComboBox<String> severity=new JComboBox<>(new String[]{"All severities","HIGH","MEDIUM","LOW"});
    final JLabel count=label("No results",13,SOFT);
    final TableRowSorter<AlertTableModel> sorter;
    final JTable table;
    private final JPanel header=new JPanel(new BorderLayout(0,6));
    private final JPanel filters=new JPanel(new BorderLayout(6,0));
    private final JButton save;
    private final AlertTableModel model;

    AlertView(AlertTableModel model,JButton save) {
        this.model=model;
        this.save=save;
        table=new JTable(model);
        table.setRowHeight(32);
        table.setIntercellSpacing(new Dimension(7,1));
        sorter=new TableRowSorter<>(model);
        table.setRowSorter(sorter);
        int[] widths={75,196,278,68,88,200};
        for(int i=0;i<widths.length;i++)
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.setDefaultRenderer(Severity.class,new DefaultTableCellRenderer() {
            public Component getTableCellRendererComponent(JTable t,Object v,boolean s,boolean f,int r,int c) {
                super.getTableCellRendererComponent(t,v,s,f,r,c);
                setForeground(v==Severity.HIGH?RED:v==Severity.MEDIUM?new Color(0xffc474):BLUE);
                setFont(t.getFont().deriveFont(Font.BOLD,12f));
                return this;
            }
        });
        search.putClientProperty("JTextField.placeholderText","IP, port, rule or text");
        search.putClientProperty("JTextField.showClearButton",true);
        Timer debounce=new Timer(220,e->filter());
        debounce.setRepeats(false);
        search.getDocument().addDocumentListener(new DocumentListener() {
            public void changedUpdate(DocumentEvent e) {debounce.restart();}
            public void removeUpdate(DocumentEvent e) {debounce.restart();}
            public void insertUpdate(DocumentEvent e) {debounce.restart();}
        });
        severity.addActionListener(e->filter());
        sorter.addRowSorterListener(e->updateCount());
        filters.setOpaque(false);
        header.setOpaque(false);
        header.add(row(label("Alerts",17,TEXT),count),BorderLayout.WEST);
        filters.add(search);
        filters.add(row(severity,save),BorderLayout.EAST);
        adapt(false);
        page.add(header,BorderLayout.NORTH);
        page.add(scroll(table));
    }

    void adapt(boolean compact){
        header.remove(filters);
        save.setText(compact?"CSV":"Export CSV");
        save.setToolTipText("Export all matching alerts in display order");
        search.setColumns(compact?8:19);
        header.add(filters,compact?BorderLayout.SOUTH:BorderLayout.EAST);
        table.setAutoResizeMode(compact?JTable.AUTO_RESIZE_OFF:JTable.AUTO_RESIZE_ALL_COLUMNS);
        header.revalidate();
    }

    void filter() {
        String query=search.getText().strip().toLowerCase(Locale.ROOT);
        int index=severity.getSelectedIndex();
        String level=(String)severity.getSelectedItem();
        sorter.setRowFilter(new RowFilter<>() {
            public boolean include(Entry<? extends AlertTableModel,? extends Integer> e) {
                if (index!=0 && !level.equals(e.getStringValue(4))) return false;
                if (query.isEmpty()) return true;
                for(int col:new int[]{2,3,5,0,1})
                    if(e.getStringValue(col).toLowerCase(Locale.ROOT).contains(query)) return true;
                return false;
            }
        });
        updateCount();
    }

    private void updateCount() {
        count.setText(Workload.fmt("%,d of %,d",table.getRowCount(),model.getRowCount()));
    }
}
