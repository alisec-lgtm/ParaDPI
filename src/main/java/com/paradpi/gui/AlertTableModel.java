package com.paradpi.gui;

import com.paradpi.model.Alert;
import com.paradpi.model.Severity;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/**
 * Supplies the alert list to the JTable. getColumnClass returns real types (Long,
 * Integer, Severity) so that clicking a column header sorts numbers as numbers and
 * severities as LOW &lt; MEDIUM &lt; HIGH, not alphabetically.
 */
final class AlertTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {"Packet #", "Time (UTC)", "Flow", "Rule ID", "Severity", "Description"};
    private static final Class<?>[] TYPES = {Long.class, String.class, String.class, Integer.class, Severity.class, String.class};

    private List<Alert> alerts = new ArrayList<>();

    /** Replaces the shown alerts. Must be called on the Swing event thread. */
    void setAlerts(List<Alert> newAlerts) {
        this.alerts = new ArrayList<>(newAlerts);
        fireTableDataChanged();
    }

    List<Alert> getAlerts() {
        return alerts;
    }

    @Override
    public int getRowCount() {
        return alerts.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Class<?> getColumnClass(int column) {
        return TYPES[column];
    }

    @Override
    public Object getValueAt(int row, int column) {
        Alert a = alerts.get(row);
        switch (column) {
            case 0: return a.getPacketIndex();
            case 1: return a.formattedTime();
            case 2: return a.getFlow().toString();
            case 3: return a.getRule().getId();
            case 4: return a.getRule().getSeverity();
            default: return a.getRule().getDescription();
        }
    }
}
