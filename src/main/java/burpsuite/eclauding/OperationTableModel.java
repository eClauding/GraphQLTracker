package burpsuite.eclauding;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

public final class OperationTableModel extends AbstractTableModel {
    private static final String[] COLUMNS = {
            "#", "Operation", "Type", "Host", "Path", "Variables", "Requests", "Status"
    };

    private final List<OperationRecord> rows = new ArrayList<>();

    public void setRecords(List<OperationRecord> records) {
        rows.clear();
        rows.addAll(records);
        fireTableDataChanged();
    }

    public OperationRecord recordAt(int row) {
        return row < 0 || row >= rows.size() ? null : rows.get(row);
    }

    public int indexOf(String key) {
        for (int i = 0; i < rows.size(); i++) {
            if (rows.get(i).key().equals(key)) return i;
        }
        return -1;
    }

    @Override public int getRowCount() { return rows.size(); }
    @Override public int getColumnCount() { return COLUMNS.length; }
    @Override public String getColumnName(int column) { return COLUMNS[column]; }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        OperationRecord record = rows.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> rowIndex + 1;
            case 1 -> record.operationName();
            case 2 -> record.operationType();
            case 3 -> record.host();
            case 4 -> record.path();
            case 5 -> record.variablesLabel();
            case 6 -> record.entryCount() + (record.generatedCount() > 0 ? " (" + record.generatedCount() + " auto)" : "");
            case 7 -> record.status();
            default -> "";
        };
    }

    @Override
    public Class<?> getColumnClass(int columnIndex) {
        return columnIndex == 0 ? Integer.class : String.class;
    }
}