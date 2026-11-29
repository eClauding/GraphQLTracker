package burpsuite.xss;

import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/** Table model for the XSS tab, styled after the Logger tab. */
public final class XssTableModel extends AbstractTableModel {
    private static final int MAX_FINDINGS = 1000;

    private final List<XssFinding> findings = new ArrayList<>();

    @Override
    public synchronized int getRowCount() {
        return findings.size();
    }

    @Override
    public int getColumnCount() {
        return 4;
    }

    @Override
    public String getColumnName(int column) {
        return switch (column) {
            case 0 -> "#";
            case 1 -> "Host";
            case 2 -> "Path";
            case 3 -> "Context";
            default -> "";
        };
    }

    @Override
    public synchronized Object getValueAt(int rowIndex, int columnIndex) {
        XssFinding finding = findings.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> rowIndex + 1;
            case 1 -> finding.host();
            case 2 -> finding.path();
            case 3 -> finding.context() + (finding.vulnerable() ? "  [VULNERABLE]" : "");
            default -> "";
        };
    }

    public synchronized void add(XssFinding finding) {
        findings.add(finding);
        if (findings.size() > MAX_FINDINGS) {
            // The cap keeps the table bounded; this is rare, so a full refresh
            // is fine.
            findings.remove(0);
            SwingUtilities.invokeLater(this::fireTableDataChanged);
            return;
        }
        final int index = findings.size() - 1;
        // Events must fire on the EDT; add() is called from scanner threads.
        SwingUtilities.invokeLater(() -> fireTableRowsInserted(index, index));
    }

    public synchronized XssFinding get(int rowIndex) {
        return findings.get(rowIndex);
    }

    public synchronized void clear() {
        findings.clear();
        SwingUtilities.invokeLater(this::fireTableDataChanged);
    }
}
