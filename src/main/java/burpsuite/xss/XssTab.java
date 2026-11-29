package burpsuite.xss;

import burp.api.montoya.MontoyaApi;
import burpsuite.eclauding.RequestResponseView;
import burpsuite.eclauding.TableViewerSplit;

import javax.swing.BorderFactory;
import javax.swing.JMenuItem;
import javax.swing.JLabel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingConstants;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;

/**
 * The XSS sub-tab: a Logger-style findings table over a Request/Response
 * viewer pair. Findings arrive from XssScanner on scanner threads and are
 * appended through the EDT-safe table model.
 */
public final class XssTab extends JPanel {
    private final MontoyaApi api;
    private final XssScanner scanner;
    private final XssTableModel model = new XssTableModel();
    private final JTable table = new JTable(model);
    private final RequestResponseView viewers;

    public XssTab(MontoyaApi api, XssScanner scanner) {
        super(new BorderLayout());
        this.api = api;
        this.scanner = scanner;
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        table.setRowHeight(30);
        table.setFillsViewportHeight(true);
        table.getTableHeader().setReorderingAllowed(false);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setAutoCreateRowSorter(true);

        DefaultTableCellRenderer centerRenderer = new DefaultTableCellRenderer();
        centerRenderer.setHorizontalAlignment(SwingConstants.CENTER);
        int[] centered = {0, 3};
        for (int column : centered) table.getColumnModel().getColumn(column).setCellRenderer(centerRenderer);

        int[][] widths = {{0, 50, 70}, {1, 180, 280}, {2, 200, 320}, {3, 140, 220}};
        for (int[] w : widths) {
            TableColumn column = table.getColumnModel().getColumn(w[0]);
            column.setMinWidth(w[1]);
            column.setMaxWidth(w[2]);
        }

        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            showSelected();
        });
        table.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) showSelected();
            }
        });

        JPopupMenu popup = new JPopupMenu();
        JMenuItem copyDetail = new JMenuItem("Copy detail");
        copyDetail.addActionListener(e -> copySelectedDetail());
        popup.add(copyDetail);
        table.setComponentPopupMenu(popup);

        // Same split layout as the Logger and eClauding tabs.
        viewers = new RequestResponseView(api);
        add(new TableViewerSplit(new JScrollPane(table), viewers), BorderLayout.CENTER);

        api.userInterface().applyThemeToComponent(this);
    }



    /** Called by the scanner (any thread); the model marshals to the EDT. */
    public void addFinding(XssFinding finding) {
        model.add(finding);
    }

    private void showSelected() {
        int row = table.getSelectedRow();
        if (row < 0) return;
        XssFinding finding = model.get(table.convertRowIndexToModel(row));
        if (finding == null) return;
        try {
            if (finding.request() != null) {
                viewers.setRequest(finding.request());
            }
            if (finding.response() != null) {
                // Show the response with the reflected value highlighted.
                viewers.setResponse(finding.highlightedResponse());
            }
        } catch (RuntimeException ignored) { }
    }

    private void copySelectedDetail() {
        int row = table.getSelectedRow();
        if (row < 0) return;
        XssFinding finding = model.get(table.convertRowIndexToModel(row));
        if (finding == null) return;
        String text = finding.host() + finding.path() + " | " + finding.source()
                + " | " + finding.severity() + " | " + finding.detail();
        java.awt.datatransfer.StringSelection selection =
                new java.awt.datatransfer.StringSelection(text);
        java.awt.Toolkit.getDefaultToolkit().getSystemClipboard().setContents(selection, selection);
    }

    public void shutdown() {
        scanner.shutdown();
    }
}
