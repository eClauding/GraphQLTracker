package burpsuite.eclauding;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import javax.swing.JMenuItem;
import javax.swing.KeyStroke;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSeparator;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.table.TableModel;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.Consumer;

/** Logger-style table + request/response split for eClauding operations. */
public final class SyncPanel extends JPanel {
    private final MontoyaApi api;
    private final EClaudingEngine engine;
    private final Consumer<OperationRecord> openChat;
    private final OperationTableModel model = new OperationTableModel();
    private final JTable table = new JTable(model) {
        @Override
        public void changeSelection(int rowIndex, int columnIndex, boolean toggle, boolean extend) {
            super.changeSelection(rowIndex, columnIndex, toggle, extend);
            showSelected();
        }
    };
    private final RequestResponseView viewers;

    public SyncPanel(MontoyaApi api, EClaudingEngine engine, Consumer<OperationRecord> openChat) {
        super(new BorderLayout());
        this.api = api;
        this.engine = engine;
        this.openChat = openChat;
        viewers = new RequestResponseView(api);

        configureTable();
        bindShortcuts();
        add(buildSplit(), BorderLayout.CENTER);

        addComponentListener(new ComponentAdapter() {
            @Override public void componentShown(ComponentEvent e) {
                SwingUtilities.invokeLater(SyncPanel.this::showSelected);
            }
        });
    }

    private void configureTable() {
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setFillsViewportHeight(true);
        table.setRowHeight(30);
        table.setAutoCreateRowSorter(true);
        table.getTableHeader().setReorderingAllowed(false);
        TableRowSorter<TableModel> sorter = new TableRowSorter<>(table.getModel());
        sorter.setComparator(0, Comparator.comparingInt(value -> (Integer) value));
        table.setRowSorter(sorter);
        sorter.toggleSortOrder(0);

        DefaultTableCellRenderer centerRenderer = new DefaultTableCellRenderer();
        centerRenderer.setHorizontalAlignment(SwingConstants.CENTER);
        table.getColumnModel().getColumn(0).setCellRenderer(centerRenderer);

        table.getColumnModel().getColumn(0).setPreferredWidth(38);
        table.getColumnModel().getColumn(1).setPreferredWidth(180);
        table.getColumnModel().getColumn(2).setPreferredWidth(80);
        table.getColumnModel().getColumn(3).setPreferredWidth(180);
        table.getColumnModel().getColumn(4).setPreferredWidth(220);
        table.getColumnModel().getColumn(5).setPreferredWidth(180);
        table.getColumnModel().getColumn(6).setPreferredWidth(100);
        table.getColumnModel().getColumn(7).setPreferredWidth(280);

        // Same cap as the Logger "#" column so it does not absorb extra width.
        TableColumn idColumn = table.getColumnModel().getColumn(0);
        idColumn.setMinWidth(50);
        idColumn.setMaxWidth(100);

        JPopupMenu menu = buildContextMenu();
        table.setComponentPopupMenu(menu);

        table.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { selectRowAt(e); }
            @Override public void mouseReleased(MouseEvent e) { selectRowAt(e); }
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 1 && selectedRecord() != null) showSelected();
                if (e.getClickCount() == 2 && selectedRecord() != null) {
                    OperationRecord record = selectedRecord();
                    if (!engine.chat().sessionFor(record).busy()) {
                        engine.chat().analyze(record, false);
                    }
                    openChat.accept(record);
                }
            }
        });
    }

    private void selectRowAt(MouseEvent e) {
        if (!e.isPopupTrigger() && !SwingUtilities.isRightMouseButton(e)) return;
        int row = table.rowAtPoint(e.getPoint());
        if (row >= 0 && !table.isRowSelected(row)) {
            table.setRowSelectionInterval(row, row);
        }
    }

    private JPopupMenu buildContextMenu() {
        // Mirrors the GraphQL (Logger) tab menu: same actions and the same
        // keyboard shortcuts (Ctrl+R / Ctrl+I / Ctrl+O / Ctrl+E).
        JPopupMenu menu = new JPopupMenu();

        JMenuItem openChatItem = item("Open in Chat", KeyEvent.VK_E, InputEvent.CTRL_DOWN_MASK);
        openChatItem.addActionListener(e -> {
            OperationRecord record = selectedRecord();
            if (record != null) openChat.accept(record);
        });

        JMenuItem analyzeItem = item("Analyze in chat", KeyEvent.VK_E,
                InputEvent.CTRL_DOWN_MASK | InputEvent.SHIFT_DOWN_MASK);
        analyzeItem.addActionListener(e -> {
            OperationRecord record = selectedRecord();
            if (record == null) return;
            if (engine.chat().sessionFor(record).busy()) {
                JOptionPane.showMessageDialog(this, "Wait for the current response or press Stop in Chat.",
                        "eClauding", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            engine.chat().analyze(record, true);
            openChat.accept(record);
        });

        JMenuItem selectAll = item("Select all", KeyEvent.VK_A, InputEvent.CTRL_DOWN_MASK);
        selectAll.addActionListener(e -> table.selectAll());

        JMenuItem repeater = item("Send to Repeater", KeyEvent.VK_R, InputEvent.CTRL_DOWN_MASK);
        repeater.addActionListener(e -> sendSelectedToRepeater());

        JMenuItem intruder = item("Send to Intruder", KeyEvent.VK_I, InputEvent.CTRL_DOWN_MASK);
        intruder.addActionListener(e -> sendToIntruder());

        JMenuItem organizer = item("Send to Organizer", KeyEvent.VK_O, InputEvent.CTRL_DOWN_MASK);
        organizer.addActionListener(e -> sendToOrganizer());

        JMenuItem copy = item("Copy request", 0, 0);
        copy.addActionListener(e -> copyRequest());

        JMenuItem delete = item("Delete", 0, 0);
        delete.addActionListener(e -> deleteSelected());

        menu.add(openChatItem);
        menu.add(analyzeItem);
        menu.add(new JSeparator());
        menu.add(selectAll);
        menu.add(repeater);
        menu.add(intruder);
        menu.add(organizer);
        menu.add(new JSeparator());
        menu.add(copy);
        menu.add(new JSeparator());
        menu.add(delete);

        menu.addPopupMenuListener(new javax.swing.event.PopupMenuListener() {
            @Override public void popupMenuWillBecomeVisible(javax.swing.event.PopupMenuEvent e) {
                boolean hasSelection = selectedRecord() != null;
                boolean hasAnyRow = table.getRowCount() > 0 && table.getSelectedRowCount() > 0;
                openChatItem.setEnabled(hasSelection);
                analyzeItem.setEnabled(hasSelection);
                selectAll.setEnabled(hasAnyRow);
                repeater.setEnabled(table.getSelectedRowCount() > 0);
                intruder.setEnabled(hasSelection);
                organizer.setEnabled(hasSelection);
                copy.setEnabled(hasSelection);
                delete.setEnabled(hasSelection);
            }
            @Override public void popupMenuWillBecomeInvisible(javax.swing.event.PopupMenuEvent e) { }
            @Override public void popupMenuCanceled(javax.swing.event.PopupMenuEvent e) { }
        });

        return menu;
    }

    private static JMenuItem item(String text, int keyCode, int modifiers) {
        JMenuItem item = new JMenuItem(text);
        if (keyCode != 0) {
            item.setAccelerator(javax.swing.KeyStroke.getKeyStroke(keyCode, modifiers));
        }
        return item;
    }

    private void bindShortcuts() {
        // Table-level bindings so the shortcuts work without opening the menu,
        // exactly like the GraphQL tab.
        bind(KeyEvent.VK_E, InputEvent.CTRL_DOWN_MASK, openChatAction());
        bind(KeyEvent.VK_E, InputEvent.CTRL_DOWN_MASK | InputEvent.SHIFT_DOWN_MASK, analyzeAction());
        bind(KeyEvent.VK_R, InputEvent.CTRL_DOWN_MASK, this::sendSelectedToRepeater);
        bind(KeyEvent.VK_A, InputEvent.CTRL_DOWN_MASK, () -> table.selectAll());
        bind(KeyEvent.VK_I, InputEvent.CTRL_DOWN_MASK, this::sendToIntruder);
        bind(KeyEvent.VK_O, InputEvent.CTRL_DOWN_MASK, this::sendToOrganizer);
    }

    private void bind(int keyCode, int modifiers, Runnable action) {
        javax.swing.KeyStroke stroke = javax.swing.KeyStroke.getKeyStroke(keyCode, modifiers);
        table.getInputMap(javax.swing.JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(stroke, "xss-like-" + keyCode + "-" + modifiers);
        table.getActionMap().put("xss-like-" + keyCode + "-" + modifiers,
                new javax.swing.AbstractAction() {
                    @Override public void actionPerformed(java.awt.event.ActionEvent e) { action.run(); }
                });
    }

    private Runnable openChatAction() {
        return () -> {
            OperationRecord record = selectedRecord();
            if (record != null) openChat.accept(record);
        };
    }

    private Runnable analyzeAction() {
        return () -> {
            OperationRecord record = selectedRecord();
            if (record == null) return;
            if (engine.chat().sessionFor(record).busy()) {
                JOptionPane.showMessageDialog(this, "Wait for the current response or press Stop in Chat.",
                        "eClauding", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            engine.chat().analyze(record, true);
            openChat.accept(record);
        };
    }

    private JSplitPane buildSplit() {
        JScrollPane tableScroll = new JScrollPane(table);
        return new TableViewerSplit(tableScroll, viewers);
    }

    public void refresh(List<OperationRecord> records) {
        OperationRecord selected = selectedRecord();
        String key = selected == null ? null : selected.key();
        model.setRecords(records);
        int row = key == null ? -1 : model.indexOf(key);
        if (row < 0 && model.getRowCount() > 0) row = 0;
        if (row >= 0) table.setRowSelectionInterval(table.convertRowIndexToView(row), table.convertRowIndexToView(row));
        showSelected();
    }

    public OperationRecord selectedRecord() {
        int row = table.getSelectedRow();
        if (row < 0) return null;
        return model.recordAt(table.convertRowIndexToModel(row));
    }

    private void showSelected() {
        OperationRecord record = selectedRecord();
        if (record == null) {
            clearViewers();
            return;
        }
        OperationEntry entry = displayEntry(record);
        HttpRequest request = requestFor(record, entry);
        HttpRequest displayRequest = engine.displayRequest(request);
        if (displayRequest == null) viewers.clearRequest(); else viewers.setRequest(displayRequest);
        HttpResponse response = entry == null ? null : entry.response();
        if (response == null) viewers.clearResponse(); else viewers.setResponse(response);
    }

    /**
     * Shows the latest captured traffic for the operation, matching the Logger
     * tab's request/response. Auto-generated entries are used only when the
     * operation has no captured traffic to display.
     */
    private static OperationEntry displayEntry(OperationRecord record) {
        if (record == null) return null;
        OperationEntry captured = null;
        for (OperationEntry entry : record.entries()) {
            if (!entry.generated()) captured = entry;
        }
        return captured != null ? captured : record.lastEntry();
    }

    private static HttpRequest requestFor(OperationRecord record) {
        return requestFor(record, displayEntry(record));
    }

    private static HttpRequest requestFor(OperationRecord record, OperationEntry entry) {
        if (record == null) return null;
        HttpRequest request = entry == null ? null : entry.request();
        if (request == null && record.base() != null) request = record.base().request();
        return request;
    }

    private void clearViewers() {
        viewers.clearRequest();
        viewers.clearResponse();
    }

    private HttpRequest displayRequest() {
        return displayRequestFor(selectedRecord());
    }

    private HttpRequest displayRequestFor(OperationRecord record) {
        if (record == null) return null;
        HttpRequest request = requestFor(record);
        return request == null ? null : engine.displayRequest(request);
    }

    private List<OperationRecord> selectedRecords() {
        int[] rows = table.getSelectedRows();
        List<OperationRecord> out = new ArrayList<>(rows.length);
        for (int row : rows) {
            OperationRecord record = model.recordAt(table.convertRowIndexToModel(row));
            if (record != null) out.add(record);
        }
        return out;
    }

    /** Sends every selected operation to Repeater, like the GraphQL tab. */
    private void sendSelectedToRepeater() {
        List<OperationRecord> selected = selectedRecords();
        for (OperationRecord record : selected) {
            HttpRequest request = displayRequestFor(record);
            if (request == null) continue;
            api.repeater().sendToRepeater(request, "eClauding: " + record.operationName());
        }
    }

    private void sendToIntruder() {
        HttpRequest request = displayRequest();
        if (request == null) return;
        api.intruder().sendToIntruder(request);
    }

    private void sendToOrganizer() {
        HttpRequest request = displayRequest();
        if (request == null) return;
        OperationRecord record = selectedRecord();
        OperationEntry entry = displayEntry(record);
        HttpResponse response = entry == null ? null : entry.response();
        api.organizer().sendToOrganizer(
                burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(request, response));
    }

    private void copyRequest() {
        OperationRecord record = selectedRecord();
        if (record == null) return;
        HttpRequest request = requestFor(record);
        if (request == null) return;
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(request.toString()), null);
    }

    private void deleteSelected() {
        OperationRecord record = selectedRecord();
        if (record == null) return;
        int result = JOptionPane.showConfirmDialog(this,
                "Remove " + record.operationName() + " and its " + record.entryCount() + " entries?",
                "eClauding", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        if (result == JOptionPane.OK_OPTION) {
            engine.delete(record);
            SwingUtilities.invokeLater(() -> refresh(engine.records()));
        }
    }
}
