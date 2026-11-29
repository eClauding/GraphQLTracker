package burpsuite.eclauding;

import burp.api.montoya.MontoyaApi;

import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.util.List;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/** The single eClauding sub-tab inside the GraphQL suite tab. */
public final class EClaudingTab extends JPanel {
    private final MontoyaApi api;
    private final EClaudingEngine engine;
    private final SyncPanel syncPanel;
    private final Consumer<List<OperationRecord>> recordsChanged;
    private final AtomicBoolean refreshQueued = new AtomicBoolean(false);
    private String lastRecordKeys = null;

    public EClaudingTab(MontoyaApi api, EClaudingEngine engine,
                        Consumer<OperationRecord> openChat,
                        Consumer<List<OperationRecord>> recordsChanged) {
        super(new BorderLayout());
        this.api = api;
        this.engine = engine;
        this.recordsChanged = recordsChanged;

        syncPanel = new SyncPanel(api, engine, openChat);
        add(syncPanel, BorderLayout.CENTER);
        api.userInterface().applyThemeToComponent(this);

        engine.setListener(new EClaudingEngine.Listener() {
            @Override public void onChanged() { requestRefresh(); }
            @Override public void onStatus(String text) { }
            @Override public void onError(String message) {
                api.logging().logToError("eClauding: " + message);
            }
        });
        engine.start();
        addComponentListener(new ComponentAdapter() {
            @Override public void componentShown(ComponentEvent e) {
                SwingUtilities.invokeLater(EClaudingTab.this::refresh);
            }
        });
        SwingUtilities.invokeLater(this::refresh);
    }

    private void requestRefresh() {
        if (!refreshQueued.compareAndSet(false, true)) return;
        SwingUtilities.invokeLater(() -> {
            refreshQueued.set(false);
            refresh();
        });
    }

    private void refresh() {
        List<OperationRecord> records = engine.records();
        syncPanel.refresh(records);
        // The chat selector only needs rebuilding when operations are added
        // or removed, not on every streamed chat token.
        TreeSet<String> keys = new TreeSet<>();
        for (OperationRecord record : records) keys.add(record.key());
        if (!keys.toString().equals(lastRecordKeys)) {
            if (recordsChanged != null) recordsChanged.accept(records);
            lastRecordKeys = keys.toString();
        }
    }

    public EClaudingEngine engine() { return engine; }

    public void shutdown() {
        engine.shutdown();
    }
}
