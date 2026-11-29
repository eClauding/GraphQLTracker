package burpsuite.eclauding;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

/** Adds "Send to eClauding" to every Burp request context menu. */
public final class EClaudingContextMenu implements ContextMenuItemsProvider {
    private final MontoyaApi api;
    private final EClaudingEngine engine;

    public EClaudingContextMenu(MontoyaApi api, EClaudingEngine engine) {
        this.api = api;
        this.engine = engine;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = new ArrayList<>();
        if (event.selectedRequestResponses() != null) selected.addAll(event.selectedRequestResponses());
        if (event.messageEditorRequestResponse().isPresent()) {
            HttpRequestResponse current = event.messageEditorRequestResponse().get().requestResponse();
            if (current != null) selected.add(current);
        }
        if (selected.isEmpty()) return List.of();

        JMenuItem item = new JMenuItem("Send to eClauding");
        item.addActionListener(action -> {
            int added = 0;
            for (HttpRequestResponse requestResponse : selected) {
                if (requestResponse == null) continue;
                if (engine.sendToEClauding(requestResponse.request(),
                        requestResponse.response(), "Context menu")) added++;
            }
            if (added == 0) {
                JOptionPane.showMessageDialog(null,
                        "This request does not look like GraphQL. eClauding accepts JSON/form/query-string GraphQL requests.",
                        "eClauding", JOptionPane.WARNING_MESSAGE);
            }
        });
        List<Component> items = new ArrayList<>();
        items.add(item);
        return items;
    }
}