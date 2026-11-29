package burpsuite.eclauding;

import javax.swing.JSplitPane;
import java.awt.Component;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;

/**
 * The table/viewer split used by Logger and eClauding. The divider is set
 * proportionally after the component has a real size so the Request/Response
 * editors keep their native Burp Pretty/Raw/Hex toolbar instead of being
 * squeezed to a few pixels by the table's preferred height.
 */
public final class TableViewerSplit extends JSplitPane {
    private boolean dividerSet;

    public TableViewerSplit(Component table, Component viewers) {
        super(JSplitPane.VERTICAL_SPLIT, table, viewers);
        setResizeWeight(0.5);
        setBorder(null);
        addComponentListener(new ComponentAdapter() {
            @Override public void componentShown(ComponentEvent e) { apply(); }
            @Override public void componentResized(ComponentEvent e) { apply(); }
        });
    }

    @Override
    public void doLayout() {
        super.doLayout();
        if (apply()) super.doLayout();
    }

    private boolean apply() {
        if (dividerSet || getHeight() < 120) return false;
        setDividerLocation(0.5);
        dividerSet = true;
        return true;
    }
}
