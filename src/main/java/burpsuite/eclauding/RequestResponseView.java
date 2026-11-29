package burpsuite.eclauding;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.JTabbedPane;
import javax.swing.JSplitPane;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;

import static burp.api.montoya.ui.editor.EditorOptions.READ_ONLY;

/**
 * The exact Request/Response viewer layout used by the Logger and eClauding
 * tabs: each side has its own single-tab pane and the two panes sit side by
 * side, just like the original GraphQL Tracker Logger.
 */
public final class RequestResponseView extends JSplitPane {
    private final HttpRequestEditor requestViewer;
    private final HttpResponseEditor responseViewer;
    private boolean requestSet;
    private boolean responseSet;
    private boolean dividerSet;

    public RequestResponseView(MontoyaApi api) {
        super(JSplitPane.HORIZONTAL_SPLIT);
        requestViewer = api.userInterface().createHttpRequestEditor(READ_ONLY);
        responseViewer = api.userInterface().createHttpResponseEditor(READ_ONLY);

        JTabbedPane requestTab = new JTabbedPane();
        requestTab.addTab("Request", requestViewer.uiComponent());
        JTabbedPane responseTab = new JTabbedPane();
        responseTab.addTab("Response", responseViewer.uiComponent());

        setLeftComponent(requestTab);
        setRightComponent(responseTab);
        setResizeWeight(0.5);
        setBorder(null);
        // A proportional split cannot be applied until the component has a
        // width; apply it once, then let resizeWeight keep it even.
        addComponentListener(new ComponentAdapter() {
            @Override public void componentShown(ComponentEvent e) { applyEvenSplit(); }
            @Override public void componentResized(ComponentEvent e) { applyEvenSplit(); }
        });
    }

    private void applyEvenSplit() {
        // componentResized can fire during the first one-pixel layout pass;
        // applying the proportional split then would collapse one side.
        if (dividerSet || getWidth() < 100) return;
        setDividerLocation(0.5);
        dividerSet = true;
    }

    public void setRequest(HttpRequest request) {
        requestViewer.setRequest(request);
        requestSet = true;
    }

    public void setResponse(HttpResponse response) {
        responseViewer.setResponse(response);
        responseSet = true;
    }

    /**
     * Montoya's setRequest(null) on an editor that was never populated can
     * leave it in a blank, toolbar-less state, so an editor is only cleared
     * after real content has been shown in it.
     */
    public void clearRequest() {
        if (!requestSet) return;
        try { requestViewer.setRequest(null); } catch (RuntimeException ignored) { }
        requestSet = false;
    }

    public void clearResponse() {
        if (!responseSet) return;
        try { responseViewer.setResponse(null); } catch (RuntimeException ignored) { }
        responseSet = false;
    }
}
