package burpsuite;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import burpsuite.eclauding.EClaudingConfig;

import java.awt.Component;

/**
 * An extension-provided request editor tab captioned "Chat" that appears
 * beside the default request editor tabs. Every editor instance keeps one
 * DeepSeek chat session per request: switching requests switches the
 * conversation, and every turn can carry the redacted current request and
 * response.
 */
public final class ChatRequestEditor implements ExtensionProvidedHttpRequestEditor {
    private final EditorChatPanel panel;
    private volatile HttpRequestResponse requestResponse;

    private ChatRequestEditor(EditorChatPanel panel) {
        this.panel = panel;
    }

    /** Provider passed to registerHttpRequestEditorProvider. */
    public static HttpRequestEditorProvider provider(EClaudingConfig config) {
        return new HttpRequestEditorProvider() {
            @Override
            public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext context) {
                return new ChatRequestEditor(new EditorChatPanel(config));
            }
        };
    }

    @Override
    public HttpRequest getRequest() {
        HttpRequestResponse rr = requestResponse;
        return rr == null ? null : rr.request();
    }

    @Override
    public void setRequestResponse(HttpRequestResponse requestResponse) {
        this.requestResponse = requestResponse;
        panel.setCurrent(requestResponse);
    }

    @Override
    public boolean isEnabledFor(HttpRequestResponse requestResponse) {
        // Available for every request, any content type.
        return true;
    }

    @Override
    public String caption() {
        return "Chat";
    }

    @Override
    public Component uiComponent() {
        return panel;
    }

    @Override
    public Selection selectedData() {
        return null;
    }

    @Override
    public boolean isModified() {
        return false;
    }
}
