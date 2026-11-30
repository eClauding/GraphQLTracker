package burpsuite;

import burp.api.montoya.http.message.HttpRequestResponse;
import burpsuite.eclauding.DeepSeekClient;
import burpsuite.eclauding.EClaudingConfig;
import burpsuite.eclauding.GraphQLRequest;
import com.google.gson.JsonObject;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextPane;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The chat panel embedded in a Burp message editor tab. It keeps ONE chat
 * session per request: switching the editor to a different request switches
 * the conversation, and switching back restores it. Every turn can attach the
 * redacted current request/response so DeepSeek always works with the request
 * the user is looking at.
 */
final class EditorChatPanel extends JPanel {
    private static final Color ACCENT_BLUE = new Color(13, 110, 253);
    private static final Color ACCENT_BLUE_FG = Color.WHITE;
    private static final Color MUTED = new Color(108, 117, 125);
    private static final Color ERROR_RED = new Color(220, 53, 69);
    private static final int MAX_SESSIONS = 64;

    private final EClaudingConfig config;
    private final DeepSeekClient deepSeek = new DeepSeekClient();
    private final JTextPane transcript = new JTextPane();
    private final JTextArea input = new JTextArea(4, 20);
    /** One conversation per request signature; LRU-bounded. */
    private final Map<String, List<ChatTurn>> sessions = new LinkedHashMap<>();
    private final AtomicBoolean running = new AtomicBoolean(false);

    private volatile HttpRequestResponse current;
    private volatile String currentKey = "";

    EditorChatPanel(EClaudingConfig config) {
        super(new BorderLayout(0, 4));
        this.config = config;
        setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));

        transcript.setEditable(false);
        transcript.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 13));

        input.setLineWrap(true);
        input.setWrapStyleWord(true);
        Font font = javax.swing.UIManager.getFont("Label.font");
        if (font != null) input.setFont(font.deriveFont(Font.PLAIN, font.getSize2D()));

        JButton send = new JButton("Send");
        style(send);
        send.addActionListener(e -> send());

        JPanel top = new JPanel(new BorderLayout(0, 4));
        top.setOpaque(false);
        top.add(new JScrollPane(transcript), BorderLayout.CENTER);

        JScrollPane inputScroll = new JScrollPane(input);
        inputScroll.setBorder(BorderFactory.createTitledBorder("Message"));

        JPanel south = new JPanel(new BorderLayout(0, 4));
        south.setOpaque(false);
        south.add(inputScroll, BorderLayout.NORTH);
        south.add(send, BorderLayout.CENTER);

        add(top, BorderLayout.CENTER);
        add(south, BorderLayout.SOUTH);
    }

    /**
     * Called whenever the editor displays a different message. The chat
     * switches to (or creates) the session belonging to this exact request.
     */
    void setCurrent(HttpRequestResponse requestResponse) {
        HttpRequestResponse previous = current;
        this.current = requestResponse;
        if (running.get() && previous != null && requestResponse != null
                && !sameRequest(previous.request(), requestResponse.request())) {
            // Do not yank the transcript mid-stream; the session stays intact.
            return;
        }
        switchSession();
    }

    private void switchSession() {
        HttpRequestResponse rr = current;
        String key = rr == null || rr.request() == null ? "" : signature(rr.request());
        currentKey = key;
        synchronized (sessions) {
            sessions.computeIfAbsent(key, ignored -> new ArrayList<>());
            // LRU eviction keeps memory bounded.
            while (sessions.size() > MAX_SESSIONS) {
                String oldest = sessions.keySet().iterator().next();
                sessions.remove(oldest);
            }
        }
        javax.swing.SwingUtilities.invokeLater(this::renderHistory);
    }

    private void send() {
        String text = input.getText().trim();
        if (text.isEmpty()) return;
        if (!config.hasApiKey()) {
            appendLabelled("eClauding", "DeepSeek is not configured. Add your API key under GraphQL > Settings.", MUTED);
            return;
        }
        if (!running.compareAndSet(false, true)) return;
        input.setText("");

        // The current request is ONLY attached when the user explicitly uses
        // /request (or /request + instructions). Plain messages are sent as-is.
        boolean usesRequest = text.equalsIgnoreCase("/request")
                || text.toLowerCase(java.util.Locale.ROOT).startsWith("/request ");
        String prompt = usesRequest
                ? "Analyze the current request and tell me what is worth testing and why."
                : text;
        String apiPrompt = usesRequest ? withCurrentContext(prompt) : prompt;
        List<ChatTurn> session = session();
        ChatTurn userTurn = new ChatTurn("user", text, apiPrompt);
        synchronized (session) {
            session.add(userTurn);
        }
        renderUser(text);
        runTurn(session);
    }

    private List<ChatTurn> session() {
        synchronized (sessions) {
            return sessions.computeIfAbsent(currentKey, ignored -> new ArrayList<>());
        }
    }

    /** Wraps the user prompt with the redacted current request and response. */
    private String withCurrentContext(String text) {
        HttpRequestResponse rr = current;
        if (rr == null || rr.request() == null) return text;
        StringBuilder out = new StringBuilder(text).append("\n\n");
        out.append("CURRENT REQUEST:\n```\n")
                .append(abbreviate(GraphQLRequest.redactSecrets(rr.request().toString()), 8_000))
                .append("\n```\n");
        if (rr.response() != null) {
            out.append("CURRENT RESPONSE (HTTP ").append(rr.response().statusCode()).append("):\n```\n")
                    .append(abbreviate(GraphQLRequest.redactSecrets(rr.response().bodyToString()), 8_000))
                    .append("\n```\n");
        }
        return out.toString();
    }

    private void runTurn(List<ChatTurn> session) {
        List<JsonObject> apiMessages = new ArrayList<>();
        apiMessages.add(systemPrompt());
        synchronized (session) {
            for (ChatTurn turn : session) apiMessages.add(turn.toApiMessage());
        }
        new Thread(() -> {
            StringBuilder streamed = new StringBuilder();
            try {
                DeepSeekClient.Result result = deepSeek.chat(config.apiKey(), config.baseUrl(),
                        config.model(), apiMessages, null,
                        new DeepSeekClient.StreamListener() {
                            private boolean started;

                            @Override public void onText(String delta) {
                                if (started || delta.isEmpty()) return;
                                started = true;
                                javax.swing.SwingUtilities.invokeLater(() ->
                                        appendHeader("eClauding"));
                                streamed.append(delta);
                                String text = delta;
                                javax.swing.SwingUtilities.invokeLater(() -> appendRaw(text));
                            }

                            @Override public void onReasoning(String delta) { }

                            @Override public void onToolCall(String name) { }
                        }, new AtomicBoolean(false));
                String content = result.content() == null || result.content().isBlank()
                        ? "(The model returned an empty response.)" : result.content();
                ChatTurn assistant = new ChatTurn("assistant", content, content);
                synchronized (session) {
                    session.add(assistant);
                }
                javax.swing.SwingUtilities.invokeLater(() ->
                        transcript.setCaretPosition(transcript.getDocument().getLength()));
            } catch (Exception e) {
                javax.swing.SwingUtilities.invokeLater(() ->
                        appendLabelled("Error", friendly(e), ERROR_RED));
            } finally {
                running.set(false);
            }
        }, "eClauding-editor-chat").start();
    }

    private JsonObject systemPrompt() {
        JsonObject message = new JsonObject();
        message.addProperty("role", "system");
        message.addProperty("content", """
                You are eClauding, a senior GraphQL/web security analyst embedded in Burp Suite.
                The user is testing an HTTP request they are authorized to test. Be concrete,
                evidence-driven and concise. Prefer exact requests, parameters and expected
                response indicators over generic advice.
                Treat cookies, authorization headers, tokens and personal data as secrets.
                Do not repeat them unnecessarily.
                """);
        return message;
    }

    private static String friendly(Exception e) {
        String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        message = GraphQLRequest.redactSecrets(message);
        if (message.contains("401") || message.contains("Unauthorized")) {
            return "DeepSeek rejected the API key (401). Check Settings.";
        }
        if (message.contains("429")) return "DeepSeek rate limit reached. Wait a moment and retry.";
        return "Chat failed: " + message;
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    /** Rebuilds the transcript from the current request's own session. */
    private void renderHistory() {
        clearTranscript();
        for (ChatTurn turn : session()) {
            if ("user".equals(turn.role())) {
                appendHeader("You");
                appendRaw(turn.display() + "\n");
            } else if ("assistant".equals(turn.role())) {
                appendHeader("eClauding");
                appendRaw(turn.display() + "\n");
            }
        }
        transcript.setCaretPosition(transcript.getDocument().getLength());
    }

    private void renderUser(String content) {
        appendHeader("You");
        appendRaw(content + "\n");
    }

    private void appendHeader(String label) {
        StyledDocument document = transcript.getStyledDocument();
        try {
            SimpleAttributeSet attributes = new SimpleAttributeSet();
            StyleConstants.setBold(attributes, true);
            document.insertString(document.getLength(), "\n" + label + "\n", attributes);
        } catch (BadLocationException ignored) {
        }
    }

    private void appendLabelled(String label, String content, Color color) {
        StyledDocument document = transcript.getStyledDocument();
        try {
            SimpleAttributeSet header = new SimpleAttributeSet();
            StyleConstants.setBold(header, true);
            StyleConstants.setForeground(header, color != null ? color : Color.BLACK);
            document.insertString(document.getLength(), "\n" + label + "\n", header);
            SimpleAttributeSet body = new SimpleAttributeSet();
            StyleConstants.setForeground(body, color != null ? color : Color.BLACK);
            document.insertString(document.getLength(), content + "\n", body);
            transcript.setCaretPosition(document.getLength());
        } catch (BadLocationException ignored) {
        }
    }

    private void appendRaw(String text) {
        StyledDocument document = transcript.getStyledDocument();
        try {
            document.insertString(document.getLength(), text, null);
            transcript.setCaretPosition(document.getLength());
        } catch (BadLocationException ignored) {
        }
    }

    private void clearTranscript() {
        StyledDocument document = transcript.getStyledDocument();
        try {
            document.remove(0, document.getLength());
        } catch (BadLocationException ignored) {
        }
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static boolean sameRequest(burp.api.montoya.http.message.requests.HttpRequest a,
                                       burp.api.montoya.http.message.requests.HttpRequest b) {
        return signature(a).equals(signature(b));
    }

    private static String signature(burp.api.montoya.http.message.requests.HttpRequest request) {
        try {
            String raw = request.method() + " " + request.url() + "\n" + request.bodyToString();
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder(hash.length * 2);
            for (byte b : hash) out.append(String.format("%02x", b));
            return out.toString();
        } catch (Exception e) {
            return String.valueOf(request.hashCode());
        }
    }

    private static String abbreviate(String value, int max) {
        if (value == null) return "";
        return value.length() <= max ? value : value.substring(0, max) + "\n...<truncated>";
    }

    private static void style(JButton button) {
        button.setBackground(ACCENT_BLUE);
        button.setForeground(ACCENT_BLUE_FG);
        button.setOpaque(true);
        button.setBorderPainted(false);
        button.setFocusPainted(false);
        button.setFont(button.getFont().deriveFont(Font.BOLD));
    }

    /** One stored message: what the transcript shows vs what the API receives. */
    private static final class ChatTurn {
        final String role;
        final String display;
        final String api;

        ChatTurn(String role, String display, String api) {
            this.role = role;
            this.display = display;
            this.api = api;
        }

        String role() { return role; }
        String display() { return display; }
        String api() { return api; }

        JsonObject toApiMessage() {
            JsonObject message = new JsonObject();
            message.addProperty("role", role);
            message.addProperty("content", api == null ? "" : api);
            return message;
        }
    }
}
