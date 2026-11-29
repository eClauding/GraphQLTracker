package burpsuite.eclauding;

import burp.api.montoya.MontoyaApi;

import javax.swing.BorderFactory;
import javax.swing.DefaultComboBoxModel;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.util.List;

/**
 * Chat transcript for one GraphQL operation. Every operation has its own
 * persistent session and the MCP tool loop is handled by ChatCoordinator.
 */
public final class ChatPanel extends JPanel implements ChatCoordinator.Listener {
    private static final Color ACCENT_BLUE = new Color(13, 110, 253);
    private static final Color ACCENT_BLUE_FG = Color.WHITE;

    private final MontoyaApi api;
    private final EClaudingEngine engine;
    private final ChatCoordinator chat;

    private final DefaultComboBoxModel<OperationRecord> comboModel = new DefaultComboBoxModel<>();
    private final JComboBox<OperationRecord> combo = new JComboBox<>(comboModel);
    private final JTextPane transcript = new JTextPane();
    private final JTextArea live = new JTextArea(4, 20);
    private final JTextArea input = new JTextArea(4, 20);
    private final JLabel status = new JLabel("Ready");
    private final JButton send = new JButton("Send");
    private final JButton stop = new JButton("Stop");
    private final JScrollPane liveScroll = new JScrollPane(live);
    private final JPopupMenu autocompletePopup = new JPopupMenu();
    private final DefaultListModel<String> autocompleteModel = new DefaultListModel<>();
    private final JList<String> autocompleteList = new JList<>(autocompleteModel);

    private OperationRecord currentRecord;
    private ChatSession currentSession;
    private boolean updatingCombo;
    private boolean updatingAutocomplete;

    public ChatPanel(MontoyaApi api, EClaudingEngine engine) {
        super(new BorderLayout(0, 6));
        this.api = api;
        this.engine = engine;
        this.chat = engine.chat();
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        transcript.setEditable(false);
        transcript.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 13));
        transcript.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));

        live.setEditable(false);
        live.setLineWrap(true);
        live.setWrapStyleWord(true);
        live.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        live.setForeground(UIManager.getColor("Label.foreground"));
        liveScroll.setVisible(false);
        liveScroll.setBorder(BorderFactory.createTitledBorder("Live response"));

        input.setLineWrap(true);
        input.setWrapStyleWord(true);
        Font messageFont = UIManager.getFont("Label.font");
        if (messageFont != null) {
            input.setFont(messageFont.deriveFont(Font.PLAIN, messageFont.getSize2D()));
        } else {
            input.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 13));
        }

        add(buildHeader(), BorderLayout.NORTH);
        add(buildCenter(), BorderLayout.CENTER);
        add(buildFooter(), BorderLayout.SOUTH);

        send.addActionListener(e -> sendMessage());
        stop.addActionListener(e -> { if (currentRecord != null) chat.cancel(currentRecord); });
        input.getInputMap().put(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, InputEvent.CTRL_DOWN_MASK), "send");
        input.getActionMap().put("send", new javax.swing.AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) { sendMessage(); }
        });
        setupAutocomplete();
        combo.addActionListener(e -> {
            if (!updatingCombo) select((OperationRecord) combo.getSelectedItem());
        });
        engine.setChatListener(this);
    }

    private JPanel buildHeader() {
        JPanel header = new JPanel(new BorderLayout(8, 2));
        // The selector fills the whole width and shows just the operation
        // name, no HTML so it renders under every Look & Feel.
        combo.setRenderer((list, value, index, selected, focus) -> {
            JLabel label = new JLabel(value == null ? "Operations" : value.operationName(), JLabel.CENTER);
            label.setOpaque(true);
            label.setBackground(selected ? list.getSelectionBackground() : list.getBackground());
            label.setForeground(value == null
                    ? UIManager.getColor("Label.disabledForeground")
                    : (selected ? list.getSelectionForeground() : list.getForeground()));
            label.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
            return label;
        });
        header.add(combo, BorderLayout.CENTER);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        JButton newChat = new JButton("New chat");
        styleActionButton(newChat);
        newChat.addActionListener(e -> newChat());
        styleActionButton(stop);
        actions.add(newChat);
        actions.add(stop);
        header.add(actions, BorderLayout.EAST);

        // Transient activity only: it stays hidden while the chat is idle so
        // the constant "Built-in MCP ..." line is gone.
        status.setBorder(BorderFactory.createEmptyBorder(0, 2, 0, 2));
        status.setVisible(false);
        header.add(status, BorderLayout.SOUTH);
        return header;
    }

    private JSplitPane buildCenter() {
        JScrollPane transcriptScroll = new JScrollPane(transcript);
        JPanel top = new JPanel(new BorderLayout());
        top.add(transcriptScroll, BorderLayout.CENTER);
        top.add(liveScroll, BorderLayout.SOUTH);
        JScrollPane inputScroll = new JScrollPane(input);
        inputScroll.setBorder(BorderFactory.createTitledBorder("Message"));
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, inputScroll);
        split.setResizeWeight(0.78);
        split.setDividerLocation(360);
        return split;
    }

    private JPanel buildFooter() {
        // The Send button spans the entire width of the chat.
        styleActionButton(send);
        JPanel footer = new JPanel(new BorderLayout());
        footer.add(send, BorderLayout.CENTER);
        return footer;
    }

    private static void styleActionButton(JButton button) {
        button.setBackground(ACCENT_BLUE);
        button.setForeground(ACCENT_BLUE_FG);
        button.setOpaque(true);
        // Keep the blue visible across Look & Feels that paint their own
        // button background unless the border/paint flags are adjusted.
        button.setBorderPainted(false);
        button.setFocusPainted(false);
        button.setFont(button.getFont().deriveFont(Font.BOLD));
    }

    public void refreshRecords(List<OperationRecord> records) {
        OperationRecord previous = currentRecord;
        updatingCombo = true;
        try {
            comboModel.removeAllElements();
            for (OperationRecord record : records) comboModel.addElement(record);
            if (previous != null) {
                int index = -1;
                for (int i = 0; i < comboModel.getSize(); i++) {
                    if (comboModel.getElementAt(i).key().equals(previous.key())) { index = i; break; }
                }
                if (index >= 0) combo.setSelectedIndex(index);
                else if (comboModel.getSize() > 0) combo.setSelectedIndex(0);
            } else if (comboModel.getSize() > 0) {
                combo.setSelectedIndex(0);
            }
        } finally {
            updatingCombo = false;
        }
        select((OperationRecord) combo.getSelectedItem());
    }

    public void open(OperationRecord record) {
        if (record == null) return;
        updatingCombo = true;
        try {
            int index = -1;
            for (int i = 0; i < comboModel.getSize(); i++) {
                if (comboModel.getElementAt(i).key().equals(record.key())) { index = i; break; }
            }
            if (index < 0) comboModel.addElement(record);
            else record = comboModel.getElementAt(index);
            combo.setSelectedItem(record);
        } finally {
            updatingCombo = false;
        }
        select(record);
    }

    private void select(OperationRecord record) {
        currentRecord = record;
        if (record == null) {
            currentSession = null;
            status.setVisible(false);
            render();
            return;
        }
        currentSession = chat.sessionFor(record);
        live.setText("");
        liveScroll.setVisible(false);
        render();
        if (currentSession.busy()) showStatus("eClauding is responding...");
        else status.setVisible(false);
    }

    private void showStatus(String text) {
        status.setText(text);
        status.setVisible(true);
    }

    private void sendMessage() {
        if (currentRecord == null) {
            JOptionPane.showMessageDialog(this, "Select a GraphQL operation first.", "eClauding", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (currentSession != null && currentSession.busy()) {
            showStatus("Wait for the current response or press Stop.");
            return;
        }
        String text = input.getText().trim();
        if (text.isEmpty()) return;
        input.setText("");
        chat.sendUserMessage(currentRecord, text);
    }

    private void newChat() {
        if (currentRecord == null) return;
        if (currentSession != null && currentSession.busy()) {
            JOptionPane.showMessageDialog(this, "Stop the current response before starting a new chat.",
                    "eClauding", JOptionPane.WARNING_MESSAGE);
            return;
        }
        int result = JOptionPane.showConfirmDialog(this,
                "Start a new chat for " + currentRecord.operationName() + "? The current transcript is cleared.",
                "eClauding", JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE);
        if (result != JOptionPane.OK_OPTION) return;
        currentSession = chat.newSession(currentRecord);
        render();
        showStatus("New chat started");
    }

    private void render() {
        StyledDocument document = transcript.getStyledDocument();
        try {
            document.remove(0, document.getLength());
        } catch (BadLocationException ignored) {
        }
        if (currentSession == null) {
            // Leave the transcript empty until an operation is chosen.
        } else {
            List<ChatMessage> messages = currentSession.messages();
            if (messages.isEmpty()) {
                appendText("No messages yet. eClauding will start an analysis automatically for new operations, or you can ask now.\n",
                        style(UIManager.getColor("Label.disabledForeground"), false, false));
            } else {
                for (ChatMessage message : messages) appendMessage(message);
            }
        }
        scrollToEnd();
    }

    private void appendMessage(ChatMessage message) {
        boolean autoAnalysis = message.role() == ChatMessage.Role.USER
                && message.content().startsWith("Analyze this GraphQL operation");
        String label = switch (message.role()) {
            case USER -> autoAnalysis ? "Auto analysis" : "You";
            case ASSISTANT -> "eClauding";
            case TOOL -> "Tool";
            case ERROR -> "Error";
            case SYSTEM -> "System";
        };
        SimpleAttributeSet header = switch (message.role()) {
            case USER -> style(UIManager.getColor("Label.foreground"), true, false);
            case ASSISTANT -> style(UIManager.getColor("Label.foreground"), true, false);
            case TOOL -> style(UIManager.getColor("Label.disabledForeground"), true, true);
            case ERROR -> style(UIManager.getColor("Label.errorForeground"), true, false);
            case SYSTEM -> style(UIManager.getColor("Label.disabledForeground"), true, false);
        };
        appendText("\n" + label + "\n", header);
        if (autoAnalysis) {
            // The full analysis prompt stays in the session for the model, but
            // the transcript shows one line so it reads like the user's chat.
            appendText("Automatic operation analysis started.\n",
                    style(UIManager.getColor("Label.disabledForeground"), false, true));
            return;
        }
        SimpleAttributeSet body = switch (message.role()) {
            case TOOL -> style(UIManager.getColor("Label.disabledForeground"), false, true);
            case ERROR -> style(UIManager.getColor("Label.errorForeground"), false, false);
            default -> style(null, false, false);
        };
        // Fenced code blocks (```...```) render in monospace so HTML/payload
        // code stays intact and readable inside the chat.
        String content = message.content();
        String[] parts = content.split("(?s)```(?:[a-zA-Z0-9_+.#-]*)[ \t]*\n?");
        for (int i = 0; i < parts.length; i++) {
            if (parts[i].isEmpty()) continue;
            boolean code = i % 2 == 1;
            String text = parts[i];
            if (code && !text.endsWith("\n")) text += "\n";
            appendText(text, code ? style(null, false, true) : body);
        }
        appendText("\n", body);
    }

    private void appendText(String text, SimpleAttributeSet attributes) {
        try {
            transcript.getStyledDocument().insertString(transcript.getStyledDocument().getLength(), text, attributes);
        } catch (BadLocationException ignored) {
        }
    }

    private void scrollToEnd() {
        transcript.setCaretPosition(transcript.getDocument().getLength());
    }

    private static SimpleAttributeSet style(Color color, boolean bold, boolean monospace) {
        SimpleAttributeSet attributes = new SimpleAttributeSet();
        if (color != null) StyleConstants.setForeground(attributes, color);
        StyleConstants.setBold(attributes, bold);
        StyleConstants.setFontFamily(attributes, monospace ? Font.MONOSPACED : Font.SANS_SERIF);
        return attributes;
    }

    // ------------------------------------------------------------------
    // Slash-command autocomplete (/request, ...)
    // ------------------------------------------------------------------

    private void setupAutocomplete() {
        autocompleteList.setSelectionMode(javax.swing.ListSelectionModel.SINGLE_SELECTION);
        autocompleteList.setFocusable(false);
        autocompleteList.setBackground(UIManager.getColor("PopupMenu.background"));
        autocompleteList.setForeground(UIManager.getColor("PopupMenu.foreground"));
        autocompleteList.setFont(input.getFont());
        autocompleteList.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        autocompletePopup.setFocusable(false);
        autocompletePopup.setBorder(BorderFactory.createLineBorder(
                UIManager.getColor("Component.borderColor") != null
                        ? UIManager.getColor("Component.borderColor")
                        : UIManager.getColor("Separator.foreground")));
        autocompletePopup.add(new JScrollPane(autocompleteList));

        autocompleteList.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mouseClicked(java.awt.event.MouseEvent e) {
                if (e.getClickCount() >= 1) acceptAutocomplete();
            }
        });

        input.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { updateAutocomplete(); }
            @Override public void removeUpdate(DocumentEvent e) { updateAutocomplete(); }
            @Override public void changedUpdate(DocumentEvent e) { updateAutocomplete(); }
        });

        // Key bindings (not KeyListener) so we can override default
        // insert-break/focus-traversal actions while the popup is visible.
        javax.swing.ActionMap am = input.getActionMap();
        javax.swing.InputMap im = input.getInputMap();
        Object defaultEnter = am.get("insert-break");
        am.put("autocomplete-enter", new javax.swing.AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) {
                if (autocompletePopup.isVisible()) { acceptAutocomplete(); return; }
                if (defaultEnter instanceof javax.swing.Action a) a.actionPerformed(e);
            }
        });
        im.put(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0), "autocomplete-enter");

        Object defaultTab = am.get("insert-tab");
        am.put("autocomplete-tab", new javax.swing.AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) {
                if (autocompletePopup.isVisible()) { acceptAutocomplete(); return; }
                if (defaultTab instanceof javax.swing.Action a) {
                    a.actionPerformed(e);
                } else {
                    input.transferFocus();
                }
            }
        });
        im.put(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_TAB, 0), "autocomplete-tab");

        am.put("autocomplete-down", new javax.swing.AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) {
                if (autocompletePopup.isVisible()) moveAutocompleteSelection(1);
                else input.getActionMap().get("caret-down").actionPerformed(e);
            }
        });
        am.put("autocomplete-up", new javax.swing.AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) {
                if (autocompletePopup.isVisible()) moveAutocompleteSelection(-1);
                else input.getActionMap().get("caret-up").actionPerformed(e);
            }
        });
        am.put("autocomplete-escape", new javax.swing.AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) {
                if (autocompletePopup.isVisible()) autocompletePopup.setVisible(false);
            }
        });
        im.put(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_DOWN, 0), "autocomplete-down");
        im.put(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_UP, 0), "autocomplete-up");
        im.put(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "autocomplete-escape");

        input.addFocusListener(new java.awt.event.FocusAdapter() {
            @Override public void focusLost(java.awt.event.FocusEvent e) {
                autocompletePopup.setVisible(false);
            }
        });
    }

    private void updateAutocomplete() {
        if (updatingAutocomplete) return;
        String text = input.getText();
        int caret = input.getCaretPosition();
        String before = text.substring(0, Math.min(caret, text.length()));
        // Only complete a leading slash-token, e.g. "/re" or "  /re".
        String trimmedLeading = before.stripLeading();
        if (!trimmedLeading.startsWith("/") || trimmedLeading.contains(" ") || trimmedLeading.contains("\n")) {
            autocompletePopup.setVisible(false);
            return;
        }
        String prefix = trimmedLeading.toLowerCase();
        List<String> matches = slashCommands().stream()
                .filter(cmd -> cmd.toLowerCase().startsWith(prefix))
                .toList();
        if (matches.isEmpty()) {
            autocompletePopup.setVisible(false);
            return;
        }
        autocompleteModel.clear();
        for (String match : matches) autocompleteModel.addElement(match);
        autocompleteList.setSelectedIndex(0);
        showAutocompletePopup();
    }

    private List<String> slashCommands() {
        // Slash commands exposed in chat. Keep in sync with tool definitions
        // whose names start with "/".
        return List.of("/request", "/history", "/autoHelper", "/goal", "/project");
    }

    private void showAutocompletePopup() {
        try {
            java.awt.Rectangle caretRect = input.modelToView2D(input.getCaretPosition()).getBounds();
            autocompletePopup.setPopupSize(Math.max(220, input.getWidth() - 8), Math.min(140, autocompleteModel.size() * 28 + 8));
            autocompletePopup.show(input, caretRect.x, caretRect.y + caretRect.height);
            input.requestFocusInWindow();
        } catch (Exception ignored) {
            autocompletePopup.setVisible(false);
        }
    }

    private void moveAutocompleteSelection(int delta) {
        int size = autocompleteModel.size();
        if (size == 0) return;
        int index = autocompleteList.getSelectedIndex();
        if (index < 0) index = 0;
        index = (index + delta + size) % size;
        autocompleteList.setSelectedIndex(index);
        autocompleteList.ensureIndexIsVisible(index);
    }

    private void acceptAutocomplete() {
        String selected = autocompleteList.getSelectedValue();
        if (selected == null) {
            autocompletePopup.setVisible(false);
            return;
        }
        updatingAutocomplete = true;
        try {
            String text = input.getText();
            int caret = input.getCaretPosition();
            String before = text.substring(0, Math.min(caret, text.length()));
            String after = text.substring(Math.min(caret, text.length()));
            int tokenStart = before.length();
            while (tokenStart > 0) {
                char c = before.charAt(tokenStart - 1);
                if (Character.isWhitespace(c)) break;
                tokenStart--;
            }
            String replacement = selected + (after.startsWith(" ") ? "" : " ");
            String next = before.substring(0, tokenStart) + replacement + after;
            input.setText(next);
            input.setCaretPosition(tokenStart + replacement.length());
        } finally {
            updatingAutocomplete = false;
        }
        autocompletePopup.setVisible(false);
    }

    @Override
    public void onMessageAdded(ChatSession session, ChatMessage message) {
        SwingUtilities.invokeLater(() -> {
            if (currentSession == null || !currentSession.operationKey().equals(session.operationKey())) return;
            // Re-render from the session so a queued event can never duplicate
            // a message that was already drawn by select()/render().
            render();
            if (session.busy()) showStatus("eClauding is responding...");
            else status.setVisible(false);
        });
    }

    @Override
    public void onStreamStart(ChatSession session) {
        SwingUtilities.invokeLater(() -> {
            if (currentSession == null || !currentSession.operationKey().equals(session.operationKey())) return;
            live.setText("");
            liveScroll.setVisible(true);
            showStatus("Streaming response...");
        });
    }

    @Override
    public void onStreamDelta(ChatSession session, String delta) {
        SwingUtilities.invokeLater(() -> {
            if (currentSession == null || !currentSession.operationKey().equals(session.operationKey())) return;
            int length = live.getDocument().getLength();
            if (length > 24000) {
                live.setText(live.getText().substring(length - 24000));
            }
            live.append(delta);
            live.setCaretPosition(live.getDocument().getLength());
        });
    }

    @Override
    public void onStreamEnd(ChatSession session) {
        SwingUtilities.invokeLater(() -> {
            if (currentSession == null || !currentSession.operationKey().equals(session.operationKey())) return;
            liveScroll.setVisible(false);
            live.setText("");
        });
    }

    @Override
    public void onStatus(ChatSession session, String text) {
        SwingUtilities.invokeLater(() -> {
            // session == null is the MCP reconnect notification; the idle
            // panel no longer shows the constant "Built-in MCP ..." line.
            if (session == null) return;
            if (currentSession != null && currentSession.operationKey().equals(session.operationKey())) {
                showStatus(text);
            }
        });
    }

    @Override
    public void onError(ChatSession session, String error) {
        SwingUtilities.invokeLater(() -> {
            if (session == null || currentSession == null
                    || currentSession.operationKey().equals(session.operationKey())) {
                showStatus(error);
            }
        });
    }
}