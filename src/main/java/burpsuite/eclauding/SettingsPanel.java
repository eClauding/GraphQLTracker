package burpsuite.eclauding;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingWorker;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;

/**
 * Settings and connection diagnostics, styled like the main GraphQL settings
 * tab: light background, white section cards, styled inputs and accent buttons.
 */
public final class SettingsPanel extends JPanel {
    // Professional color scheme (matches burpsuite.Settings).
    private static final Color BG_COLOR = new Color(248, 249, 250);
    private static final Color PANEL_BG = Color.WHITE;
    private static final Color BORDER_LIGHT = new Color(222, 226, 230);
    private static final Color TEXT_PRIMARY = new Color(33, 37, 41);
    private static final Color TEXT_SECONDARY = new Color(108, 117, 125);
    private static final Color ACCENT_BLUE = new Color(13, 110, 253);
    private static final Color ACCENT_HOVER = new Color(11, 94, 215);
    private static final Color INPUT_BORDER = new Color(206, 212, 218);

    private final EClaudingEngine engine;
    private final EClaudingConfig config;

    private final JPasswordField apiKey = new JPasswordField(36);
    private final JTextField baseUrl = new JTextField(32);
    private final JTextField model = new JTextField(24);
    private final JCheckBox autoSync = new JCheckBox("Automatically sync new GraphQL operations");
    private final JCheckBox autoSend = new JCheckBox("Automatically send discovered request candidates");
    private final JCheckBox scopeOnly = new JCheckBox("Only send requests that are in Burp scope");
    private final JSpinner workers = new JSpinner(new SpinnerNumberModel(4, 1, 16, 1));
    private final JSpinner maxCandidates = new JSpinner(new SpinnerNumberModel(12, 1, 50, 1));
    private final JSpinner timeout = new JSpinner(new SpinnerNumberModel(15000, 2000, 120000, 1000));
    private final JLabel saveStatus = new JLabel(" ");

    public SettingsPanel(EClaudingEngine engine, EClaudingConfig config) {
        this(engine, config, false);
    }

    /**
     * @param embedded when true, renders without its own scroll pane so it can
     *                 live inside the GraphQL Settings sub-tab scroll area.
     */
    public SettingsPanel(EClaudingEngine engine, EClaudingConfig config, boolean embedded) {
        super(new BorderLayout());
        this.engine = engine;
        this.config = config;
        setBackground(BG_COLOR);
        setBorder(embedded ? BorderFactory.createEmptyBorder() : BorderFactory.createEmptyBorder(10, 10, 10, 10));
        styleTextField(apiKey);
        styleTextField(baseUrl);
        styleTextField(model);
        styleSpinner(workers);
        styleSpinner(maxCandidates);
        styleSpinner(timeout);

        // Center column with one white card per section, stacked vertically.
        JPanel centerPanel = new JPanel();
        centerPanel.setLayout(new BoxLayout(centerPanel, BoxLayout.Y_AXIS));
        centerPanel.setBackground(BG_COLOR);
        centerPanel.setOpaque(true);

        centerPanel.add(createChatSection());
        centerPanel.add(Box.createVerticalGlue());

        if (embedded) {
            add(centerPanel, BorderLayout.CENTER);
        } else {
            JScrollPane scrollPane = new JScrollPane(centerPanel);
            scrollPane.setBorder(null);
            scrollPane.setBackground(BG_COLOR);
            scrollPane.getViewport().setBackground(BG_COLOR);
            scrollPane.setVerticalScrollBarPolicy(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED);
            scrollPane.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
            scrollPane.getVerticalScrollBar().setUnitIncrement(16);
            add(scrollPane, BorderLayout.CENTER);
        }

        load();
    }

    // ------------------------------------------------------------------
    // Section cards
    // ------------------------------------------------------------------

    private JPanel createChatSection() {
        JPanel section = createSectionPanel("");

        JPanel content = new JPanel(new java.awt.GridBagLayout());
        content.setOpaque(false);
        java.awt.GridBagConstraints c = new java.awt.GridBagConstraints();
        c.fill = java.awt.GridBagConstraints.HORIZONTAL;
        c.insets = new java.awt.Insets(0, 0, 10, 0);
        c.gridx = 0;
        c.gridy = 0;
        c.weightx = 1.0;

        content.add(createApiKeyRow(), c);
        c.gridy++;
        content.add(createFieldRow("Base URL", baseUrl), c);
        c.gridy++;
        content.add(createFieldRow("Model", model), c);
        c.gridy++;
        content.add(createCheckRow(autoSync), c);
        c.gridy++;
        content.add(createCheckRow(autoSend), c);
        c.gridy++;
        content.add(createCheckRow(scopeOnly), c);
        c.gridy++;
        content.add(createFieldRow("Worker threads", workers), c);
        c.gridy++;
        content.add(createFieldRow("Max candidates per operation", maxCandidates), c);
        c.gridy++;
        content.add(createFieldRow("Request timeout (ms)", timeout), c);

        saveStatus.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        saveStatus.setForeground(TEXT_SECONDARY);

        JPanel statusRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        statusRow.setOpaque(false);
        statusRow.add(saveStatus);

        JButton save = createButton("Save settings");
        save.addActionListener(e -> {
            save(true);
            JOptionPane.showMessageDialog(this, "Settings saved", "Settings",
                    JOptionPane.INFORMATION_MESSAGE);
        });

        JPanel bottom = new JPanel(new BorderLayout(0, 10));
        bottom.setOpaque(false);
        bottom.add(statusRow, BorderLayout.NORTH);
        bottom.add(save, BorderLayout.CENTER);

        JPanel wrapper = new JPanel(new BorderLayout(0, 12));
        wrapper.setOpaque(false);
        wrapper.add(content, BorderLayout.NORTH);
        wrapper.add(bottom, BorderLayout.CENTER);

        section.add(wrapper, BorderLayout.CENTER);
        return section;
    }

    // ------------------------------------------------------------------
    // Shared styled building blocks (same look as burpsuite.Settings)
    // ------------------------------------------------------------------

    private Component sectionGap() {
        return Box.createVerticalStrut(20);
    }

    /** API key input with the test button directly beside it. */
    private Component createApiKeyRow() {
        JPanel row = new JPanel(new BorderLayout(10, 0));
        row.setOpaque(false);

        JLabel label = new JLabel("API key");
        label.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        label.setForeground(TEXT_SECONDARY);
        label.setBorder(new EmptyBorder(0, 0, 5, 0));

        JButton test = createButton("Test API key");
        test.addActionListener(e -> testKey());

        row.add(label, BorderLayout.NORTH);
        row.add(apiKey, BorderLayout.CENTER);
        row.add(test, BorderLayout.EAST);
        return row;
    }

    private Component createFieldRow(String label, Component field) {
        JPanel row = new JPanel(new BorderLayout(10, 0));
        row.setOpaque(false);

        JLabel labelLabel = new JLabel(label);
        labelLabel.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        labelLabel.setForeground(TEXT_SECONDARY);
        labelLabel.setBorder(new EmptyBorder(0, 0, 5, 0));

        row.add(labelLabel, BorderLayout.NORTH);
        row.add(field, BorderLayout.CENTER);
        return row;
    }

    private Component createCheckRow(JCheckBox checkbox) {
        checkbox.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        checkbox.setBackground(PANEL_BG);
        checkbox.setFocusPainted(false);
        return checkbox;
    }

    private JPanel createSectionPanel(String title) {
        JPanel panel = new JPanel(new BorderLayout(0, 15));
        panel.setBackground(PANEL_BG);
        panel.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(BORDER_LIGHT, 1),
                new EmptyBorder(20, 25, 20, 25)
        ));
        panel.setAlignmentX(Component.LEFT_ALIGNMENT);
        // Unbounded max width so cards stretch to the full width of the
        // enclosing BoxLayout column.
        panel.setMaximumSize(new Dimension(Integer.MAX_VALUE, Integer.MAX_VALUE));

        if (title != null && !title.isBlank()) {
            JLabel titleLabel = new JLabel(title);
            titleLabel.setFont(new Font("Segoe UI", Font.BOLD, 15));
            titleLabel.setForeground(TEXT_PRIMARY);
            panel.add(titleLabel, BorderLayout.NORTH);
        }
        return panel;
    }

    private void styleTextField(JTextField field) {
        field.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        field.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(INPUT_BORDER, 1),
                new EmptyBorder(8, 10, 8, 10)
        ));
        field.setBackground(PANEL_BG);
        field.setForeground(TEXT_PRIMARY);
        field.setCaretColor(ACCENT_BLUE);

        field.addFocusListener(new FocusAdapter() {
            public void focusGained(FocusEvent evt) {
                field.setBorder(BorderFactory.createCompoundBorder(
                        new LineBorder(ACCENT_BLUE, 2),
                        new EmptyBorder(7, 9, 7, 9)
                ));
            }
            public void focusLost(FocusEvent evt) {
                field.setBorder(BorderFactory.createCompoundBorder(
                        new LineBorder(INPUT_BORDER, 1),
                        new EmptyBorder(8, 10, 8, 10)
                ));
            }
        });
    }

    private void styleSpinner(JSpinner spinner) {
        spinner.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        spinner.setBackground(PANEL_BG);
        javax.swing.JComponent editor = spinner.getEditor();
        if (editor != null) editor.setBackground(PANEL_BG);
    }

    private JButton createButton(String text) {
        JButton button = new JButton(text);
        button.setFont(new Font("Segoe UI", Font.BOLD, 12));
        button.setBackground(ACCENT_BLUE);
        button.setForeground(Color.WHITE);
        button.setFocusPainted(false);
        button.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(ACCENT_BLUE, 1),
                new EmptyBorder(8, 20, 8, 20)
        ));
        button.setCursor(new Cursor(Cursor.HAND_CURSOR));

        button.addMouseListener(new java.awt.event.MouseAdapter() {
            public void mouseEntered(java.awt.event.MouseEvent evt) {
                button.setBackground(ACCENT_HOVER);
                button.setBorder(BorderFactory.createCompoundBorder(
                        new LineBorder(ACCENT_HOVER, 1),
                        new EmptyBorder(8, 20, 8, 20)
                ));
            }
            public void mouseExited(java.awt.event.MouseEvent evt) {
                button.setBackground(ACCENT_BLUE);
                button.setBorder(BorderFactory.createCompoundBorder(
                        new LineBorder(ACCENT_BLUE, 1),
                        new EmptyBorder(8, 20, 8, 20)
                ));
            }
        });
        return button;
    }

    // ------------------------------------------------------------------
    // Behavior (unchanged)
    // ------------------------------------------------------------------

    private void load() {
        apiKey.setText(config.apiKey());
        baseUrl.setText(config.baseUrl());
        model.setText(config.model());
        autoSync.setSelected(config.autoSync());
        autoSend.setSelected(config.autoSend());
        scopeOnly.setSelected(config.scopeOnly());
        workers.setValue(config.workers());
        maxCandidates.setValue(config.maxCandidates());
        timeout.setValue(config.requestTimeoutMs());
    }

    private void save(boolean notify) {
        config.setApiKey(new String(apiKey.getPassword()));
        config.setBaseUrl(baseUrl.getText());
        config.setModel(model.getText());
        config.setAutoSync(autoSync.isSelected());
        config.setAutoSend(autoSend.isSelected());
        config.setScopeOnly(scopeOnly.isSelected());
        config.setWorkers((Integer) workers.getValue());
        config.setMaxCandidates((Integer) maxCandidates.getValue());
        config.setRequestTimeoutMs((Integer) timeout.getValue());
        config.save();
        if (notify) saveStatus.setText("Saved at " + java.time.LocalTime.now().withNano(0));
    }

    private void testKey() {
        save(false);
        if (!config.hasApiKey()) {
            JOptionPane.showMessageDialog(this, "Enter a DeepSeek API key first.", "eClauding", JOptionPane.WARNING_MESSAGE);
            return;
        }
        saveStatus.setText("Testing DeepSeek...");
        new SwingWorker<Boolean, Void>() {
            private String error;
            @Override protected Boolean doInBackground() {
                try {
                    new DeepSeekClient().verify(config.apiKey(), config.baseUrl());
                    return true;
                } catch (Exception e) {
                    String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                    error = GraphQLRequest.redactSecrets(message);
                    return false;
                }
            }
            @Override protected void done() {
                try {
                    if (get()) {
                        saveStatus.setText("DeepSeek key is valid");
                    } else {
                        saveStatus.setText("DeepSeek test failed");
                        JOptionPane.showMessageDialog(SettingsPanel.this, error,
                                "DeepSeek test failed", JOptionPane.ERROR_MESSAGE);
                    }
                } catch (Exception e) {
                    saveStatus.setText("DeepSeek test failed");
                }
            }
        }.execute();
    }

    public void shutdown() {
        // No periodic refresh is running anymore.
    }
}
