package burpsuite;

import burp.api.montoya.persistence.PersistedObject;
import javax.swing.*;
import javax.swing.border.*;
import java.awt.*;

import static burpsuite.GraphQLTracker.*;

public class Settings extends JPanel {

    private PersistedObject persistence;
    private JRadioButton bodyRadio;
    private JRadioButton urlRadio;
    private JRadioButton jsonRadio;
    private JTextField endpointField;
    private JTextField operationField;
    private JTextField primaryIdField;
    private JTextField secondaryIdField;
    private JTextField queryParamField;
    private JLabel saveStatus;

    // Professional color scheme
    private static final Color BG_COLOR = new Color(248, 249, 250);
    private static final Color PANEL_BG = Color.WHITE;
    private static final Color BORDER_LIGHT = new Color(222, 226, 230);
    private static final Color TEXT_PRIMARY = new Color(33, 37, 41);
    private static final Color TEXT_SECONDARY = new Color(108, 117, 125);
    private static final Color ACCENT_BLUE = new Color(13, 110, 253);
    private static final Color ACCENT_HOVER = new Color(11, 94, 215);
    private static final Color INPUT_BORDER = new Color(206, 212, 218);

    public Settings(PersistedObject persistence) {
        this(persistence, null);
    }

    public Settings(PersistedObject persistence, Component eClaudingSettings) {
        this(persistence, eClaudingSettings, null);
    }

    public Settings(PersistedObject persistence, Component eClaudingSettings, Component xssSettings) {
        this.persistence = persistence;
        setLayout(new BorderLayout());
        setBackground(BG_COLOR);

        JPanel mainContainer = new JPanel(new BorderLayout());
        mainContainer.setBackground(BG_COLOR);
        mainContainer.setBorder(new EmptyBorder(30, 40, 30, 40));

        // One combined Settings tab: GraphQL settings on top, DeepSeek
        // (eClauding) settings underneath, both in the same scroll column.
        JPanel centerPanel = new JPanel();
        centerPanel.setLayout(new BoxLayout(centerPanel, BoxLayout.Y_AXIS));
        centerPanel.setBackground(BG_COLOR);
        centerPanel.setBorder(new EmptyBorder(20, 20, 20, 20));

        Component graphqlCard = createGraphQLSettingsCard();
        // Unbounded max width so the cards stretch to the full window width
        // inside the BoxLayout column.
        graphqlCard.setMaximumSize(new Dimension(Integer.MAX_VALUE, Integer.MAX_VALUE));
        centerPanel.add(graphqlCard);
        centerPanel.add(Box.createVerticalStrut(20));
        if (eClaudingSettings != null) {
            JPanel deepSeekWrapper = new JPanel(new BorderLayout());
            deepSeekWrapper.setOpaque(false);
            deepSeekWrapper.add(eClaudingSettings, BorderLayout.CENTER);
            deepSeekWrapper.setMaximumSize(new Dimension(Integer.MAX_VALUE, Integer.MAX_VALUE));
            deepSeekWrapper.setAlignmentX(Component.LEFT_ALIGNMENT);
            centerPanel.add(deepSeekWrapper);
            centerPanel.add(Box.createVerticalStrut(20));
        }
        if (xssSettings != null) {
            JPanel xssWrapper = new JPanel(new BorderLayout());
            xssWrapper.setOpaque(false);
            xssWrapper.add(xssSettings, BorderLayout.CENTER);
            xssWrapper.setMaximumSize(new Dimension(Integer.MAX_VALUE, Integer.MAX_VALUE));
            xssWrapper.setAlignmentX(Component.LEFT_ALIGNMENT);
            centerPanel.add(xssWrapper);
        }
        centerPanel.add(Box.createVerticalGlue());

        JScrollPane scrollPane = new JScrollPane(centerPanel);
        scrollPane.setBorder(null);
        scrollPane.setBackground(BG_COLOR);
        scrollPane.getViewport().setBackground(BG_COLOR);
        scrollPane.setVerticalScrollBarPolicy(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED);
        scrollPane.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        scrollPane.getVerticalScrollBar().setUnitIncrement(16);

        mainContainer.add(scrollPane, BorderLayout.CENTER);
        mainContainer.add(createFooter(), BorderLayout.SOUTH);

        add(mainContainer);
    }

    private Component createGraphQLSettingsCard() {
        // Same card style as the DeepSeek panel: one card, label-above-input
        // rows, one save button. Rendered directly inside the combined scroll.
        JPanel card = new JPanel(new BorderLayout(0, 15));
        card.setBackground(PANEL_BG);
        card.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(BORDER_LIGHT, 1),
                new EmptyBorder(20, 25, 20, 25)
        ));

        JPanel content = new JPanel(new GridBagLayout());
        content.setOpaque(false);
        GridBagConstraints c = new GridBagConstraints();
        c.fill = GridBagConstraints.HORIZONTAL;
        c.insets = new Insets(0, 0, 10, 0);
        c.gridx = 0;
        c.gridy = 0;
        c.weightx = 1.0;

        endpointField = createTextField(orDefault(persistence.getString(graphQLEndpoint), "graphql"));
        operationField = createTextField(orDefault(persistence.getString(operationNamesParameter), "fb_api_req_friendly_name"));
        primaryIdField = createTextField(orDefault(persistence.getString(docIDParameter), "doc_id"));
        secondaryIdField = createTextField(orDefault(persistence.getString(docIDParameterTwo), "client_doc_id"));
        queryParamField = createTextField(orDefault(persistence.getString(variablesParameter), "variables"));

        content.add(createFieldRow("GraphQL Endpoint", endpointField), c); c.gridy++;
        content.add(createFieldRow("Operation Name Parameter", operationField), c); c.gridy++;
        content.add(createFieldRow("Primary Identifier (doc id)", primaryIdField), c); c.gridy++;
        content.add(createFieldRow("Secondary Identifier (optional)", secondaryIdField), c); c.gridy++;
        content.add(createFieldRow("Query / Variables Parameter", queryParamField), c); c.gridy++;
        content.add(createParameterTypeRow(), c); c.gridy++;

        saveStatus = new JLabel(" ");
        saveStatus.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        saveStatus.setForeground(TEXT_SECONDARY);
        content.add(saveStatus, c); c.gridy++;

        JButton save = createButton("Save settings");
        save.addActionListener(e -> {
            saveAll();
            saveStatus.setText("Settings saved");
            javax.swing.JOptionPane.showMessageDialog(this, "Settings saved", "Settings",
                    javax.swing.JOptionPane.INFORMATION_MESSAGE);
        });

        // Identical structure to the DeepSeek card: field rows, then a status
        // row, then the save button stretching to the card width.
        saveStatus.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        saveStatus.setForeground(TEXT_SECONDARY);

        JPanel statusRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        statusRow.setOpaque(false);
        statusRow.add(saveStatus);

        JPanel bottom = new JPanel(new BorderLayout(0, 10));
        bottom.setOpaque(false);
        bottom.add(statusRow, BorderLayout.NORTH);
        bottom.add(save, BorderLayout.CENTER);

        JPanel wrapper = new JPanel(new BorderLayout(0, 12));
        wrapper.setOpaque(false);
        wrapper.add(content, BorderLayout.NORTH);
        wrapper.add(bottom, BorderLayout.CENTER);

        card.add(wrapper, BorderLayout.CENTER);
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        return card;
    }

    private static String orDefault(String value, String fallback) {
        return value == null || value.isEmpty() ? fallback : value;
    }

    private Component createFieldRow(String label, JTextField field) {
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

    private Component createParameterTypeRow() {
        JPanel row = new JPanel(new BorderLayout(10, 0));
        row.setOpaque(false);

        JLabel label = new JLabel("HTTP Parameter Type");
        label.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        label.setForeground(TEXT_SECONDARY);
        label.setBorder(new EmptyBorder(0, 0, 5, 0));

        JPanel radioPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 30, 0));
        radioPanel.setOpaque(false);

        bodyRadio = new JRadioButton("Body Parameters");
        urlRadio = new JRadioButton("Query Parameters");
        jsonRadio = new JRadioButton("JSON Parameters");

        JRadioButton[] radios = {bodyRadio, urlRadio, jsonRadio};
        for (JRadioButton rb : radios) {
            rb.setFont(new Font("Segoe UI", Font.PLAIN, 13));
            rb.setFocusPainted(false);
            rb.setContentAreaFilled(false);
            radioPanel.add(rb);
        }

        ButtonGroup group = new ButtonGroup();
        group.add(bodyRadio);
        group.add(urlRadio);
        group.add(jsonRadio);

        // Load saved selection (saved on Save settings).
        String savedChoice = persistence.getString(parameterType);
        if (savedChoice != null) {
            switch (savedChoice) {
                case "URL" -> urlRadio.setSelected(true);
                case "JSON" -> jsonRadio.setSelected(true);
                default -> bodyRadio.setSelected(true);
            }
        } else {
            bodyRadio.setSelected(true);
        }

        row.add(label, BorderLayout.NORTH);
        row.add(radioPanel, BorderLayout.CENTER);
        return row;
    }

    private void saveAll() {
        String endpoint = endpointField.getText().trim();
        String operation = operationField.getText().trim();
        String primary = primaryIdField.getText().trim();
        String secondary = secondaryIdField.getText().trim();
        String queryParam = queryParamField.getText().trim();

        if (endpoint.isEmpty() || operation.isEmpty() || primary.isEmpty() || queryParam.isEmpty()) {
            saveStatus.setText("Endpoint, operation name, primary identifier and query parameter are required.");
            return;
        }

        persistence.setString(graphQLEndpoint, endpoint);
        persistence.setString(operationNamesParameter, operation);
        persistence.setString(docIDParameter, primary);
        persistence.setString(docIDParameterTwo, secondary);
        persistence.setString(variablesParameter, queryParam);

        if (bodyRadio.isSelected()) persistence.setString(parameterType, "BODY");
        else if (urlRadio.isSelected()) persistence.setString(parameterType, "URL");
        else if (jsonRadio.isSelected()) persistence.setString(parameterType, "JSON");

        saveStatus.setText("Saved at " + java.time.LocalTime.now().withNano(0));
    }

    private JTextField createTextField(String text) {
        JTextField field = new JTextField(text);
        field.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        field.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(INPUT_BORDER, 1),
                new EmptyBorder(8, 10, 8, 10)
        ));
        field.setBackground(PANEL_BG);
        field.setForeground(TEXT_PRIMARY);
        field.setCaretColor(ACCENT_BLUE);

        // Focus effect
        field.addFocusListener(new java.awt.event.FocusAdapter() {
            public void focusGained(java.awt.event.FocusEvent evt) {
                field.setBorder(BorderFactory.createCompoundBorder(
                        new LineBorder(ACCENT_BLUE, 2),
                        new EmptyBorder(7, 9, 7, 9)
                ));
            }
            public void focusLost(java.awt.event.FocusEvent evt) {
                field.setBorder(BorderFactory.createCompoundBorder(
                        new LineBorder(INPUT_BORDER, 1),
                        new EmptyBorder(8, 10, 8, 10)
                ));
            }
        });

        return field;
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

        // Hover effect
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

    private JPanel createFooter() {
        // Minimal footer: just the separator, no copyright, logos or branding.
        JPanel footer = new JPanel(new BorderLayout());
        footer.setBackground(BG_COLOR);
        footer.setBorder(new EmptyBorder(20, 0, 0, 0));

        JSeparator separator = new JSeparator();
        separator.setForeground(BORDER_LIGHT);
        footer.add(separator, BorderLayout.NORTH);
        return footer;
    }

}
