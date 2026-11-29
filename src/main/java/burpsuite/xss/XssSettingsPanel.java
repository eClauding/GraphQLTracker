package burpsuite.xss;

import burp.api.montoya.persistence.PersistedObject;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;

/**
 * The XSS card of the combined Settings tab. Same card style as the GraphQL
 * and DeepSeek cards: white card, label-above-input rows, one save button.
 * Values live in the extension's project data and are re-read by XssScanner
 * on every response, so saving applies immediately.
 */
public final class XssSettingsPanel extends JPanel {
    private static final Color BG_COLOR = new Color(248, 249, 250);
    private static final Color PANEL_BG = Color.WHITE;
    private static final Color BORDER_LIGHT = new Color(226, 229, 233);
    private static final Color INPUT_BORDER = new Color(203, 208, 214);
    private static final Color TEXT_PRIMARY = new Color(23, 28, 38);
    private static final Color TEXT_SECONDARY = new Color(89, 97, 108);
    private static final Color ACCENT_BLUE = new Color(13, 110, 253);
    private static final Color ACCENT_HOVER = new Color(10, 96, 220);

    private final PersistedObject persistence;

    private final JCheckBox enabled = new JCheckBox("Scan all HTTP traffic");
    private final JCheckBox scopeOnly = new JCheckBox("Scope only");
    private final JCheckBox checkContext = new JCheckBox("Check reflection context");
    private final JCheckBox aggressive = new JCheckBox("Aggressive mode (sends probe requests)");
    private final JTextField contentTypes = new JTextField();

    public XssSettingsPanel(PersistedObject persistence) {
        this.persistence = persistence;
        setLayout(new BorderLayout());
        setBackground(BG_COLOR);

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

        content.add(checkRow(null, enabled), c); c.gridy++;
        content.add(checkRow(null, scopeOnly), c); c.gridy++;
        content.add(checkRow(null, checkContext), c); c.gridy++;
        content.add(checkRow(null, aggressive), c); c.gridy++;

        JLabel typesLabel = new JLabel("Allowed Content-Types (comma separated, empty = all)");
        typesLabel.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        typesLabel.setForeground(TEXT_SECONDARY);
        typesLabel.setBorder(new EmptyBorder(0, 0, 5, 0));
        content.add(typesLabel, c); c.gridy++;

        String saved = persistence.getString("xss.contentTypes");
        // Default to the content types a browser can actually execute script
        // in; anything else rarely leads to XSS.
        contentTypes.setText(saved == null
                ? "text/html, application/xhtml+xml, image/svg+xml, application/xml, text/xml"
                : saved);
        contentTypes.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        contentTypes.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(INPUT_BORDER, 1),
                new EmptyBorder(8, 10, 8, 10)
        ));
        contentTypes.setBackground(PANEL_BG);
        contentTypes.setForeground(TEXT_PRIMARY);
        content.add(contentTypes, c); c.gridy++;

        JLabel status = new JLabel(" ");
        status.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        status.setForeground(TEXT_SECONDARY);
        content.add(status, c); c.gridy++;

        JButton save = new JButton("Save settings");
        save.setFont(new Font("Segoe UI", Font.BOLD, 12));
        save.setBackground(ACCENT_BLUE);
        save.setForeground(Color.WHITE);
        save.setFocusPainted(false);
        save.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(ACCENT_BLUE, 1),
                new EmptyBorder(8, 20, 8, 20)
        ));
        save.addActionListener(e -> {
            persistence.setBoolean("xss.enabled", enabled.isSelected());
            persistence.setBoolean("xss.scopeOnly", scopeOnly.isSelected());
            persistence.setBoolean("xss.checkContext", checkContext.isSelected());
            persistence.setBoolean("xss.aggressive", aggressive.isSelected());
            persistence.setString("xss.contentTypes", contentTypes.getText().trim());
            status.setText("Settings saved");
            javax.swing.JOptionPane.showMessageDialog(this, "Settings saved", "Settings",
                    javax.swing.JOptionPane.INFORMATION_MESSAGE);
        });

        JPanel statusRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        statusRow.setOpaque(false);
        statusRow.add(status);

        JPanel bottom = new JPanel(new BorderLayout(0, 10));
        bottom.setOpaque(false);
        bottom.add(statusRow, BorderLayout.NORTH);
        bottom.add(save, BorderLayout.CENTER);

        JPanel wrapper = new JPanel(new BorderLayout(0, 12));
        wrapper.setOpaque(false);
        wrapper.add(content, BorderLayout.NORTH);
        wrapper.add(bottom, BorderLayout.CENTER);

        card.add(wrapper, BorderLayout.CENTER);
        add(card, BorderLayout.NORTH);

        load();
    }

    private void load() {
        enabled.setSelected(bool("xss.enabled", true));
        scopeOnly.setSelected(bool("xss.scopeOnly", true));
        checkContext.setSelected(bool("xss.checkContext", true));
        aggressive.setSelected(bool("xss.aggressive", false));
    }

    private boolean bool(String key, boolean fallback) {
        Boolean value = persistence.getBoolean(key);
        return value == null ? fallback : value;
    }

    private JPanel checkRow(String title, JCheckBox box) {
        JPanel row = new JPanel(new BorderLayout(10, 0));
        row.setOpaque(false);
        if (title != null) {
            JLabel label = new JLabel(title);
            label.setFont(new Font("Segoe UI", Font.PLAIN, 12));
            label.setForeground(TEXT_SECONDARY);
            label.setBorder(new EmptyBorder(0, 0, 5, 0));
            row.add(label, BorderLayout.NORTH);
        }
        box.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        box.setFocusPainted(false);
        box.setContentAreaFilled(false);
        JPanel flow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        flow.setOpaque(false);
        flow.add(box);
        row.add(flow, BorderLayout.CENTER);
        return row;
    }
}
