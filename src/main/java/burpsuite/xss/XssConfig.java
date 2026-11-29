package burpsuite.xss;

import burp.api.montoya.persistence.PersistedObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * XSS scanner settings, read live from the extension's project data so that a
 * change made in the Settings tab applies to the next response without a
 * reload (same pattern as GraphQLSettings).
 */
public final class XssConfig {
    private final boolean enabled;
    private final boolean scopeOnly;
    private final boolean checkContext;
    private final boolean aggressive;
    private final List<String> contentTypes;

    public XssConfig(PersistedObject persistence) {
        this.enabled = bool(persistence, "xss.enabled", true);
        this.scopeOnly = bool(persistence, "xss.scopeOnly", true);
        this.checkContext = bool(persistence, "xss.checkContext", true);
        // Sending the probe payload is opt-in: the passive reflection check
        // never sends traffic.
        this.aggressive = bool(persistence, "xss.aggressive", false);
        this.contentTypes = splitTypes(persistence.getString("xss.contentTypes"));
    }

    public boolean enabled() { return enabled; }
    public boolean scopeOnly() { return scopeOnly; }
    public boolean checkContext() { return checkContext; }
    public boolean aggressive() { return aggressive; }
    public List<String> contentTypes() { return contentTypes; }

    /** True when the response's content type passes the configured filter. */
    public boolean contentTypeAllowed(String contentType) {
        if (contentTypes.isEmpty()) return true;
        String lower = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        if (lower.isBlank()) return false;
        for (String allowed : contentTypes) {
            if (lower.contains(allowed)) return true;
        }
        return false;
    }

    private static boolean bool(PersistedObject persistence, String key, boolean fallback) {
        Boolean value = persistence.getBoolean(key);
        return value == null ? fallback : value;
    }

    private static List<String> splitTypes(String raw) {
        List<String> out = new ArrayList<>();
        if (raw == null || raw.isBlank()) return out;
        for (String part : raw.split("[,;\\n]+")) {
            String type = part.trim().toLowerCase(Locale.ROOT);
            if (!type.isEmpty()) out.add(type);
        }
        return out;
    }
}
