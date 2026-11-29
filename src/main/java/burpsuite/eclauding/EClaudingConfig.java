package burpsuite.eclauding;

import burp.api.montoya.persistence.Preferences;

/**
 * Global eClauding settings. These intentionally live in Burp's user
 * preferences (not the project file) so that an API key is never written into
 * a shared project.
 */
public final class EClaudingConfig {
    private static final String API_KEY = "eclauding.deepseek.apiKey";
    private static final String BASE_URL = "eclauding.deepseek.baseUrl";
    private static final String MODEL = "eclauding.deepseek.model";
    private static final String MCP_URL = "eclauding.mcp.url";
    private static final String AUTO_SYNC = "eclauding.autoSync";
    private static final String AUTO_SEND = "eclauding.autoSend";
    private static final String SCOPE_ONLY = "eclauding.scopeOnly";
    private static final String WORKERS = "eclauding.workers";
    private static final String MAX_CANDIDATES = "eclauding.maxCandidates";
    private static final String REQUEST_TIMEOUT = "eclauding.requestTimeoutMs";

    private final Preferences preferences;

    private volatile String apiKey;
    private volatile String baseUrl;
    private volatile String model;
    private volatile String mcpUrl;
    private volatile boolean autoSync;
    private volatile boolean autoSend;
    private volatile boolean scopeOnly;
    private volatile int workers;
    private volatile int maxCandidates;
    private volatile int requestTimeoutMs;

    public EClaudingConfig(Preferences preferences) {
        this.preferences = preferences;
        this.apiKey = value(API_KEY, "");
        this.baseUrl = value(BASE_URL, "https://api.deepseek.com");
        this.model = value(MODEL, "deepseek-chat");
        this.mcpUrl = value(MCP_URL, "http://127.0.0.1:9876/mcp");
        this.autoSync = bool(AUTO_SYNC, true);
        this.autoSend = bool(AUTO_SEND, true);
        this.scopeOnly = bool(SCOPE_ONLY, true);
        this.workers = clamp(intValue(WORKERS, defaultWorkers()), 1, 16);
        this.maxCandidates = clamp(intValue(MAX_CANDIDATES, 12), 1, 50);
        this.requestTimeoutMs = clamp(intValue(REQUEST_TIMEOUT, 15000), 2000, 120000);
    }

    public static int defaultWorkers() {
        int cores = Runtime.getRuntime().availableProcessors();
        return Math.max(2, Math.min(6, cores / 2));
    }

    public void save() {
        preferences.setString(API_KEY, apiKey);
        preferences.setString(BASE_URL, baseUrl);
        preferences.setString(MODEL, model);
        preferences.setString(MCP_URL, mcpUrl);
        preferences.setBoolean(AUTO_SYNC, autoSync);
        preferences.setBoolean(AUTO_SEND, autoSend);
        preferences.setBoolean(SCOPE_ONLY, scopeOnly);
        preferences.setInteger(WORKERS, workers);
        preferences.setInteger(MAX_CANDIDATES, maxCandidates);
        preferences.setInteger(REQUEST_TIMEOUT, requestTimeoutMs);
    }

    public String apiKey() { return apiKey; }
    public void setApiKey(String apiKey) { this.apiKey = apiKey == null ? "" : apiKey.trim(); }
    public boolean hasApiKey() { return !apiKey.isBlank(); }

    public String baseUrl() { return baseUrl; }
    public void setBaseUrl(String baseUrl) {
        if (baseUrl != null && !baseUrl.isBlank()) this.baseUrl = stripTrailingSlash(baseUrl.trim());
    }

    public String model() { return model; }
    public void setModel(String model) { if (model != null && !model.isBlank()) this.model = model.trim(); }

    public String mcpUrl() { return mcpUrl; }
    public void setMcpUrl(String mcpUrl) { if (mcpUrl != null && !mcpUrl.isBlank()) this.mcpUrl = mcpUrl.trim(); }

    public boolean autoSync() { return autoSync; }
    public void setAutoSync(boolean autoSync) { this.autoSync = autoSync; }

    public boolean autoSend() { return autoSend; }
    public void setAutoSend(boolean autoSend) { this.autoSend = autoSend; }

    public boolean scopeOnly() { return scopeOnly; }
    public void setScopeOnly(boolean scopeOnly) { this.scopeOnly = scopeOnly; }

    public int workers() { return workers; }
    public void setWorkers(int workers) { this.workers = clamp(workers, 1, 16); }

    public int maxCandidates() { return maxCandidates; }
    public void setMaxCandidates(int maxCandidates) { this.maxCandidates = clamp(maxCandidates, 1, 50); }

    public int requestTimeoutMs() { return requestTimeoutMs; }
    public void setRequestTimeoutMs(int requestTimeoutMs) { this.requestTimeoutMs = clamp(requestTimeoutMs, 2000, 120000); }

    private String value(String key, String fallback) {
        String v = preferences.getString(key);
        return v == null ? fallback : v;
    }

    private boolean bool(String key, boolean fallback) {
        Boolean v = preferences.getBoolean(key);
        return v == null ? fallback : v;
    }

    private int intValue(String key, int fallback) {
        Integer v = preferences.getInteger(key);
        return v == null ? fallback : v;
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static String stripTrailingSlash(String value) {
        return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
    }
}