package burpsuite.eclauding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public final class OperationRecord {
    private static final int MAX_ENTRIES = 500;

    private final String key;
    private final String operationName;
    private final String operationType;
    private final String host;
    private final String path;
    private final long createdAt;

    private final List<OperationEntry> entries = new ArrayList<>();
    private final Set<String> entrySignatures = new LinkedHashSet<>();
    private final Set<String> parameterSignatures = new LinkedHashSet<>();

    private volatile GraphQLRequest base;
    private volatile GraphQLDiscovery.Result discovery;
    private volatile String status;
    private volatile long lastSeen;
    private volatile long lastScan;
    private volatile boolean scanRunning;
    private volatile boolean deleted;

    public OperationRecord(GraphQLRequest base) {
        this(base.operationKey(), base.operationName(), base.operationType(), base.host(), base.path(),
                System.currentTimeMillis());
        this.base = base;
    }

    public OperationRecord(String operationName, String operationType, String host, String path, long createdAt) {
        this(defaultKey(operationName, operationType, host, path), operationName, operationType, host, path, createdAt);
    }

    public OperationRecord(String key, String operationName, String operationType, String host, String path,
                           long createdAt) {
        this.operationName = operationName == null ? "anonymous" : operationName;
        this.operationType = operationType == null ? "query" : operationType;
        this.host = host == null ? "" : host;
        this.path = path == null ? "" : path;
        this.key = key == null || key.isBlank() ? defaultKey(this.operationName, this.operationType, this.host, this.path) : key;
        this.createdAt = createdAt <= 0 ? System.currentTimeMillis() : createdAt;
        this.lastSeen = this.createdAt;
        this.status = "Captured";
    }

    private static String defaultKey(String operationName, String operationType, String host, String path) {
        return ((host == null ? "" : host) + "|" + (path == null ? "" : path) + "|"
                + (operationName == null ? "anonymous" : operationName) + "|"
                + (operationType == null ? "query" : operationType)).toLowerCase(Locale.ROOT);
    }

    public String key() { return key; }
    public String operationName() { return operationName; }
    public String operationType() { return operationType; }
    public String host() { return host; }
    public String path() { return path; }
    public long createdAt() { return createdAt; }
    public long lastSeen() { return lastSeen; }

    public GraphQLRequest base() { return base; }
    public GraphQLDiscovery.Result discovery() { return discovery; }
    public String status() { return status; }
    public long lastScan() { return lastScan; }
    public boolean scanRunning() { return scanRunning; }
    public boolean deleted() { return deleted; }
    public void markDeleted() { deleted = true; }

    public void touch() { lastSeen = System.currentTimeMillis(); }
    public void setStatus(String status) { this.status = status == null ? "" : status; this.lastSeen = System.currentTimeMillis(); }
    public void setBase(GraphQLRequest base) { if (base != null) this.base = base; }
    public void setDiscovery(GraphQLDiscovery.Result discovery) { this.discovery = discovery; }
    public void setScanRunning(boolean scanRunning) { this.scanRunning = scanRunning; }
    public void markScanned() { this.lastScan = System.currentTimeMillis(); }

    public synchronized boolean addEntry(OperationEntry entry) {
        if (entry == null || entry.request() == null) return false;
        if (!entrySignatures.add(entry.signature())) return false;
        entries.add(entry);
        while (entries.size() > MAX_ENTRIES) {
            OperationEntry removed = entries.remove(0);
            entrySignatures.remove(removed.signature());
        }
        lastSeen = System.currentTimeMillis();
        return true;
    }

    public synchronized boolean hasEntrySignature(String signature) {
        return entrySignatures.contains(signature);
    }

    public synchronized List<OperationEntry> entries() {
        return Collections.unmodifiableList(new ArrayList<>(entries));
    }

    public synchronized OperationEntry lastEntry() {
        return entries.isEmpty() ? null : entries.get(entries.size() - 1);
    }

    public synchronized int entryCount() { return entries.size(); }

    public synchronized int generatedCount() {
        int count = 0;
        for (OperationEntry entry : entries) if (entry.generated()) count++;
        return count;
    }

    public synchronized Set<String> parameterSignatures() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(parameterSignatures));
    }

    public synchronized boolean rememberParameterSignature(String signature) {
        if (signature == null) return false;
        boolean added = parameterSignatures.add(signature);
        while (parameterSignatures.size() > MAX_ENTRIES) {
            var iterator = parameterSignatures.iterator();
            if (!iterator.hasNext()) break;
            iterator.next();
            iterator.remove();
        }
        return added;
    }

    public synchronized String variablesLabel() {
        Set<String> keys = new LinkedHashSet<>();
        if (base != null) keys.addAll(base.variables().keySet());
        if (discovery != null) keys.addAll(discovery.newVariables());
        if (keys.isEmpty()) return "(none)";
        if (keys.size() <= 4) return String.join(", ", keys);
        return String.join(", ", new ArrayList<>(keys).subList(0, 4)) + " +" + (keys.size() - 4);
    }

    public synchronized String detailText() {
        StringBuilder out = new StringBuilder();
        out.append("Operation : ").append(operationName).append(" (").append(operationType).append(")\n");
        out.append("Endpoint  : ").append(host).append(path).append("\n");
        out.append("Status    : ").append(status).append("\n");
        out.append("Entries   : ").append(entryCount()).append(" (").append(generatedCount()).append(" generated)\n");
        if (base != null && !base.query().isBlank()) {
            out.append("\nGraphQL query:\n").append(GraphQLRequest.redactSecrets(base.query())).append("\n");
            out.append("\nVariables (base):\n").append(pretty(base.variables())).append("\n");
        }
        if (discovery != null) {
            out.append("\n").append(discovery.summary());
            if (discovery.error() != null) out.append("\nScan error: ").append(discovery.error());
            if (discovery.hasCandidates()) {
                out.append("\nCandidate requests:\n");
                int index = 1;
                for (GraphQLDiscovery.Candidate candidate : discovery.candidates()) {
                    out.append("  ").append(index++).append(". ").append(candidate.label()).append("\n");
                }
            }
        }
        OperationEntry last = lastEntry();
        if (last != null && last.response() != null) {
            out.append("\nLast response: HTTP ").append(last.response().statusCode())
               .append(" (").append(last.response().body().length()).append(" bytes)\n");
        }
        return out.toString();
    }

    private static String pretty(java.util.Map<String, Object> variables) {
        if (variables.isEmpty()) return "{}";
        String json = new com.google.gson.GsonBuilder().setPrettyPrinting().create().toJson(variables);
        return GraphQLRequest.redactSecrets(json);
    }
}