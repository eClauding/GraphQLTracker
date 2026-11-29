package burpsuite.eclauding;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.persistence.PersistedObject;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The synchronization engine. It records GraphQL operations seen anywhere in
 * Burp, scans all available history for the same operation, synthesizes
 * request variants with newly discovered parameters, optionally sends them,
 * and hands each unique operation to a dedicated chat session.
 */
public final class EClaudingEngine {
    public interface Listener {
        void onChanged();
        void onStatus(String status);
        void onError(String message);
    }

    private final MontoyaApi api;
    private final EClaudingConfig config;
    private final EClaudingStore store;
    private final PersistedObject graphQLPersistence;
    private volatile GraphQLSettings settings;
    private final BuiltInMcpServer builtInMcp;
    private final McpClient mcp;
    private final ChatCoordinator chat;
    private final Map<String, OperationRecord> records = new ConcurrentHashMap<>();
    private final Set<String> scheduled = ConcurrentHashMap.newKeySet();
    private final Map<String, AtomicBoolean> rescanPending = new ConcurrentHashMap<>();
    private final Map<String, AtomicBoolean> rescanForce = new ConcurrentHashMap<>();
    private final Map<String, AtomicBoolean> rescanAnalyze = new ConcurrentHashMap<>();
    private final Map<String, Long> internalRequests = new ConcurrentHashMap<>();
    private final Map<String, Long> hostLastRequest = new ConcurrentHashMap<>();
    private final Map<String, Object> hostLocks = new ConcurrentHashMap<>();
    private final ExecutorService scanPool;
    private final ExecutorService sendPool;
    private final ExecutorService persistencePool;
    private final AtomicBoolean persistenceQueued = new AtomicBoolean(false);
    private final AtomicBoolean persistenceDirty = new AtomicBoolean(false);
    private final AtomicBoolean started = new AtomicBoolean(false);

    private volatile Listener listener;
    private volatile ChatCoordinator.Listener chatListener;

    public EClaudingEngine(MontoyaApi api, EClaudingConfig config, EClaudingStore store,
                           PersistedObject graphQLPersistence) {
        this.api = api;
        this.config = config;
        this.store = store;
        this.graphQLPersistence = graphQLPersistence;
        this.settings = GraphQLSettings.from(graphQLPersistence);
        this.builtInMcp = new BuiltInMcpServer(api);
        this.mcp = new McpClient(config);
        this.chat = new ChatCoordinator(api, config, store, mcp);
        this.chat.setEngine(this);
        this.scanPool = Executors.newFixedThreadPool(config.workers(), runnable -> {
            Thread thread = new Thread(runnable, "eClauding-scan");
            thread.setDaemon(true);
            return thread;
        });
        this.sendPool = Executors.newFixedThreadPool(Math.max(2, Math.min(4, config.workers())), runnable -> {
            Thread thread = new Thread(runnable, "eClauding-send");
            thread.setDaemon(true);
            return thread;
        });
        this.persistencePool = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "eClauding-persistence");
            thread.setDaemon(true);
            return thread;
        });
        try {
            restore();
        } catch (RuntimeException e) {
            // Do not leak worker threads if project data is unreadable during
            // initialization. Never save partial restored data over the
            // project's existing records.
            close(false);
            throw e;
        }
    }

    public void setListener(Listener listener) {
        this.listener = listener;
        this.chat.setListener(new ChatCoordinator.Listener() {
            @Override public void onMessageAdded(ChatSession session, ChatMessage message) {
                notifyChanged();
                ChatCoordinator.Listener current = chatListener;
                if (current != null) current.onMessageAdded(session, message);
            }
            @Override public void onStreamStart(ChatSession session) {
                notifyChanged();
                ChatCoordinator.Listener current = chatListener;
                if (current != null) current.onStreamStart(session);
            }
            @Override public void onStreamDelta(ChatSession session, String delta) {
                ChatCoordinator.Listener current = chatListener;
                if (current != null) current.onStreamDelta(session, delta);
            }
            @Override public void onStreamEnd(ChatSession session) {
                ChatCoordinator.Listener current = chatListener;
                if (current != null) current.onStreamEnd(session);
            }
            @Override public void onStatus(ChatSession session, String status) {
                emitStatus(status);
                if (session == null) notifyChanged();
                ChatCoordinator.Listener current = chatListener;
                if (current != null) current.onStatus(session, status);
            }
            @Override public void onError(ChatSession session, String error) {
                emitError(error);
                ChatCoordinator.Listener current = chatListener;
                if (current != null) current.onError(session, error);
            }
        });
    }

    public void setChatListener(ChatCoordinator.Listener listener) {
        this.chatListener = listener;
    }

    public void start() {
        if (!started.compareAndSet(false, true)) return;
        if (builtInMcp.start()) {
            mcp.setEndpoint(builtInMcp.endpoint());
            emitStatus("Built-in MCP server started at " + builtInMcp.displayEndpoint());
            chat.connectMcpAsync();
        } else {
            emitStatus("Built-in MCP unavailable - native Burp tools active");
        }
    }

    /** Restarts the embedded server (if needed) and reconnects its client. */
    public void reconnectMcp() {
        if (!builtInMcp.isRunning()) {
            if (!builtInMcp.start()) {
                emitStatus("Built-in MCP unavailable - native Burp tools active");
                emitError("Built-in MCP could not start: " + builtInMcp.lastError());
                return;
            }
        }
        mcp.setEndpoint(builtInMcp.endpoint());
        emitStatus("Reconnecting built-in MCP...");
        chat.connectMcpAsync();
    }

    public BuiltInMcpServer builtInMcp() { return builtInMcp; }

    public List<OperationRecord> records() {
        List<OperationRecord> list = new ArrayList<>(records.values());
        list.sort(Comparator.comparingLong(OperationRecord::lastSeen).reversed());
        return list;
    }

    public ChatCoordinator chat() { return chat; }
    public EClaudingConfig config() { return config; }
    public McpClient mcp() { return mcp; }

    /**
     * Called for every HTTP response Burp sees. Returns the parsed operation if
     * the request is GraphQL, otherwise null.
     */
    public GraphQLRequest capture(HttpRequest request, HttpResponse response, String source) {
        if (request == null || isInternal(request)) return null;
        // "Scope only" governs tracing too: out-of-scope traffic is never
        // recorded. Explicit "Send to eClauding" remains a deliberate user
        // override and bypasses this check.
        if (config.scopeOnly() && !request.isInScope()) return null;
        GraphQLSettings activeSettings = currentSettings();
        GraphQLRequest parsed = GraphQLRequest.parse(request, activeSettings).orElse(null);
        if (parsed == null) {
            // Keep eClauding in sync with Logger even when a malformed or
            // batched body cannot be fully parsed.
            parsed = GraphQLRequest.fallback(request, activeSettings).orElse(null);
        }
        if (parsed == null) return null;
        final GraphQLRequest resolved = parsed;

        OperationRecord record = records.computeIfAbsent(resolved.operationKey(), key -> new OperationRecord(resolved));
        if (record.base() == null) record.setBase(resolved);
        OperationEntry entry = new OperationEntry(request, response, source, false, Set.of());
        boolean added = record.addEntry(entry);
        record.touch();
        if (!added) return resolved;

        // Rescan for every distinct request body, not just when a variable key
        // first appears: a different value may be the useful test case.
        boolean newSignature = record.rememberParameterSignature(resolved.bodySignature());
        notifyChanged();
        if (config.autoSync() && newSignature) {
            schedule(record, false);
        }
        schedulePersist();
        return resolved;
    }

    /**
     * Explicit "Send to eClauding" action. Works for requests that are not on
     * the configured GraphQL endpoint as long as the body/parameters look like
     * GraphQL.
     */
    public boolean sendToEClauding(HttpRequest request, HttpResponse response, String source) {
        if (request == null) return false;
        GraphQLRequest parsed = GraphQLRequest.parse(request, currentSettings()).orElse(null);
        if (parsed == null) return false;
        OperationRecord record = records.computeIfAbsent(parsed.operationKey(), key -> new OperationRecord(parsed));
        if (record.base() == null) record.setBase(parsed);
        boolean added = record.addEntry(new OperationEntry(request, response, source, false, Set.of()));
        record.rememberParameterSignature(parsed.bodySignature());
        notifyChanged();
        schedule(record, true);
        schedulePersist();
        return true;
    }

    /**
     * Sends ad-hoc candidate requests (for example from /history). They are
     * sent through the same scope/throttle/internal-request path as normal
     * discovery candidates and added as generated entries.
     */
    public void sendDiscoveredCandidates(OperationRecord record, List<GraphQLDiscovery.Candidate> candidates, String source) {
        if (record == null || record.deleted() || record.scanRunning()) return;
        if (candidates == null || candidates.isEmpty()) return;
        record.setScanRunning(true);
        record.setStatus("Sending " + candidates.size() + " candidate request(s)...");
        notifyChanged();
        try {
            sendPool.submit(() -> sendCandidates(record, candidates, source, false, false));
        } catch (java.util.concurrent.RejectedExecutionException e) {
            record.setScanRunning(false);
            emitError("Could not send candidates: extension is shutting down");
        }
    }

    /**
     * Synchronously sends one generated request for a record. Used by /history
     * so the tool can report what was actually sent. Respects scope/throttle
     * and records the request/response as a generated eClauding entry.
     */
    public boolean sendGeneratedRequest(OperationRecord record, HttpRequest request,
                                        Set<String> addedVariables, String source) {
        return sendGeneratedRequestWithResponse(record, request, addedVariables, source) != null;
    }

    /**
     * Like sendGeneratedRequest but returns the request/response for callers
     * that need to compare or report it (e.g. /autoHelper).
     */
    public HttpRequestResponse sendGeneratedRequestWithResponse(OperationRecord record, HttpRequest request,
                                                                Set<String> addedVariables, String source) {
        if (record == null || record.deleted() || request == null) return null;
        String candidateSignature = request.method() + " " + request.url() + "\n" + request.bodyToString();
        if (record.hasEntrySignature(candidateSignature)) return null;
        if (config.scopeOnly() && !request.isInScope()) return null;
        throttle(request);
        if (record.deleted() || Thread.currentThread().isInterrupted()) return null;
        String hash = requestHash(request);
        internalRequests.put(hash, System.currentTimeMillis() + 120_000L);
        HttpRequestResponse response = null;
        try {
            response = api.http().sendRequest(request,
                    RequestOptions.requestOptions().withResponseTimeout(config.requestTimeoutMs()));
        } catch (RuntimeException e) {
            internalRequests.remove(hash);
            emitError("Generated request failed: " + GraphQLRequest.redactSecrets(e.getMessage()));
        }
        HttpResponse httpResponse = response == null ? null : response.response();
        boolean added = !record.deleted() && record.addEntry(new OperationEntry(request, httpResponse, source,
                true, addedVariables == null ? Set.of() : addedVariables));
        if (added) {
            notifyChanged();
            schedulePersist();
        }
        return response;
    }

    public void delete(OperationRecord record) {
        if (record == null) return;
        record.markDeleted();
        records.remove(record.key());
        scheduled.remove(record.key());
        rescanPending.remove(record.key());
        rescanForce.remove(record.key());
        rescanAnalyze.remove(record.key());
        chat.deleteSession(record.key());
        notifyChanged();
        schedulePersist();
    }

    private void schedule(OperationRecord record, boolean forceChat) {
        schedule(record, forceChat, true);
    }

    private void schedule(OperationRecord record, boolean forceChat, boolean analyze) {
        if (record == null || record.deleted() || !records.containsKey(record.key())) return;
        if (record.scanRunning() || !scheduled.add(record.key())) {
            // A scan or candidate send is already running. Coalesce this
            // request into one follow-up scan instead of losing new traffic.
            rescanPending.computeIfAbsent(record.key(), key -> new AtomicBoolean()).set(true);
            if (forceChat) rescanForce.computeIfAbsent(record.key(), key -> new AtomicBoolean()).set(true);
            if (analyze) rescanAnalyze.computeIfAbsent(record.key(), key -> new AtomicBoolean()).set(true);
            return;
        }
        try {
            scanPool.submit(() -> {
                try {
                    process(record, forceChat, analyze);
                } catch (Exception e) {
                    record.setScanRunning(false);
                    String message = GraphQLRequest.redactSecrets(e.getMessage());
                    record.setStatus("Error: " + message);
                    emitError("Scan failed for " + record.operationName() + ": " + message);
                } finally {
                    scheduled.remove(record.key());
                    notifyChanged();
                    AtomicBoolean pending = rescanPending.get(record.key());
                    if (pending != null && pending.getAndSet(false)) {
                        AtomicBoolean force = rescanForce.get(record.key());
                        AtomicBoolean analyzePending = rescanAnalyze.get(record.key());
                        schedule(record, force != null && force.getAndSet(false),
                                analyzePending != null && analyzePending.getAndSet(false));
                    }
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException e) {
            scheduled.remove(record.key());
            rescanPending.remove(record.key());
            rescanForce.remove(record.key());
            rescanAnalyze.remove(record.key());
        }
    }

    private void process(OperationRecord record, boolean forceChat, boolean analyze) {
        if (record.deleted()) return;
        record.setScanRunning(true);
        record.setStatus("Scanning all Burp traffic...");
        notifyChanged();

        List<HttpRequest> extra = new ArrayList<>();
        Set<String> generatedSignatures = new HashSet<>();
        for (OperationEntry entry : record.entries()) {
            extra.add(entry.request());
            if (entry.generated()) generatedSignatures.add(entry.signature());
        }
        GraphQLRequest base = record.base();
        if (base == null) {
            record.setScanRunning(false);
            record.setStatus("No parseable base request");
            return;
        }
        GraphQLDiscovery.Result result = new GraphQLDiscovery(api, currentSettings(), config.maxCandidates())
                .discover(base, extra, generatedSignatures);
        if (record.deleted()) {
            record.setScanRunning(false);
            return;
        }
        record.setDiscovery(result);
        record.markScanned();

        List<GraphQLDiscovery.Candidate> candidates = result.candidates();
        // Candidates are only added to the table once they are actually sent,
        // so an entry never has to be replaced when a response arrives.
        notifyChanged();

        boolean sending = false;
        if (config.autoSend() && !candidates.isEmpty()) {
            record.setStatus("Sending " + candidates.size() + " candidate request(s)...");
            try {
                sendPool.submit(() -> sendCandidates(record, candidates, "eClauding/auto-send",
                        analyze, forceChat));
                sending = true;
            } catch (java.util.concurrent.RejectedExecutionException e) {
                record.setScanRunning(false);
                record.setStatus("Candidates ready - extension is shutting down");
            }
        } else {
            record.setScanRunning(false);
            if (result.error() != null) {
                record.setStatus("Scan failed - see details");
            } else {
                record.setStatus(candidates.isEmpty()
                        ? "Synced - no new parameters found"
                        : "Ready - " + candidates.size() + " candidate(s), auto-send is off");
            }
        }

        // One chat per unique operation. When candidates are auto-sent, defer
        // the analysis until their responses are in the record so the model
        // sees evidence instead of only candidate placeholders.
        if (analyze && !sending) {
            try {
                chat.analyze(record, forceChat);
            } catch (RuntimeException e) {
                emitError("Chat analysis failed: " + GraphQLRequest.redactSecrets(e.getMessage()));
            }
        }
        schedulePersist();
        notifyChanged();
    }

    private void sendCandidates(OperationRecord record, List<GraphQLDiscovery.Candidate> candidates,
                                String source, boolean analyzeAfter, boolean forceChat) {
        int sent = 0;
        int skipped = 0;
        int already = 0;
        try {
            for (GraphQLDiscovery.Candidate candidate : candidates) {
                if (record.deleted()) break;
                HttpRequest request = candidate.request();
                String candidateSignature = request.method() + " " + request.url() + "\n" + request.bodyToString();
                if (record.hasEntrySignature(candidateSignature)) {
                    already++;
                    continue;
                }
                if (config.scopeOnly() && !request.isInScope()) {
                    skipped++;
                    continue;
                }
                throttle(request);
                if (record.deleted() || Thread.currentThread().isInterrupted()) break;
                String hash = requestHash(request);
                internalRequests.put(hash, System.currentTimeMillis() + 120_000L);
                HttpRequestResponse response = null;
                try {
                    response = api.http().sendRequest(request,
                            RequestOptions.requestOptions().withResponseTimeout(config.requestTimeoutMs()));
                } catch (RuntimeException e) {
                    internalRequests.remove(hash);
                    emitError("Candidate request failed: " + GraphQLRequest.redactSecrets(e.getMessage()));
                }
                HttpResponse httpResponse = response == null ? null : response.response();
                if (!record.deleted() && record.addEntry(new OperationEntry(request, httpResponse, source,
                        true, candidate.addedVariables()))) {
                    sent++;
                }
                notifyChanged();
            }
            GraphQLDiscovery.Result discovery = record.discovery();
            record.setStatus("Synced - " + sent + " sent"
                    + (already == 0 ? "" : ", " + already + " already present")
                    + (skipped == 0 ? "" : ", " + skipped + " out of scope")
                    + (discovery == null ? "" : " (" + discovery.matchCount() + " history matches)"));
        } finally {
            record.setScanRunning(false);
            schedulePersist();
            notifyChanged();
            if (analyzeAfter && !record.deleted()) {
                try {
                    chat.analyze(record, forceChat);
                } catch (RuntimeException e) {
                    emitError("Chat analysis failed: " + GraphQLRequest.redactSecrets(e.getMessage()));
                }
            }
            runPending(record);
        }
    }

    private void runPending(OperationRecord record) {
        AtomicBoolean pending = rescanPending.get(record.key());
        if (pending == null || !pending.getAndSet(false)) return;
        AtomicBoolean force = rescanForce.get(record.key());
        AtomicBoolean analyze = rescanAnalyze.get(record.key());
        schedule(record, force != null && force.getAndSet(false),
                analyze != null && analyze.getAndSet(false));
    }

    private void throttle(HttpRequest request) {
        String host = request.httpService() == null ? "" : request.httpService().host();
        Object lock = hostLocks.computeIfAbsent(host, ignored -> new Object());
        synchronized (lock) {
            long now = System.currentTimeMillis();
            Long previous = hostLastRequest.get(host);
            if (previous != null) {
                long wait = 300 - (now - previous);
                if (wait > 0) {
                    try { Thread.sleep(wait); } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
            // Record the send time after the delay so concurrent workers
            // serialize per host instead of all sleeping against a stale mark.
            hostLastRequest.put(host, System.currentTimeMillis());
        }
    }

    private void restore() {
        List<EClaudingStore.StoredEntry> stored = new ArrayList<>(store.loadRecords());
        // Persistence stores newest entries first. Restore oldest-first so the
        // table keeps chronological order and the original captured request is
        // preferred as the generation base.
        java.util.Collections.reverse(stored);
        Map<String, GraphQLRequest> generatedBases = new LinkedHashMap<>();
        for (EClaudingStore.StoredEntry item : stored) {
            try {
                GraphQLRequest parsed = GraphQLRequest.parse(item.request(), currentSettings()).orElse(null);
                String key = parsed == null ? operationKey(item) : parsed.operationKey();
                OperationRecord record = records.computeIfAbsent(key, ignored ->
                        new OperationRecord(key, item.operationName(), item.operationType(), item.host(),
                                item.path(), item.timestamp()));
                // Prefer a captured request as the base; a generated one may
                // already contain synthetic parameters. A generated request is
                // only a fallback after all stored entries have been visited.
                if (parsed != null) {
                    if (!item.generated()) {
                        if (record.base() == null) record.setBase(parsed);
                    } else {
                        // Keep the newest generated request as the fallback base.
                        generatedBases.put(key, parsed);
                    }
                }
                record.addEntry(new OperationEntry(item.request(), null, item.source(),
                        item.generated(), item.addedVariables(), item.timestamp()));
            } catch (RuntimeException ignored) {
                // Keep restoring the rest.
            }
        }
        for (Map.Entry<String, GraphQLRequest> fallback : generatedBases.entrySet()) {
            OperationRecord record = records.get(fallback.getKey());
            if (record != null && record.base() == null) record.setBase(fallback.getValue());
        }
        if (!records.isEmpty()) emitStatus("Restored " + stored.size() + " persisted request(s)");
    }

    private static String operationKey(EClaudingStore.StoredEntry item) {
        return (item.host() + "|" + item.path() + "|" + item.operationName() + "|"
                + item.operationType()).toLowerCase(Locale.ROOT);
    }

    private boolean isInternal(HttpRequest request) {
        // Avoid hashing every ordinary response body when no generated request
        // is in flight.
        if (internalRequests.isEmpty()) return false;
        long now = System.currentTimeMillis();
        if (internalRequests.size() > 1024) {
            internalRequests.entrySet().removeIf(entry -> entry.getValue() < now);
        }
        String hash = requestHash(request);
        Long until = internalRequests.get(hash);
        if (until == null) return false;
        if (now <= until) return true;
        internalRequests.remove(hash);
        return false;
    }

    public GraphQLSettings currentSettings() {
        GraphQLSettings refreshed = GraphQLSettings.from(graphQLPersistence);
        settings = refreshed;
        return refreshed;
    }

    public HttpRequest displayRequest(HttpRequest request) {
        return currentSettings().displayRequest(request);
    }

    private static String requestHash(HttpRequest request) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            // Deliberately ignore headers: Burp adds Content-Length when it
            // sends the generated request, and that should not break the
            // "this is my own request" loop guard.
            byte[] hash = digest.digest((request.method() + " " + request.url() + "\n" + request.bodyToString())
                    .getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder();
            for (byte b : hash) out.append(String.format("%02x", b));
            return out.toString();
        } catch (Exception e) {
            return Integer.toHexString((request.method() + request.url()).hashCode());
        }
    }

    public void schedulePersist() {
        persistenceDirty.set(true);
        if (!persistenceQueued.compareAndSet(false, true)) return;
        try {
            persistencePool.submit(() -> {
            try {
                // Coalesce bursts of HTTP traffic into one project-data write.
                Thread.sleep(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            persistenceQueued.set(false);
            if (!persistenceDirty.getAndSet(false)) return;
                try {
                    store.saveRecords(records());
                } catch (RuntimeException e) {
                    emitError("Persistence failed: " + GraphQLRequest.redactSecrets(e.getMessage()));
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException ignored) {
            // Extension is shutting down; shutdown() performs the final save.
        }
    }

    public void shutdown() {
        close(true);
    }

    private void close(boolean save) {
        scanPool.shutdownNow();
        sendPool.shutdownNow();
        persistencePool.shutdownNow();
        chat.shutdown();
        mcp.disconnect();
        builtInMcp.stop();
        if (!save) return;
        try {
            store.saveRecords(records());
        } catch (RuntimeException ignored) {
            // Unloading must not fail because project persistence is busy.
        }
    }

    private void notifyChanged() {
        Listener current = listener;
        if (current != null) current.onChanged();
    }

    private void emitStatus(String status) {
        Listener current = listener;
        if (current != null) current.onStatus(status);
    }

    private void emitError(String message) {
        Listener current = listener;
        if (current != null) current.onError(message);
    }
}