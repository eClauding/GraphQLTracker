package burpsuite.eclauding;

import burp.api.montoya.MontoyaApi;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Coordinates one persistent chat session per unique GraphQL operation, the
 * DeepSeek tool loop, and the MCP/native Burp tools exposed to the model.
 */
public final class ChatCoordinator {
    public interface Listener {
        void onMessageAdded(ChatSession session, ChatMessage message);
        void onStreamStart(ChatSession session);
        void onStreamDelta(ChatSession session, String delta);
        void onStreamEnd(ChatSession session);
        void onStatus(ChatSession session, String status);
        void onError(ChatSession session, String error);
    }

    private static final int MAX_TOOL_ROUNDS = 6;

    private final MontoyaApi api;
    private final EClaudingConfig config;
    private final EClaudingStore store;
    private final McpClient mcp;
    private final NativeBurpTools nativeTools;
    private final DeepSeekClient deepSeek;
    private final ExecutorService executor;
    private final ExecutorService mcpExecutor;
    private final Map<String, ChatSession> sessions = new ConcurrentHashMap<>();
    private final Map<String, Object> sessionLocks = new ConcurrentHashMap<>();
    private final Map<String, AtomicBoolean> cancellations = new ConcurrentHashMap<>();

    private volatile Listener listener;
    private volatile EClaudingEngine engine;

    public ChatCoordinator(MontoyaApi api, EClaudingConfig config, EClaudingStore store, McpClient mcp) {
        this.api = api;
        this.config = config;
        this.store = store;
        this.mcp = mcp;
        this.nativeTools = new NativeBurpTools(api);
        this.deepSeek = new DeepSeekClient();
        this.executor = Executors.newFixedThreadPool(
                Math.max(2, Math.min(4, EClaudingConfig.defaultWorkers())), runnable -> {
                    Thread thread = new Thread(runnable, "eClauding-chat");
                    thread.setDaemon(true);
                    return thread;
                });
        this.mcpExecutor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "eClauding-mcp");
            thread.setDaemon(true);
            return thread;
        });
        this.sessions.putAll(store.loadChats());
    }

    public void setListener(Listener listener) { this.listener = listener; }

    void setEngine(EClaudingEngine engine) { this.engine = engine; }

    public ChatSession sessionFor(OperationRecord record) {
        return sessions.computeIfAbsent(record.key(),
                key -> new ChatSession(key, record.operationName() + " (" + record.operationType() + ")"));
    }

    public ChatSession newSession(OperationRecord record) {
        synchronized (lock(record)) {
            ChatSession existing = sessionFor(record);
            if (existing.busy()) return existing;
            ChatSession session = new ChatSession(record.key(),
                    record.operationName() + " (" + record.operationType() + ")");
            sessions.put(record.key(), session);
            saveQuietly(session);
            return session;
        }
    }

    public List<ChatSession> sessions() { return new ArrayList<>(sessions.values()); }

    public void cancel(OperationRecord record) {
        AtomicBoolean flag = cancellations.get(record.key());
        if (flag != null) flag.set(true);
    }

    public void deleteSession(String operationKey) {
        ChatSession session = sessions.remove(operationKey);
        if (session != null) session.markDeleted();
        AtomicBoolean flag = cancellations.get(operationKey);
        if (flag != null) {
            flag.set(true);
            cancellations.remove(operationKey, flag);
        }
        sessionLocks.remove(operationKey);
        try {
            store.deleteChat(operationKey);
        } catch (RuntimeException ignored) {
            // A persistence failure must not prevent deleting the operation.
        }
    }

    public void analyze(OperationRecord record, boolean force) {
        if (record == null || record.deleted()) return;
        ChatSession session = sessionFor(record);
        synchronized (lock(record)) {
            if (session.busy()) return;
            // Automatic analysis runs once per operation. Later traffic still
            // updates discovery/candidates, but it does not spend model tokens
            // on a new turn until the user asks (or uses Analyze/Send to
            // eClauding, which pass force=true).
            if (!force && session.size() > 0) return;
        }
        String prompt = buildAnalysisPrompt(record);
        send(record, prompt, true);
    }

    public void sendUserMessage(OperationRecord record, String text) {
        if (text == null || text.isBlank()) return;
        String message = text.trim();
        if (message.length() > 30_000) message = message.substring(0, 30_000) + "\n...<truncated>";
        send(record, message, false);
    }

    private void send(OperationRecord record, String prompt, boolean automatic) {
        if (record == null || record.deleted()) return;
        ChatSession session;
        synchronized (lock(record)) {
            // Resolve inside the lock: New chat may have replaced the session
            // while this send was waiting.
            session = sessionFor(record);
            if (session.busy()) {
                if (!automatic) {
                    emitError(session, "A response is already running for this operation. Stop it or wait.");
                }
                return;
            }
            session.setBusy(true);
        }
        AtomicBoolean cancelled = new AtomicBoolean(false);
        cancellations.put(record.key(), cancelled);
        ChatMessage userMessage = ChatMessage.user(prompt);
        session.add(userMessage);
        saveQuietly(session);
        emitMessage(session, userMessage);

        try {
            executor.submit(() -> {
                try {
                    runConversation(record, session, cancelled);
                } catch (InterruptedException e) {
                    emitError(session, "Stopped by user.");
                } catch (Exception e) {
                    // Closing a stalled SSE stream during cancellation surfaces
                    // as an IOException; report the user's action, not a
                    // misleading DeepSeek failure.
                    emitError(session, cancelled.get() ? "Stopped by user." : friendlyError(e));
                } finally {
                    // Remove the old token before releasing busy, otherwise a
                    // newly started turn could install a fresh cancellation
                    // flag that this finally block then deletes.
                    cancellations.remove(record.key(), cancelled);
                    session.setBusy(false);
                    saveQuietly(session);
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException e) {
            cancellations.remove(record.key(), cancelled);
            session.setBusy(false);
            emitError(session, "Chat is shutting down.");
        }
    }

    private void saveQuietly(ChatSession session) {
        if (session.deleted()) return;
        try {
            store.saveChat(session);
        } catch (RuntimeException e) {
            // Never call emitError here: persistence failure must not recurse
            // through another save attempt.
            Listener current = listener;
            if (current != null) current.onError(session,
                    "Could not persist chat: " + GraphQLRequest.redactSecrets(e.getMessage()));
        }
    }

    private void runConversation(OperationRecord record, ChatSession session, AtomicBoolean cancelled)
            throws Exception {
        if (!config.hasApiKey()) {
            String local = localAnalysis(record);
            ChatMessage message = ChatMessage.assistant(
                    "DeepSeek is not configured yet. Add your API key under eClauding > Settings to enable the full chat and MCP tool loop.\n\n"
                            + "Local analysis while you configure it:\n" + local);
            session.add(message);
            emitMessage(session, message);
            return;
        }

        List<JsonObject> messages = buildApiMessages(session);
        List<JsonObject> tools = toolDefinitions();
        for (int round = 0; round < MAX_TOOL_ROUNDS; round++) {
            checkCancelled(cancelled);
            emitStatus(session, round == 0 ? "Thinking..." : "Continuing with tool results...");
            emitStreamStart(session);
            DeepSeekClient.Result result;
            try {
                result = deepSeek.chat(
                        config.apiKey(), config.baseUrl(), config.model(), messages, tools,
                        new DeepSeekClient.StreamListener() {
                            @Override public void onText(String delta) { emitStreamDelta(session, delta); }
                            @Override public void onReasoning(String delta) { emitStatus(session, "Reasoning..."); }
                            @Override public void onToolCall(String name) { emitStatus(session, "Calling " + name + "..."); }
                        }, cancelled);
            } finally {
                emitStreamEnd(session);
            }
            checkCancelled(cancelled);

            if (result.hasToolCalls()) {
                if (!result.content().isBlank()) {
                    ChatMessage preamble = ChatMessage.assistant(result.content());
                    session.add(preamble);
                    emitMessage(session, preamble);
                }
                JsonObject assistant = new JsonObject();
                assistant.addProperty("role", "assistant");
                if (result.content().isBlank()) assistant.addProperty("content", "");
                else assistant.addProperty("content", result.content());
                JsonArray calls = new JsonArray();
                for (DeepSeekClient.ToolCall call : result.toolCalls()) {
                    JsonObject item = new JsonObject();
                    item.addProperty("id", call.id());
                    item.addProperty("type", "function");
                    JsonObject function = new JsonObject();
                    function.addProperty("name", call.name());
                    function.addProperty("arguments", call.arguments());
                    item.add("function", function);
                    calls.add(item);
                }
                assistant.add("tool_calls", calls);
                messages.add(assistant);

                for (DeepSeekClient.ToolCall call : result.toolCalls()) {
                    checkCancelled(cancelled);
                    emitStatus(session, "Running " + call.name() + "...");
                    String output = abbreviate(executeTool(record, call.name(), call.arguments()), 20_000);
                    ChatMessage toolMessage = ChatMessage.tool(call.name() + " -> " + abbreviate(output, 4000));
                    session.add(toolMessage);
                    emitMessage(session, toolMessage);
                    JsonObject tool = new JsonObject();
                    tool.addProperty("role", "tool");
                    tool.addProperty("tool_call_id", call.id());
                    tool.addProperty("content", output);
                    messages.add(tool);
                }
                continue;
            }

            String content = result.content().isBlank()
                    ? "(The model returned an empty response.)"
                    : result.content();
            ChatMessage assistant = ChatMessage.assistant(content);
            session.add(assistant);
            emitMessage(session, assistant);
            emitStatus(session, "Ready");
            return;
        }
        ChatMessage message = ChatMessage.error("Stopped after " + MAX_TOOL_ROUNDS + " tool rounds without a final answer.");
        session.add(message);
        emitMessage(session, message);
    }

    private List<JsonObject> buildApiMessages(ChatSession session) {
        List<JsonObject> messages = new ArrayList<>();
        messages.add(message("system", systemPrompt()));
        List<ChatMessage> history = new ArrayList<>();
        for (ChatMessage item : session.messages()) {
            if (item.role() == ChatMessage.Role.USER || item.role() == ChatMessage.Role.ASSISTANT) {
                history.add(item);
            }
        }
        // Keep the context bounded so a long investigation does not exceed the
        // model window and break the next turn.
        int start = Math.max(0, history.size() - 24);
        int chars = 0;
        List<JsonObject> selected = new ArrayList<>();
        for (int i = history.size() - 1; i >= start; i--) {
            ChatMessage item = history.get(i);
            String content = item.content();
            if (content.length() > 60_000) content = content.substring(0, 60_000) + "\n...<truncated>";
            chars += content.length();
            if (chars > 90_000 && !selected.isEmpty()) break;
            selected.add(0, message(item.role() == ChatMessage.Role.USER ? "user" : "assistant", content));
        }
        messages.addAll(selected);
        return messages;
    }

    private List<JsonObject> toolDefinitions() {
        List<JsonObject> tools = new ArrayList<>();
        java.util.LinkedHashSet<String> seen = new java.util.LinkedHashSet<>();
        if (mcp.isConnected()) {
            for (McpClient.McpTool tool : mcp.tools()) {
                JsonObject def = tool.toOpenAiTool();
                tools.add(def);
                String name = toolFunctionName(def);
                if (name != null) seen.add(name);
            }
        }
        for (JsonObject def : nativeTools.definitions()) {
            String name = toolFunctionName(def);
            if (name == null || seen.add(name)) tools.add(def);
        }
        return tools;
    }

    private static String toolFunctionName(JsonObject def) {
        if (def == null) return null;
        JsonObject fn = def.has("function") && def.get("function").isJsonObject()
                ? def.getAsJsonObject("function") : null;
        if (fn == null || !fn.has("name") || fn.get("name").isJsonNull()) return null;
        try {
            return fn.get("name").getAsString();
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private String executeTool(OperationRecord record, String name, String arguments) {
        String resolvedArguments = arguments;
        // /request defaults to the current operation's captured request when
        // the model (or a slash command) omits explicit content.
        if ("/request".equals(name)) {
            resolvedArguments = fillDefaultRequestContent(record, arguments);
        }
        if ("/history".equals(name)) {
            String output = historyScan(record, resolvedArguments);
            return GraphQLRequest.redactSecrets(output);
        }
        if ("/autoHelper".equals(name)) {
            String output = autoHelper(record, resolvedArguments);
            return GraphQLRequest.redactSecrets(output);
        }
        if ("/goal".equals(name)) {
            String output = goalFuzz(record, resolvedArguments);
            return GraphQLRequest.redactSecrets(output);
        }
        if ("/project".equals(name)) {
            String output = projectChat(record, resolvedArguments);
            return GraphQLRequest.redactSecrets(output);
        }

        String output = null;
        if (mcp.isConnected()) {
            for (McpClient.McpTool tool : mcp.tools()) {
                if (tool.name().equals(name)) {
                    output = mcp.callTool(name, resolvedArguments);
                    break;
                }
            }
        }
        if (output == null) output = nativeTools.execute(name, resolvedArguments);
        // Tool results are sent to an external model. Redact credentials and
        // common PII even when the tool is an arbitrary MCP tool.
        return GraphQLRequest.redactSecrets(output);
    }

    private String historyScan(OperationRecord record, String arguments) {
        if (record == null || record.base() == null) {
            return "No current operation selected.";
        }
        if (engine == null) {
            return "eClauding engine is not available.";
        }
        JsonObject args = parseArguments(arguments);
        int limit = Math.max(1, Math.min(2000, intArg(args, "limit", 300)));
        int maxSends = Math.max(1, Math.min(30, intArg(args, "max_sends", 20)));
        String contains = stringArg(args, "contains", "").toLowerCase(java.util.Locale.ROOT);

        List<burp.api.montoya.proxy.ProxyHttpRequestResponse> history;
        try {
            history = api.proxy().history();
        } catch (RuntimeException e) {
            return "Proxy history is unavailable: " + GraphQLRequest.redactSecrets(e.getMessage());
        }

        GraphQLSettings settings = engine.currentSettings();
        GraphQLRequest base = record.base();
        String opName = base.operationName() == null ? "" : base.operationName().toLowerCase(java.util.Locale.ROOT);
        String opNameRaw = base.operationName() == null ? "" : base.operationName();
        Map<String, String> baseVars = renderedVariables(base.variables());

        int scanned = 0;
        int pagesMatched = 0;
        int requestsSent = 0;
        int alreadyKnown = 0;
        Set<String> seenSignatures = new LinkedHashSet<>();
        Map<String, LinkedHashSet<String>> discoveredValues = new LinkedHashMap<>();
        List<String> sentSamples = new ArrayList<>();

        for (int i = history.size() - 1; i >= 0 && scanned < limit; i--) {
            burp.api.montoya.proxy.ProxyHttpRequestResponse item = history.get(i);
            if (item == null) continue;
            burp.api.montoya.http.message.requests.HttpRequest request = item.finalRequest() != null
                    ? item.finalRequest() : item.request();
            burp.api.montoya.http.message.responses.HttpResponse response = item.response();
            if (request == null) continue;
            scanned++;

            String reqBody = safeBody(request);
            String respBody = safeResponseBody(response);
            String reqUrl = safeUrl(request);
            if (!contains.isBlank() && !contains(reqUrl, reqBody, respBody, contains)) continue;

            boolean pageContainsOp = pageContainsOperation(opName, reqUrl, reqBody, respBody);
            if (!pageContainsOp) continue;
            pagesMatched++;

            // 1) Same-operation request with different variables -> capture/send.
            GraphQLRequest parsed = GraphQLRequest.parse(request, settings).orElse(null);
            if (parsed != null && parsed.sameOperation(base)) {
                Map<String, String> seenVars = renderedVariables(parsed.variables());
                collectVariableDiffs(baseVars, seenVars, discoveredValues);
                if (!parsed.bodySignature().equals(base.bodySignature())) {
                    burp.api.montoya.http.message.requests.HttpRequest candidateRequest = request;
                    String sig = requestSignature(candidateRequest);
                    if (seenSignatures.add(sig) && !record.hasEntrySignature(sig)) {
                        if (requestsSent < maxSends) {
                            Set<String> added = diffKeys(baseVars, seenVars);
                            boolean sent = engine.sendGeneratedRequest(record, candidateRequest, added, "Proxy history /history");
                            if (sent) {
                                requestsSent++;
                                if (sentSamples.size() < 10) sentSamples.add(describeVars(opNameRaw, seenVars, baseVars));
                            }
                        }
                    } else {
                        alreadyKnown++;
                    }
                }
            }

            // 2) Extract variable candidates from response JSON on any page
            //    containing this operation, and make requests for vars not in DB.
            List<Map<String, Object>> responseVarMaps = extractVariableMapsFromResponse(respBody, baseVars);
            for (Map<String, Object> candidateVars : responseVarMaps) {
                Map<String, Object> merged = new LinkedHashMap<>(base.variables());
                Set<String> added = new LinkedHashSet<>();
                for (Map.Entry<String, Object> ve : candidateVars.entrySet()) {
                    String k = ve.getKey();
                    Object v = ve.getValue();
                    if (k == null || k.isBlank() || v == null) continue;
                    String rendered = renderJsonValue(toJsonElement(v));
                    String baseValue = baseVars.get(k);
                    if (rendered != null && !rendered.isBlank() && (baseValue == null || !baseValue.equals(rendered))) {
                        merged.put(k, v);
                        added.add(k);
                        discoveredValues.computeIfAbsent(k, ignored -> new LinkedHashSet<>()).add(rendered);
                    }
                }
                if (added.isEmpty()) continue;
                burp.api.montoya.http.message.requests.HttpRequest candidateRequest;
                try {
                    candidateRequest = base.withVariables(merged);
                } catch (RuntimeException ex) {
                    continue;
                }
                if (candidateRequest == null) continue;
                String sig = requestSignature(candidateRequest);
                if (!seenSignatures.add(sig)) continue;
                if (record.hasEntrySignature(sig)) { alreadyKnown++; continue; }
                if (requestsSent >= maxSends) continue;
                boolean sent = engine.sendGeneratedRequest(record, candidateRequest, added, "Proxy history /history");
                if (sent) {
                    requestsSent++;
                    if (sentSamples.size() < 10) sentSamples.add(describeVars(opNameRaw, renderedVariables(merged), baseVars));
                }
            }
        }

        StringBuilder out = new StringBuilder();
        out.append("History scan for ").append(base.operationType()).append(' ')
                .append(base.operationName()).append(" (").append(base.host()).append(")\n");
        out.append("Scanned ").append(scanned).append(" history entr")
                .append(scanned == 1 ? "y" : "ies")
                .append(", ").append(pagesMatched).append(" page(s) contained the operation")
                .append(", sent ").append(requestsSent).append(" new request")
                .append(requestsSent == 1 ? "" : "s")
                .append(", ").append(alreadyKnown).append(" already in DB.\n");

        if (discoveredValues.isEmpty()) {
            out.append("No new variable values found in scanned responses/pages.");
        } else {
            out.append("Discovered variable values:\n");
            for (Map.Entry<String, LinkedHashSet<String>> entry : discoveredValues.entrySet()) {
                out.append("- ").append(entry.getKey()).append(": ");
                int shown = 0;
                for (String value : entry.getValue()) {
                    if (shown++ > 0) out.append(" | ");
                    if (shown > 6) { out.append("..."); break; }
                    out.append(GraphQLRequest.redactSecrets(value));
                }
                out.append('\n');
            }
        }
        if (!sentSamples.isEmpty()) {
            out.append("Sent requests:\n");
            for (String sample : sentSamples) out.append("- ").append(sample).append('\n');
        }
        if (requestsSent > 0) {
            out.append("New requests were sent and logged in eClauding for this operation.");
        } else if (!discoveredValues.isEmpty()) {
            out.append("New variable values were observed, but no new request was sent (already in DB, scope-limited, or send cap reached).");
        }
        return out.toString();
    }

    private static boolean pageContainsOperation(String opNameLower, String url, String reqBody, String respBody) {
        if (opNameLower == null || opNameLower.isBlank()) return false;
        if (containsIgnoreCase(url, opNameLower)) return true;
        if (containsIgnoreCase(reqBody, opNameLower)) return true;
        if (containsIgnoreCase(respBody, opNameLower)) return true;
        return false;
    }

    private static boolean containsIgnoreCase(String haystack, String needleLower) {
        if (haystack == null || haystack.isEmpty() || needleLower == null || needleLower.isBlank()) {
            return false;
        }
        // Fast path for an exact-case hit, then a scan that never allocates a
        // lowercase copy of the (potentially multi-megabyte) haystack.
        if (haystack.contains(needleLower)) return true;
        int n = needleLower.length();
        int limit = haystack.length() - n;
        for (int i = 0; i <= limit; i++) {
            if (haystack.regionMatches(true, i, needleLower, 0, n)) return true;
        }
        return false;
    }

    private static boolean contains(String url, String reqBody, String respBody, String needleLower) {
        return containsIgnoreCase(url, needleLower)
                || containsIgnoreCase(reqBody, needleLower)
                || containsIgnoreCase(respBody, needleLower);
    }

    private static String safeBody(burp.api.montoya.http.message.requests.HttpRequest request) {
        try { return request == null ? "" : request.bodyToString(); } catch (RuntimeException e) { return ""; }
    }

    private static String safeResponseBody(burp.api.montoya.http.message.responses.HttpResponse response) {
        try { return response == null ? "" : response.bodyToString(); } catch (RuntimeException e) { return ""; }
    }

    private static String safeUrl(burp.api.montoya.http.message.requests.HttpRequest request) {
        try { return request == null ? "" : request.url(); } catch (RuntimeException e) { return ""; }
    }

    private static String requestSignature(burp.api.montoya.http.message.requests.HttpRequest request) {
        try {
            return request.method() + " " + request.url() + "\n" + request.bodyToString();
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static Set<String> diffKeys(Map<String, String> baseVars, Map<String, String> seenVars) {
        Set<String> out = new LinkedHashSet<>();
        for (Map.Entry<String, String> e : seenVars.entrySet()) {
            String base = baseVars.get(e.getKey());
            if (base == null || !base.equals(e.getValue())) out.add(e.getKey());
        }
        return out;
    }

    private static List<Map<String, Object>> extractVariableMapsFromResponse(String body, Map<String, String> baseVars) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (body == null || body.isBlank()) return out;
        String trimmed = body.trim();
        if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return out;
        com.google.gson.JsonElement parsed;
        try {
            parsed = com.google.gson.JsonParser.parseString(trimmed);
        } catch (RuntimeException e) {
            return out;
        }
        collectCandidateVariableObjects(parsed, baseVars, out, 0);
        return out;
    }

    private static void collectCandidateVariableObjects(com.google.gson.JsonElement element,
                                                        Map<String, String> baseVars,
                                                        List<Map<String, Object>> out,
                                                        int depth) {
        if (element == null || element.isJsonNull() || depth > 8) return;
        if (element.isJsonObject()) {
            com.google.gson.JsonObject obj = element.getAsJsonObject();
            if (obj.has("variables") && obj.get("variables").isJsonObject()) {
                Map<String, Object> vars = jsonObjectToMap(obj.getAsJsonObject("variables"));
                if (!vars.isEmpty()) out.add(vars);
            }
            // Any object that overlaps with known base variable keys is a
            // candidate (e.g. response body contains user/role fields).
            int overlap = 0;
            for (String key : obj.keySet()) {
                if (baseVars.containsKey(key)) overlap++;
            }
            if (overlap > 0) {
                Map<String, Object> vars = jsonObjectToMap(obj);
                vars.keySet().retainAll(baseVars.keySet());
                // also keep keys that look like plausible extra vars if at least
                // one base key overlapped
                for (Map.Entry<String, com.google.gson.JsonElement> e : obj.entrySet()) {
                    if (!vars.containsKey(e.getKey()) && isPlausibleVariableKey(e.getKey())) {
                        vars.put(e.getKey(), jsonElementToObject(e.getValue()));
                    }
                }
                if (!vars.isEmpty()) out.add(vars);
            }
            for (Map.Entry<String, com.google.gson.JsonElement> e : obj.entrySet()) {
                collectCandidateVariableObjects(e.getValue(), baseVars, out, depth + 1);
            }
        } else if (element.isJsonArray()) {
            for (com.google.gson.JsonElement child : element.getAsJsonArray()) {
                collectCandidateVariableObjects(child, baseVars, out, depth + 1);
            }
        }
    }

    private static boolean isPlausibleVariableKey(String key) {
        if (key == null || key.isBlank() || key.length() > 64) return false;
        for (int i = 0; i < key.length(); i++) {
            char c = key.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '_' || c == '$' || c == '-')) return false;
        }
        // Avoid common response envelope keys
        String k = key.toLowerCase(java.util.Locale.ROOT);
        return !(k.equals("data") || k.equals("errors") || k.equals("extensions")
                || k.equals("status") || k.equals("message") || k.equals("code")
                || k.equals("path") || k.equals("locations") || k.equals("timestamp"));
    }

    private static Map<String, Object> jsonObjectToMap(com.google.gson.JsonObject obj) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (obj == null) return out;
        for (Map.Entry<String, com.google.gson.JsonElement> e : obj.entrySet()) {
            out.put(e.getKey(), jsonElementToObject(e.getValue()));
        }
        return out;
    }

    private static Object jsonElementToObject(com.google.gson.JsonElement el) {
        if (el == null || el.isJsonNull()) return null;
        if (el.isJsonPrimitive()) {
            com.google.gson.JsonPrimitive p = el.getAsJsonPrimitive();
            if (p.isBoolean()) return p.getAsBoolean();
            if (p.isNumber()) return p.getAsNumber();
            return p.getAsString();
        }
        if (el.isJsonArray()) {
            List<Object> list = new ArrayList<>();
            for (com.google.gson.JsonElement child : el.getAsJsonArray()) list.add(jsonElementToObject(child));
            return list;
        }
        if (el.isJsonObject()) {
            return jsonObjectToMap(el.getAsJsonObject());
        }
        return el.toString();
    }

    private static com.google.gson.JsonElement toJsonElement(Object value) {
        return com.google.gson.JsonParser.parseString(new com.google.gson.Gson().toJson(value));
    }

    private static void collectVariableDiffs(Map<String, String> baseVars, Map<String, String> seenVars,
                                             Map<String, LinkedHashSet<String>> out) {
        for (Map.Entry<String, String> entry : seenVars.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();
            if (value == null || value.isBlank()) continue;
            String baseValue = baseVars.get(key);
            if (baseValue == null || !baseValue.equals(value)) {
                out.computeIfAbsent(key, ignored -> new LinkedHashSet<>()).add(value);
            }
        }
    }

    private static String renderJsonValue(com.google.gson.JsonElement value) {
        if (value == null || value.isJsonNull()) return "null";
        if (value.isJsonPrimitive()) return value.getAsJsonPrimitive().toString();
        String json = value.toString();
        return json.length() > 300 ? json.substring(0, 300) + "..." : json;
    }

    private static Map<String, String> renderedVariables(Map<String, Object> variables) {
        Map<String, String> out = new LinkedHashMap<>();
        if (variables == null) return out;
        for (Map.Entry<String, Object> entry : variables.entrySet()) {
            try {
                out.put(entry.getKey(), renderJsonValue(toJsonElement(entry.getValue())));
            } catch (RuntimeException e) {
                out.put(entry.getKey(), String.valueOf(entry.getValue()));
            }
        }
        return out;
    }

    private static String describeVars(String opName, Map<String, String> seenVars, Map<String, String> baseVars) {
        StringBuilder sb = new StringBuilder();
        sb.append(opName == null ? "operation" : opName);
        List<String> diffs = new ArrayList<>();
        for (Map.Entry<String, String> e : seenVars.entrySet()) {
            String base = baseVars.get(e.getKey());
            if (base == null || !base.equals(e.getValue())) {
                diffs.add(e.getKey() + "=" + GraphQLRequest.redactSecrets(e.getValue()));
            }
        }
        if (!diffs.isEmpty()) {
            sb.append(" [");
            for (int i = 0; i < Math.min(5, diffs.size()); i++) {
                if (i > 0) sb.append(", ");
                sb.append(diffs.get(i));
            }
            if (diffs.size() > 5) sb.append(", ...");
            sb.append("]");
        }
        return sb.toString();
    }

    private static JsonObject parseArguments(String arguments) {
        try {
            if (arguments == null || arguments.isBlank()) return new JsonObject();
            com.google.gson.JsonElement el = com.google.gson.JsonParser.parseString(arguments);
            return el.isJsonObject() ? el.getAsJsonObject() : new JsonObject();
        } catch (RuntimeException ignored) {
            return new JsonObject();
        }
    }

    private static int intArg(JsonObject args, String name, int fallback) {
        try {
            com.google.gson.JsonElement el = args.get(name);
            return el == null || el.isJsonNull() ? fallback : el.getAsInt();
        } catch (RuntimeException ignored) {
            return fallback;
        }
    }

    private static String stringArg(JsonObject args, String name, String fallback) {
        try {
            com.google.gson.JsonElement el = args.get(name);
            if (el == null || el.isJsonNull()) return fallback;
            if (el.isJsonPrimitive()) return el.getAsString();
            return el.toString();
        } catch (RuntimeException ignored) {
            return fallback;
        }
    }

    private String autoHelper(OperationRecord record, String arguments) {
        if (record == null || record.base() == null) {
            return "No current operation selected.";
        }
        if (engine == null) {
            return "eClauding engine is not available.";
        }
        JsonObject args = parseArguments(arguments);
        int maxPerVar = Math.max(1, Math.min(20, intArg(args, "max_per_var", 5)));
        int maxTotal = Math.max(1, Math.min(60, intArg(args, "max_total", 30)));

        GraphQLRequest base = record.base();
        burp.api.montoya.http.message.requests.HttpRequest baseRequest = base.request();
        if (baseRequest == null) return "Selected operation has no base request.";

        // Baseline: use last entry response if available, otherwise send base.
        burp.api.montoya.http.message.responses.HttpResponse baselineResponse = null;
        OperationEntry last = record.lastEntry();
        if (last != null && last.response() != null) {
            baselineResponse = last.response();
        } else {
            burp.api.montoya.http.message.HttpRequestResponse baseRr = sendForFuzz(record, baseRequest);
            if (baseRr != null) baselineResponse = baseRr.response();
        }
        int baselineStatus = baselineResponse == null ? -1 : baselineResponse.statusCode();
        String baselineBody = baselineResponse == null ? "" : baselineResponse.bodyToString();
        int baselineLen = baselineBody.length();

        // Gather variable candidates from ALL operations.
        Map<String, LinkedHashSet<String>> pool = new LinkedHashMap<>();
        for (OperationRecord other : engine.records()) {
            if (other == null) continue;
            collectVarsFromRecord(other, pool);
        }
        // Also include current base variables so we have keys.
        for (Map.Entry<String, Object> e : base.variables().entrySet()) {
            pool.computeIfAbsent(e.getKey(), k -> new LinkedHashSet<>()).add(renderJsonValue(toJsonElement(e.getValue())));
        }

        if (pool.isEmpty()) {
            return "No variables discovered across operations to fuzz.";
        }

        int sent = 0;
        int issues = 0;
        int diffs = 0;
        int verifyCalls = 0;
        final int MAX_VERIFY_CALLS = 10;
        List<String> issueSummaries = new ArrayList<>();
        List<String> diffSummaries = new ArrayList<>();

        Map<String, String> baseVarsRendered = renderedVariables(base.variables());
        Set<String> triedSigs = new LinkedHashSet<>();

        outer:
        for (Map.Entry<String, LinkedHashSet<String>> entry : pool.entrySet()) {
            String key = entry.getKey();
            int perVar = 0;
            for (String value : entry.getValue()) {
                if (sent >= maxTotal) break outer;
                if (perVar >= maxPerVar) break;
                String baseVal = baseVarsRendered.get(key);
                if (baseVal != null && baseVal.equals(value)) continue;
                Object parsedValue = parseFuzzValue(value);
                Map<String, Object> merged = new LinkedHashMap<>(base.variables());
                merged.put(key, parsedValue);
                burp.api.montoya.http.message.requests.HttpRequest fuzzRequest;
                try {
                    fuzzRequest = base.withVariables(merged);
                } catch (RuntimeException ex) {
                    continue;
                }
                String sig = requestSignature(fuzzRequest);
                if (!triedSigs.add(sig)) continue;
                if (record.hasEntrySignature(sig)) continue;

                burp.api.montoya.http.message.HttpRequestResponse rr = sendForFuzz(record, fuzzRequest);
                sent++;
                perVar++;
                if (rr == null || rr.response() == null) continue;

                burp.api.montoya.http.message.responses.HttpResponse resp = rr.response();
                int status = resp.statusCode();
                String body = resp.bodyToString();
                int len = body.length();

                boolean interesting = isInterestingDiff(baselineStatus, baselineLen, baselineBody, status, len, body, key, value);
                if (!interesting) continue;
                diffs++;
                String summary = key + "=" + GraphQLRequest.redactSecrets(value)
                        + " -> HTTP " + status + " (" + len + "B, baseline " + baselineStatus + "/" + baselineLen + "B)";
                if (diffSummaries.size() < 15) diffSummaries.add(summary);

                if (looksLikeBug(baselineStatus, baselineLen, baselineBody, status, len, body, key, value)) {
                    if (verifyCalls >= MAX_VERIFY_CALLS) {
                        if (diffSummaries.size() < 15) {
                            diffSummaries.set(diffSummaries.size() - 1, summary + " | DeepSeek: skipped (verification limit reached)");
                        }
                    } else {
                        verifyCalls++;
                        DeepSeekVerify verdict = verifyWithDeepSeek(base, baselineStatus, baselineLen, baselineBody,
                                fuzzRequest.toString(), status, len, body, key, value);
                        if (verdict.confirmed) {
                            boolean reported = reportFuzzIssue(base, rr, key, value, baselineStatus, baselineLen, status, len, verdict.reason);
                            if (reported) {
                                issues++;
                                if (issueSummaries.size() < 10) issueSummaries.add(summary + " | DeepSeek: " + verdict.reason);
                            }
                        } else if (!diffSummaries.isEmpty()) {
                            int lastIdx = diffSummaries.size() - 1;
                            diffSummaries.set(lastIdx, diffSummaries.get(lastIdx) + " | DeepSeek: not confirmed - " + verdict.reason);
                        }
                    }
                }
            }
        }

        StringBuilder out = new StringBuilder();
        out.append("autoHelper fuzz for ").append(base.operationType()).append(' ')
                .append(base.operationName()).append(" (").append(base.host()).append(")\n");
        out.append("Baseline: HTTP ").append(baselineStatus).append(" (").append(baselineLen).append("B)\n");
        out.append("Variable pool: ").append(pool.size()).append(" key(s) from ").append(engine.records().size()).append(" operation(s)\n");
        out.append("Sent ").append(sent).append(" fuzz request(s), ").append(diffs).append(" interesting difference(s), ")
                .append(verifyCalls).append(" DeepSeek verification(s), ")
                .append(issues).append(" confirmed scanner issue(s) reported (only DeepSeek 100% confirmed).\n");
        if (!diffSummaries.isEmpty()) {
            out.append("Differences:\n");
            for (String d : diffSummaries) out.append("- ").append(d).append('\n');
        }
        if (!issueSummaries.isEmpty()) {
            out.append("Reported issues:\n");
            for (String s : issueSummaries) out.append("- ").append(s).append('\n');
        }
        if (sent == 0) out.append("No fuzz requests were sent (all candidates already in DB or out of scope).\n");
        return out.toString();
    }

    private burp.api.montoya.http.message.HttpRequestResponse sendForFuzz(OperationRecord record,
                                                                          burp.api.montoya.http.message.requests.HttpRequest request) {
        return engine.sendGeneratedRequestWithResponse(record, request, Set.of(), "eClauding /autoHelper");
    }

    private void collectVarsFromRecord(OperationRecord other, Map<String, LinkedHashSet<String>> pool) {
        GraphQLRequest base = other.base();
        if (base != null) {
            for (Map.Entry<String, Object> e : base.variables().entrySet()) {
                if (e.getKey() == null) continue;
                pool.computeIfAbsent(e.getKey(), k -> new LinkedHashSet<>()).add(renderJsonValue(toJsonElement(e.getValue())));
            }
        }
        GraphQLDiscovery.Result disc = other.discovery();
        if (disc != null && disc.variableSamples() != null) {
            for (Map.Entry<String, List<String>> e : disc.variableSamples().entrySet()) {
                if (e.getKey() == null || e.getValue() == null) continue;
                LinkedHashSet<String> set = pool.computeIfAbsent(e.getKey(), k -> new LinkedHashSet<>());
                for (String v : e.getValue()) if (v != null && !v.isBlank()) set.add(v);
            }
        }
    }

    private static Object parseFuzzValue(String value) {
        if (value == null) return null;
        String t = value.trim();
        if (t.equals("null")) return null;
        if (t.equals("true")) return Boolean.TRUE;
        if (t.equals("false")) return Boolean.FALSE;
        try {
            if (t.matches("-?\\d+")) return Long.parseLong(t);
            if (t.matches("-?\\d+\\.\\d+")) return Double.parseDouble(t);
        } catch (RuntimeException ignored) { }
        if ((t.startsWith("{") && t.endsWith("}")) || (t.startsWith("[") && t.endsWith("]"))) {
            try { return com.google.gson.JsonParser.parseString(t); } catch (RuntimeException ignored) { }
        }
        if (t.length() >= 2 && t.startsWith("\"") && t.endsWith("\"")) {
            try { return com.google.gson.JsonParser.parseString(t).getAsString(); } catch (RuntimeException ignored) { }
        }
        return t;
    }


    private String goalFuzz(OperationRecord record, String arguments) {
        if (record == null || record.base() == null) {
            return "No current operation selected.";
        }
        if (engine == null) {
            return "eClauding engine not available for goal fuzzing.";
        }
        JsonObject args = parseArguments(arguments);
        String target = stringArg(args, "target", "");
        if (target.isBlank()) target = stringArg(args, "goal", "");
        if (target.isBlank()) target = stringArg(args, "find", "");
        if (target.isBlank()) target = stringArg(args, "search", "");
        if (target.isBlank()) target = stringArg(args, "contains", "");
        if (target.isBlank()) target = stringArg(args, "value", "");
        if (target.isBlank()) {
            return "The /goal tool requires a 'target' string to search for in responses.";
        }
        String variablesRaw = stringArg(args, "variables", "");
        if (variablesRaw.isBlank()) variablesRaw = stringArg(args, "data", "");
        if (variablesRaw.isBlank()) variablesRaw = stringArg(args, "vars", "");
        if (variablesRaw.isBlank()) variablesRaw = stringArg(args, "overrides", "");
        if (variablesRaw.isBlank()) variablesRaw = stringArg(args, "fixed", "");
        Map<String, Object> fixedOverrides = parseGoalVariables(variablesRaw);
        int maxRequests = intArg(args, "max_requests", 0);
        if (maxRequests <= 0) maxRequests = intArg(args, "max_total", 0);
        if (maxRequests <= 0) maxRequests = intArg(args, "max", 0);
        if (maxRequests <= 0) maxRequests = 200;
        maxRequests = Math.max(1, Math.min(maxRequests, 1000));
        int maxPerVar = Math.max(1, Math.min(intArg(args, "max_per_var", 10), 50));

        GraphQLRequest base = record.base();
        burp.api.montoya.http.message.requests.HttpRequest baseRequest = base.request();
        burp.api.montoya.http.message.responses.HttpResponse baselineResponse = null;
        OperationEntry last = record.lastEntry();
        if (last != null && last.response() != null && requestSignature(last.request()).equals(requestSignature(baseRequest))) {
            baselineResponse = last.response();
        } else {
            burp.api.montoya.http.message.HttpRequestResponse baseRr = sendForFuzz(record, baseRequest);
            if (baseRr != null) baselineResponse = baseRr.response();
        }

        StringBuilder out = new StringBuilder();
        out.append("/goal fuzz for ").append(base.operationName()).append('\n');
        out.append("Target: ").append(target).append('\n');
        if (!fixedOverrides.isEmpty()) {
            out.append("Fixed overrides: ").append(GraphQLRequest.redactSecrets(renderJsonValue(toJsonElement(fixedOverrides)))).append('\n');
        }
        out.append("max_requests=").append(maxRequests).append(", max_per_var=").append(maxPerVar).append('\n');
        if (baselineResponse != null) {
            out.append("Baseline: status=").append(baselineResponse.statusCode())
                    .append(" len=").append(baselineResponse.bodyToString().length()).append('\n');
            if (responseContainsTarget(baselineResponse, target)) {
                out.append("\nFOUND in baseline response. No fuzzing needed.\n");
                appendGoalResponseSnippet(out, baselineResponse, target);
                return out.toString();
            }
        } else {
            out.append("Baseline: unavailable\n");
        }

        Map<String, LinkedHashSet<String>> pool = new LinkedHashMap<>();
        for (OperationRecord other : engine.records()) {
            collectVarsFromRecord(other, pool);
        }
        collectVarsFromRecord(record, pool);

        Map<String, String> baseVars = renderedVariables(base.variables());
        for (String k : fixedOverrides.keySet()) {
            pool.computeIfAbsent(k, ignored -> new LinkedHashSet<>());
        }

        int sent = 0;
        List<String> triedSummaries = new ArrayList<>();

        if (!fixedOverrides.isEmpty()) {
            GoalHit hit = tryGoalRequest(record, base, baseVars, fixedOverrides, null, null, target);
            sent++;
            if (hit != null) {
                out.append("\nFOUND after ").append(sent).append(" request(s) using fixed overrides.\n");
                appendGoalHit(out, hit, target);
                return out.toString();
            }
            triedSummaries.add("fixed overrides only -> not found");
        }

        for (Map.Entry<String, LinkedHashSet<String>> e : pool.entrySet()) {
            if (sent >= maxRequests) break;
            if (isCancelled(record)) {
                out.append("\nStopped by user after ").append(sent).append(" request(s).\n");
                return out.toString();
            }
            String varName = e.getKey();
            if (fixedOverrides.containsKey(varName)) {
                continue;
            }
            LinkedHashSet<String> candidates = e.getValue();

            LinkedHashSet<String> values = new LinkedHashSet<>();
            values.addAll(candidates);

            int perVar = 0;
            for (String value : values) {
                if (sent >= maxRequests) break;
                if (perVar >= maxPerVar) break;
                if (isCancelled(record)) {
                    out.append("\nStopped by user after ").append(sent).append(" request(s).\n");
                    return out.toString();
                }
                String current = baseVars.get(varName);
                if (current != null && current.equals(value) && fixedOverrides.containsKey(varName)
                        && fixedOverrides.size() == 1 && pool.size() <= 1) {
                    continue;
                }
                GoalHit hit = tryGoalRequest(record, base, baseVars, fixedOverrides, varName, value, target);
                sent++;
                perVar++;
                if (hit != null) {
                    out.append("\nFOUND after ").append(sent).append(" request(s).\n");
                    out.append("Matched variable: ").append(varName).append(" = ")
                            .append(GraphQLRequest.redactSecrets(abbreviate(value, 200))).append('\n');
                    appendGoalHit(out, hit, target);
                    return out.toString();
                }
            }
            if (perVar > 0) {
                triedSummaries.add(varName + ": tried " + perVar + " value(s)");
            }
        }

        out.append("\nNot found after ").append(sent).append(" request(s).\n");
        if (triedSummaries.isEmpty()) {
            out.append("No variable candidates were available to fuzz. Provide 'variables' overrides or capture more traffic.\n");
        } else {
            int shown = 0;
            for (String s : triedSummaries) {
                if (shown >= 20) { out.append("- ...\n"); break; }
                out.append("- ").append(s).append('\n');
                shown++;
            }
        }
        out.append("Tip: increase max_requests/max_per_var, provide more specific fixed variables, or refine the target string.\n");
        return out.toString();
    }

    private GoalHit tryGoalRequest(OperationRecord record, GraphQLRequest base,
                                   Map<String, String> baseVars, Map<String, Object> fixedOverrides,
                                   String fuzzVar, String fuzzValue, String target) {
        try {
            Map<String, Object> merged = new LinkedHashMap<>();
            for (Map.Entry<String, String> e : baseVars.entrySet()) {
                merged.put(e.getKey(), parseFuzzValue(e.getValue()));
            }
            for (Map.Entry<String, Object> e : base.variables().entrySet()) {
                merged.putIfAbsent(e.getKey(), e.getValue());
            }
            for (Map.Entry<String, Object> e : fixedOverrides.entrySet()) {
                if (e.getKey() != null) merged.put(e.getKey(), e.getValue());
            }
            if (fuzzVar != null) {
                merged.put(fuzzVar, parseFuzzValue(fuzzValue));
            }
            burp.api.montoya.http.message.requests.HttpRequest fuzzRequest = base.withVariables(merged);
            burp.api.montoya.http.message.HttpRequestResponse rr = sendForFuzz(record, fuzzRequest);
            if (rr == null || rr.response() == null) return null;
            burp.api.montoya.http.message.responses.HttpResponse resp = rr.response();
            if (responseContainsTarget(resp, target)) {
                return new GoalHit(fuzzRequest, resp, merged);
            }
        } catch (RuntimeException ignored) {
        }
        return null;
    }

    private static boolean responseContainsTarget(burp.api.montoya.http.message.responses.HttpResponse response, String target) {
        if (response == null || target == null || target.isEmpty()) return false;
        try {
            String body = response.bodyToString();
            if (body != null && body.contains(target)) return true;
        } catch (RuntimeException ignored) { }
        try {
            String full = response.toString();
            if (full != null && full.contains(target)) return true;
        } catch (RuntimeException ignored) { }
        return false;
    }

    private static void appendGoalHit(StringBuilder out, GoalHit hit, String target) {
        burp.api.montoya.http.message.responses.HttpResponse resp = hit.response;
        out.append("Status: ").append(resp.statusCode()).append('\n');
        out.append("Body length: ").append(resp.bodyToString().length()).append('\n');
        out.append("Variables: ").append(GraphQLRequest.redactSecrets(renderJsonValue(toJsonElement(hit.variables)))).append('\n');
        appendGoalResponseSnippet(out, resp, target);
    }

    private static void appendGoalResponseSnippet(StringBuilder out, burp.api.montoya.http.message.responses.HttpResponse response, String target) {
        String body = "";
        try { body = response.bodyToString(); } catch (RuntimeException ignored) { }
        int idx = body.indexOf(target);
        if (idx < 0) {
            try {
                String full = response.toString();
                idx = full.indexOf(target);
                if (idx >= 0) body = full;
            } catch (RuntimeException ignored) { }
        }
        if (idx >= 0) {
            int from = Math.max(0, idx - 120);
            int to = Math.min(body.length(), idx + target.length() + 120);
            String snippet = body.substring(from, to).replace('\n', ' ').replace('\r', ' ');
            out.append("Snippet: ").append(GraphQLRequest.redactSecrets(snippet)).append('\n');
        }
    }

    private static Map<String, Object> parseGoalVariables(String raw) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (raw == null) return out;
        String t = raw.trim();
        if (t.isEmpty()) return out;
        if (t.startsWith("{")) {
            try {
                JsonElement el = JsonParser.parseString(t);
                if (el != null && el.isJsonObject()) {
                    for (Map.Entry<String, JsonElement> e : el.getAsJsonObject().entrySet()) {
                        if (e.getKey() != null) out.put(e.getKey(), jsonElementToObject(e.getValue()));
                    }
                    return out;
                }
            } catch (RuntimeException ignored) { }
        }
        String[] parts = t.split("[,;\\n]+");
        for (String part : parts) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            int eq = p.indexOf('=');
            if (eq <= 0) eq = p.indexOf(':');
            if (eq <= 0) continue;
            String key = p.substring(0, eq).trim();
            String value = p.substring(eq + 1).trim();
            if (key.isEmpty()) continue;
            out.put(key, parseFuzzValue(value));
        }
        return out;
    }

    private static final class GoalHit {
        final burp.api.montoya.http.message.requests.HttpRequest request;
        final burp.api.montoya.http.message.responses.HttpResponse response;
        final Map<String, Object> variables;

        GoalHit(burp.api.montoya.http.message.requests.HttpRequest request,
                burp.api.montoya.http.message.responses.HttpResponse response,
                Map<String, Object> variables) {
            this.request = request;
            this.response = response;
            this.variables = variables;
        }
    }
    private static boolean isInterestingDiff(int bStatus, int bLen, String bBody,
                                             int status, int len, String body,
                                             String key, String value) {
        if (status != bStatus) return true;
        if (bLen < 0 || len < 0) return false;
        int diff = Math.abs(len - bLen);
        if (diff > Math.max(50, bLen / 10)) return true;
        if (body != null && bBody != null && !body.equals(bBody)) {
            // body changed - interesting if it contains new keys/values or differs meaningfully
            if (diff > 10) return true;
            if (!body.equals(bBody) && (status >= 200 && status < 400)) return true;
        }
        return false;
    }

    private static boolean looksLikeBug(int bStatus, int bLen, String bBody,
                                       int status, int len, String body,
                                       String key, String value) {
        // Auth/IDOR-ish: baseline denied, fuzz got success
        if ((bStatus == 401 || bStatus == 403) && status >= 200 && status < 300) return true;
        // Error became success with different data
        if (bStatus >= 400 && status >= 200 && status < 300 && len > 0 && Math.abs(len - bLen) > 30) return true;
        // Significant data change in success response
        if (status >= 200 && status < 300 && bStatus >= 200 && bStatus < 300) {
            int diff = Math.abs(len - bLen);
            if (diff > Math.max(100, bLen / 5)) return true;
        }
        // Server error introduced
        if (status >= 500 && bStatus < 500) return true;
        return false;
    }

    private static final class DeepSeekVerify {
        final boolean confirmed;
        final String reason;

        DeepSeekVerify(boolean confirmed, String reason) {
            this.confirmed = confirmed;
            this.reason = reason;
        }
    }

    /**
     * Asks DeepSeek to compare the baseline request/response against the fuzzed
     * one and only confirm a real bug when it is 100% sure. Falls back to a
     * neutral verdict when DeepSeek is not configured or fails, so the fuzzing
     * loop never breaks - it just reports nothing extra.
     */
    private DeepSeekVerify verifyWithDeepSeek(GraphQLRequest base, int bStatus, int bLen, String bBody,
                                              String fuzzRequest, int status, int len, String body,
                                              String key, String value) {
        if (!config.hasApiKey()) {
            return new DeepSeekVerify(false, "DeepSeek not configured, skipping verification");
        }
        try {
            List<JsonObject> messages = new ArrayList<>();
            messages.add(message("system",
                    "You are a strict application security verifier. You are given a baseline GraphQL request/response "
                    + "and a fuzzed variant of the same request. Decide whether the difference is a REAL security bug "
                    + "(e.g. IDOR, authorization bypass, data exposure, injection, broken access control).\n"
                    + "Rules:\n"
                    + "- Answer only with a single JSON object, no markdown, no extra text.\n"
                    + "- Format: {\"confirmed\": true|false, \"confidence\": 0-100, \"reason\": \"short explanation\"}.\n"
                    + "- Set confirmed=true ONLY if you are 100% sure it is a real, exploitable security issue.\n"
                    + "- If it is just cosmetic, expected behaviour, a generic error page, noise, or you are not certain, "
                    + "set confirmed=false and explain briefly."));
            messages.add(message("user",
                    "Operation: " + base.operationName() + "\n"
                    + "Variable being fuzzed: " + key + " = " + GraphQLRequest.redactSecrets(String.valueOf(value)) + "\n\n"
                    + "BASELINE REQUEST:\n" + GraphQLRequest.redactSecrets(base.request() == null ? "" : base.request().toString()) + "\n"
                    + "BASELINE RESPONSE: HTTP " + bStatus + " (" + bLen + " bytes)\n"
                    + abbreviateForPrompt(GraphQLRequest.redactSecrets(bBody == null ? "" : bBody)) + "\n\n"
                    + "FUZZED REQUEST:\n" + GraphQLRequest.redactSecrets(fuzzRequest == null ? "" : fuzzRequest) + "\n"
                    + "FUZZED RESPONSE: HTTP " + status + " (" + len + " bytes)\n"
                    + abbreviateForPrompt(GraphQLRequest.redactSecrets(body == null ? "" : body))));

            DeepSeekClient.Result result = deepSeek.chat(config.apiKey(), config.baseUrl(), config.model(),
                    messages, null, new DeepSeekClient.StreamListener() {
                        @Override public void onText(String delta) { }
                        @Override public void onReasoning(String delta) { }
                        @Override public void onToolCall(String name) { }
                    }, new java.util.concurrent.atomic.AtomicBoolean(false));
            return parseVerifyResult(result.content());
        } catch (Exception e) {
            return new DeepSeekVerify(false, "verification error: " + abbreviateForPrompt(String.valueOf(e.getMessage())));
        }
    }

    private static DeepSeekVerify parseVerifyResult(String content) {
        String raw = content == null ? "" : content.trim();
        int start = raw.indexOf('{');
        int end = raw.lastIndexOf('}');
        if (start >= 0 && end > start) raw = raw.substring(start, end + 1);
        try {
            JsonObject obj = JsonParser.parseString(raw).getAsJsonObject();
            boolean confirmed = obj.has("confirmed") && obj.get("confirmed").isJsonPrimitive()
                    && obj.get("confirmed").getAsBoolean();
            int confidence = obj.has("confidence") && obj.get("confidence").isJsonPrimitive()
                    ? obj.get("confidence").getAsInt() : 0;
            String reason = obj.has("reason") && obj.get("reason").isJsonPrimitive()
                    ? obj.get("reason").getAsString() : "no reason given";
            if (!confirmed) return new DeepSeekVerify(false, reason);
            if (confidence < 100) {
                return new DeepSeekVerify(false, "not 100% sure (confidence " + confidence + "): " + reason);
            }
            return new DeepSeekVerify(true, reason);
        } catch (RuntimeException e) {
            return new DeepSeekVerify(false, "unparsable DeepSeek answer: " + abbreviateForPrompt(raw));
        }
    }

    private static String abbreviateForPrompt(String s) {
        if (s == null) return "";
        return s.length() <= 4000 ? s : s.substring(0, 4000) + "\n... (truncated)";
    }

    private boolean reportFuzzIssue(GraphQLRequest base, burp.api.montoya.http.message.HttpRequestResponse rr,
                                    String key, String value, int bStatus, int bLen, int status, int len,
                                    String deepSeekReason) {
        try {
            String name = "eClauding /autoHelper: confirmed variable fuzz issue in " + base.operationName();
            String detail = "Fuzzing variable <b>" + htmlEscape(key) + "</b> with value <code>"
                    + htmlEscape(GraphQLRequest.redactSecrets(String.valueOf(value)))
                    + "</code> on operation <b>" + htmlEscape(base.operationName()) + "</b> produced a different response.<br>"
                    + "Baseline: HTTP " + bStatus + " (" + bLen + " bytes)<br>"
                    + "Fuzzed: HTTP " + status + " (" + len + " bytes)<br>"
                    + "DeepSeek verification: <b>CONFIRMED (100% confidence requested)</b><br>"
                    + "<pre>" + htmlEscape(GraphQLRequest.redactSecrets(deepSeekReason == null ? "" : deepSeekReason)) + "</pre>";
            String remediation = "Validate authorization and input handling for the affected variable. Ensure responses do not expose unauthorized data. Confirm the DeepSeek assessment manually before reporting externally.";
            String baseUrl = base.request() == null ? "" : base.request().url();
            burp.api.montoya.scanner.audit.issues.AuditIssue issue = burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue(
                    name,
                    detail,
                    remediation,
                    baseUrl,
                    burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.INFORMATION,
                    burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.FIRM,
                    "eClauding /autoHelper fuzzed GraphQL variables and DeepSeek verified the response difference as a likely real issue.",
                    "Manually confirm the issue and apply appropriate access control and validation.",
                    burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.MEDIUM,
                    rr);
            api.siteMap().add(issue);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static String htmlEscape(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static String fillDefaultRequestContent(OperationRecord record, String arguments) {
        JsonObject object;
        try {
            object = arguments == null || arguments.isBlank()
                    ? new JsonObject() : JsonParser.parseString(arguments).getAsJsonObject();
        } catch (RuntimeException ignored) {
            return arguments;
        }
        JsonElement content = object.get("content");
        if (content != null && !content.isJsonNull() && !content.getAsString().isBlank()) {
            return arguments;
        }
        if (record == null || record.base() == null || record.base().request() == null) {
            return arguments;
        }
        object.addProperty("content", record.base().request().toString());
        return object.toString();
    }

    private String systemPrompt() {
        String mcpStatus = mcp.isConnected()
                ? "Built-in MCP tools are connected (" + mcp.serverName() + ")."
                : "Built-in MCP is not connected; native Burp fallback tools are available.";
        return """
                You are eClauding, a senior GraphQL security analyst embedded in Burp Suite.
                You help test GraphQL operations that the user is authorized to test.
                Be concrete, evidence-driven, and concise. Prefer showing exact requests, variables,
                and expected indicators over generic advice.

                Safety rules:
                - Never claim a request was sent unless a tool result says it was.
                - Ask before sending destructive mutations or high-volume traffic, unless the user
                explicitly requested automated sending for this operation.
                - Treat cookies, authorization headers, tokens and personal data as secrets. Do not
                repeat them unnecessarily.

                """ + mcpStatus + """

                When useful, call the available Burp tools to inspect history, send a request, or
                open Repeater. After any tool result, continue the analysis and give one clear answer.
                """;
    }

    private String buildAnalysisPrompt(OperationRecord record) {
        StringBuilder out = new StringBuilder();
        out.append("Analyze this GraphQL operation and the traffic eClauding discovered.\n\n");
        out.append(record.detailText()).append("\n\n");
        GraphQLRequest base = record.base();
        if (base != null) {
            out.append("Base request (secrets redacted):\n--- HTTP ---\n")
                    .append(abbreviate(base.redactedRawRequest(), 12000)).append("\n--- END HTTP ---\n\n");
        }
        GraphQLDiscovery.Result result = record.discovery();
        if (result != null) {
            out.append("Discovery result:\n").append(result.summary()).append('\n');
            if (result.hasCandidates()) {
                out.append("\nCandidate variables (same order as the candidate list above; secrets redacted):\n");
                int index = 1;
                for (GraphQLDiscovery.Candidate candidate : result.candidates()) {
                    out.append(index++).append(". ")
                            .append(abbreviate(candidate.redactedVariables().replace('\n', ' '), 2500))
                            .append('\n');
                }
            }
            out.append('\n');
        }
        out.append("""
                Give me:
                1. The likely security impact / attack surface of this operation.
                2. Which discovered variables or query arguments are worth testing, and why.
                3. Exact test cases (variables JSON) in priority order.
                4. What response differences or errors would confirm the hypothesis.
                Do not repeat secrets from the request.
                """);
        return abbreviate(out.toString(), 70_000);
    }

    private String localAnalysis(OperationRecord record) {
        GraphQLDiscovery.Result result = record.discovery();
        if (result == null) {
            return "No discovery result is available yet. Re-scan the selected operation after traffic has passed through Burp.";
        }
        StringBuilder out = new StringBuilder(result.summary());
        if (result.hasCandidates()) {
            out.append("\nGenerated request candidates:\n");
            int i = 1;
            for (GraphQLDiscovery.Candidate candidate : result.candidates()) {
                out.append(i++).append(". ").append(candidate.label()).append('\n');
                out.append("   variables: ")
                        .append(abbreviate(candidate.redactedVariables().replace('\n', ' '), 1200))
                        .append('\n');
            }
        }
        return abbreviate(out.toString(), 30_000);
    }

    /**
     * Project-wide question. Treats every eClauding chat (each operation's
     * conversation history) as part of one project: DeepSeek revisits every
     * message of every chat, answers the prompt per conversation, then a final
     * call merges all per-conversation answers into one overall report.
     */
    private String projectChat(OperationRecord record, String arguments) {
        if (!config.hasApiKey()) {
            return "DeepSeek is not configured. Add your API key under Settings > DeepSeek to use /project.";
        }
        JsonObject args = parseArguments(arguments);
        String prompt = stringArg(args, "prompt", "");
        if (prompt.isBlank()) prompt = stringArg(args, "task", "");
        if (prompt.isBlank()) prompt = stringArg(args, "question", "");
        if (prompt.isBlank()) prompt = stringArg(args, "instruction", "");
        if (prompt.isBlank()) prompt = stringArg(args, "ask", "");
        if (prompt.isBlank()) prompt = stringArg(args, "goal", "");
        if (prompt.isBlank()) {
            return "The /project tool requires a 'prompt', e.g. prompt='give me the whole scheme'.";
        }
        final String projectPrompt = abbreviate(prompt, 20_000);

        List<ChatSession> all = new ArrayList<>();
        for (ChatSession s : sessions()) {
            if (!s.deleted() && s.size() > 0) all.add(s);
        }
        if (all.isEmpty()) {
            return "No conversations in the project yet. Open a chat on a GraphQL operation first.";
        }
        int maxSessions = Math.max(1, Math.min(intArg(args, "max_sessions", 12), 30));
        int maxMessages = Math.max(1, Math.min(intArg(args, "max_messages", 20), 100));
        if (all.size() > maxSessions) {
            // Most recently updated conversations first.
            all.sort((a, b) -> Long.compare(b.updatedAt(), a.updatedAt()));
            all = new ArrayList<>(all.subList(0, maxSessions));
        }

        AtomicBoolean existing = cancellations.get(record == null ? "" : record.key());
        final AtomicBoolean stop = existing != null ? existing : new AtomicBoolean(false);

        StringBuilder out = new StringBuilder();
        out.append("/project across ").append(all.size()).append(" conversation(s)\n");
        out.append("Prompt: ").append(prompt).append('\n');

        // Per-conversation answers run in parallel: every message of every chat
        // is revisited, quality stays per-conversation while wall time drops.
        java.util.concurrent.ExecutorService pool =
                java.util.concurrent.Executors.newFixedThreadPool(Math.min(4, all.size()));
        // Index-addressed results keep per-conversation answers in the same
        // order as the chats, independent of completion timing.
        final String[] answerSlots = new String[all.size()];
        try {
            List<java.util.concurrent.Future<?>> futures = new ArrayList<>();
            for (int sessionIndex = 0; sessionIndex < all.size(); sessionIndex++) {
                final ChatSession session = all.get(sessionIndex);
                final String transcript = sessionTranscript(session, maxMessages);
                final int slot = sessionIndex;
                if (transcript.isBlank()) continue;
                futures.add(pool.submit(() -> {
                    if (stop.get()) return;
                    try {
                        List<JsonObject> messages = new ArrayList<>();
                        messages.add(message("system",
                                "You are one analyst revisiting a SINGLE conversation from a larger project. "
                                        + "Read every message of the conversation and answer the project-wide prompt "
                                        + "strictly from what this conversation contains. Be concrete and concise; "
                                        + "mention the operation name and any requests, parameters or findings found here."));
                        messages.add(message("user",
                                "Project-wide prompt: " + projectPrompt + "\n\nCONVERSATION (" + session.operationKey() + "):\n"
                                        + transcript));
                        DeepSeekClient.Result result = deepSeek.chat(config.apiKey(), config.baseUrl(), config.model(),
                                messages, null, new DeepSeekClient.StreamListener() {
                                    @Override public void onText(String delta) { }
                                    @Override public void onReasoning(String delta) { }
                                    @Override public void onToolCall(String delta) { }
                                }, stop);
                        String content = result.content() == null ? "" : result.content().trim();
                        if (!content.isEmpty()) {
                            answerSlots[slot] = "=== " + session.operationKey() + " ===\n" + content;
                        }
                    } catch (InterruptedException e) {
                        // Stopped by user.
                    } catch (Exception e) {
                        answerSlots[slot] = "=== " + session.operationKey() + " ===\n(failed: "
                                + abbreviateForPrompt(String.valueOf(e.getMessage())) + ")";
                    }
                }));
            }
            for (java.util.concurrent.Future<?> f : futures) {
                try {
                    f.get();
                } catch (Exception ignored) {
                    // Reported per-conversation inside the task.
                }
            }
        } finally {
            pool.shutdownNow();
        }

        List<String> answers = new ArrayList<>();
        for (String slot : answerSlots) if (slot != null) answers.add(slot);
        if (answers.isEmpty()) {
            out.append("No per-conversation answers were produced (all chats empty or stopped).\n");
            return out.toString();
        }

        out.append("Per-conversation answers:\n\n").append(String.join("\n\n", answers)).append("\n\n");

        // Final merge: one overall report, e.g. the whole scheme of the target.
        try {
            List<JsonObject> merge = new ArrayList<>();
            merge.add(message("system",
                    "You are the lead analyst of a project. You are given the project-wide prompt and the "
                            + "answers DeepSeek produced for each individual conversation (each covering the "
                            + "messages of one chat). Merge them into ONE overall report that directly answers "
                            + "the prompt. Deduplicate, organize with short headings, and note anything that "
                            + "looks contradictory or still unknown."));
            merge.add(message("user",
                    "Project-wide prompt: " + projectPrompt + "\n\nPER-CONVERSATION ANSWERS:\n\n"
                            + String.join("\n\n", answers)));
            DeepSeekClient.Result result = deepSeek.chat(config.apiKey(), config.baseUrl(), config.model(),
                    merge, null, new DeepSeekClient.StreamListener() {
                        @Override public void onText(String delta) { }
                        @Override public void onReasoning(String delta) { }
                        @Override public void onToolCall(String delta) { }
                    }, stop);
            String merged = result.content() == null ? "" : result.content().trim();
            if (!merged.isEmpty()) {
                out.append("OVERALL REPORT:\n\n").append(merged).append('\n');
            }
        } catch (Exception e) {
            out.append("(final merge failed: ").append(abbreviateForPrompt(String.valueOf(e.getMessage())))
                    .append(" - per-conversation answers above are still valid)\n");
        }
        return abbreviate(out.toString(), 30_000);
    }

    /** Compact transcript of a chat: last N messages, each abbreviated. */
    private String sessionTranscript(ChatSession session, int maxMessages) {
        List<ChatMessage> messages = session.messages();
        int from = Math.max(0, messages.size() - maxMessages);
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < messages.size(); i++) {
            ChatMessage m = messages.get(i);
            if (m.role() == ChatMessage.Role.ERROR || m.role() == ChatMessage.Role.SYSTEM) continue;
            sb.append(m.role() == ChatMessage.Role.USER ? "USER: " : "ASSISTANT: ")
                    .append(abbreviateForPrompt(GraphQLRequest.redactSecrets(m.content())))
                    .append('\n');
        }
        return sb.toString();
    }

    private static JsonObject message(String role, String content) {
        JsonObject message = new JsonObject();
        message.addProperty("role", role);
        message.addProperty("content", content == null ? "" : content);
        return message;
    }

    private Object lock(OperationRecord record) {
        return sessionLocks.computeIfAbsent(record.key(), ignored -> new Object());
    }

    private static void checkCancelled(AtomicBoolean cancelled) throws InterruptedException {
        if (cancelled.get()) throw new InterruptedException("Stopped");
    }

    private boolean isCancelled(OperationRecord record) {
        if (record == null) return false;
        AtomicBoolean cancelled = cancellations.get(record.key());
        return cancelled != null && cancelled.get();
    }

    private void emitMessage(ChatSession session, ChatMessage message) {
        Listener current = listener;
        if (current != null) current.onMessageAdded(session, message);
    }

    private void emitStreamStart(ChatSession session) {
        Listener current = listener;
        if (current != null) current.onStreamStart(session);
    }

    private void emitStreamDelta(ChatSession session, String delta) {
        Listener current = listener;
        if (current != null) current.onStreamDelta(session, delta);
    }

    private void emitStreamEnd(ChatSession session) {
        Listener current = listener;
        if (current != null) current.onStreamEnd(session);
    }

    private void emitStatus(ChatSession session, String status) {
        Listener current = listener;
        if (current != null) current.onStatus(session, status);
    }

    private void emitError(ChatSession session, String error) {
        ChatMessage message = ChatMessage.error(error);
        session.add(message);
        saveQuietly(session);
        Listener current = listener;
        if (current != null) current.onError(session, error);
        if (current != null) current.onMessageAdded(session, message);
    }

    private String friendlyError(Exception e) {
        String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        message = GraphQLRequest.redactSecrets(message);
        if (message.contains("401") || message.contains("Unauthorized")) {
            return "DeepSeek rejected the API key (401). Check eClauding > Settings.";
        }
        if (message.contains("429")) return "DeepSeek rate limit reached. Wait a moment and retry.";
        return "Chat failed: " + message;
    }

    private static String abbreviate(String value, int max) {
        if (value == null) return "";
        return value.length() <= max ? value : value.substring(0, max) + "...<truncated>";
    }

    public McpClient mcp() { return mcp; }

    public void connectMcpAsync() {
        try {
            mcpExecutor.submit(() -> {
                mcp.reconnect();
                Listener current = listener;
                if (current != null) current.onStatus(null, mcpStatus());
            });
        } catch (java.util.concurrent.RejectedExecutionException ignored) {
            // Extension is shutting down.
        }
    }

    public String mcpStatus() {
        return mcp.isConnected()
                ? "Built-in MCP: " + mcp.serverName() + " (" + mcp.tools().size() + " tools)"
                : "Built-in MCP connecting/offline - native Burp tools active";
    }

    public List<String> availableToolNames() {
        List<String> names = new ArrayList<>();
        if (mcp.isConnected()) for (McpClient.McpTool tool : mcp.tools()) names.add(tool.name());
        if (names.isEmpty()) for (JsonObject tool : nativeTools.definitions()) {
            names.add(tool.getAsJsonObject("function").get("name").getAsString());
        }
        return names;
    }

    public void shutdown() {
        executor.shutdownNow();
        mcpExecutor.shutdownNow();
    }
}