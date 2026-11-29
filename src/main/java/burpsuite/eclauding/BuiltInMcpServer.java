package burpsuite.eclauding;

import burp.api.montoya.MontoyaApi;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Embedded MCP server. It listens on loopback only and exposes the same
 * redacted Burp tools that are used by the local fallback. eClauding starts it
 * before connecting its own MCP client, so no separate MCP extension or URL is
 * required.
 */
public final class BuiltInMcpServer {
    private static final int DEFAULT_PORT = 9876;
    private static final int MAX_BODY = 4 * 1024 * 1024;
    private static final Set<String> PROTOCOL_VERSIONS = Set.of("2025-03-26", "2024-11-05");
    private static final String LATEST_PROTOCOL = "2025-03-26";

    private final MontoyaApi api;
    private final NativeBurpTools tools;
    private final AtomicBoolean stopped = new AtomicBoolean(true);

    private volatile HttpServer server;
    private volatile ExecutorService executor;
    private volatile String token = "";
    private volatile String endpoint = "";
    private volatile String displayEndpoint = "";
    private volatile String sessionId = "";
    private volatile String lastError = "";

    public BuiltInMcpServer(MontoyaApi api) {
        this.api = api;
        this.tools = new NativeBurpTools(api);
    }

    /** Starts on 127.0.0.1:9876, or an ephemeral loopback port if that is busy. */
    public synchronized boolean start() {
        if (server != null) return true;
        stopped.set(false);
        token = UUID.randomUUID().toString().replace("-", "");
        lastError = "";
        for (int port : new int[]{DEFAULT_PORT, 0}) {
            HttpServer candidate = null;
            ExecutorService candidateExecutor = null;
            try {
                candidate = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
                candidateExecutor = Executors.newCachedThreadPool(r -> {
                    Thread thread = new Thread(r, "eClauding-mcp-server");
                    thread.setDaemon(true);
                    return thread;
                });
                candidate.setExecutor(candidateExecutor);
                candidate.createContext("/mcp", this::handleMcp);
                candidate.createContext("/", this::handleRoot);
                candidate.start();
                int actualPort = candidate.getAddress().getPort();
                server = candidate;
                executor = candidateExecutor;
                displayEndpoint = "http://127.0.0.1:" + actualPort + "/mcp";
                endpoint = displayEndpoint + "?token=" + token;
                sessionId = "";
                logInfo("Built-in MCP server listening on " + displayEndpoint);
                return true;
            } catch (IOException | RuntimeException e) {
                lastError = GraphQLRequest.redactSecrets(message(e));
                if (candidate != null) {
                    try { candidate.stop(0); } catch (RuntimeException ignored) { }
                }
                if (candidateExecutor != null) candidateExecutor.shutdownNow();
            }
        }
        stopped.set(true);
        server = null;
        executor = null;
        endpoint = "";
        displayEndpoint = "";
        logError("Built-in MCP server failed to start: " + lastError);
        return false;
    }

    public synchronized void stop() {
        stopped.set(true);
        HttpServer current = server;
        server = null;
        endpoint = "";
        displayEndpoint = "";
        token = "";
        sessionId = "";
        if (current != null) {
            try { current.stop(0); } catch (RuntimeException ignored) { }
        }
        ExecutorService currentExecutor = executor;
        executor = null;
        if (currentExecutor != null) currentExecutor.shutdownNow();
    }

    public boolean isRunning() { return server != null; }
    public String endpoint() { return endpoint; }
    public String displayEndpoint() { return displayEndpoint; }
    public String lastError() { return lastError; }

    private void handleRoot(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        if ("/".equals(path) && "GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendText(exchange, 200, "eClauding built-in MCP server");
            return;
        }
        exchange.getResponseHeaders().set("Allow", "POST");
        sendText(exchange, 405, "Method not allowed");
    }

    private void handleMcp(HttpExchange exchange) throws IOException {
        try {
            if (stopped.get()) {
                sendText(exchange, 503, "Server stopping");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                exchange.getResponseHeaders().set("Allow", "POST");
                sendText(exchange, 405, "Method not allowed");
                return;
            }
            if (!isAuthorized(exchange)) {
                sendText(exchange, 401, "Unauthorized");
                return;
            }
            byte[] raw = readBody(exchange);
            if (raw == null) {
                sendText(exchange, 413, "Request body too large");
                return;
            }
            JsonElement parsed;
            try {
                parsed = JsonParser.parseString(new String(raw, StandardCharsets.UTF_8));
            } catch (RuntimeException e) {
                sendJson(exchange, 400, error(null, -32700, "Parse error"));
                return;
            }
            if (!parsed.isJsonObject()) {
                sendJson(exchange, 400, error(null, -32600, "Invalid Request"));
                return;
            }
            JsonObject request = parsed.getAsJsonObject();
            JsonElement id = request.get("id");
            boolean notification = id == null || id.isJsonNull();
            String method = string(request, "method", "");
            if (method.isBlank()) {
                sendJson(exchange, 400, error(id, -32600, "Invalid Request"));
                return;
            }
            if (notification) {
                // notifications/initialized and similar notifications have no response body.
                sendEmpty(exchange, 202);
                return;
            }
            JsonObject result;
            try {
                result = dispatch(method, request.getAsJsonObject("params"));
            } catch (McpRequestException e) {
                sendJson(exchange, 200, error(id, e.code, e.getMessage()));
                return;
            } catch (RuntimeException e) {
                logError("Built-in MCP request failed: " + GraphQLRequest.redactSecrets(message(e)));
                sendJson(exchange, 200, error(id, -32603, "Internal error"));
                return;
            }
            JsonObject response = new JsonObject();
            response.addProperty("jsonrpc", "2.0");
            response.add("id", id == null ? JsonNull.INSTANCE : id);
            response.add("result", result);
            sendJson(exchange, 200, response);
        } catch (Exception e) {
            logError("Built-in MCP HTTP error: " + GraphQLRequest.redactSecrets(message(e)));
            try {
                sendJson(exchange, 500, error(null, -32603, "Internal error"));
            } catch (IOException ignored) { }
        }
    }

    private JsonObject dispatch(String method, JsonObject params) {
        return switch (method) {
            case "initialize" -> initialize(params);
            case "ping" -> new JsonObject();
            case "tools/list" -> toolsList();
            case "tools/call" -> toolsCall(params);
            default -> throw new McpRequestException(-32601, "Method not found");
        };
    }

    private JsonObject initialize(JsonObject params) {
        String requested = params == null ? "" : string(params, "protocolVersion", "");
        String protocol = PROTOCOL_VERSIONS.contains(requested) ? requested : LATEST_PROTOCOL;
        sessionId = UUID.randomUUID().toString();
        JsonObject result = new JsonObject();
        result.addProperty("protocolVersion", protocol);
        JsonObject capabilities = new JsonObject();
        capabilities.add("tools", new JsonObject());
        result.add("capabilities", capabilities);
        JsonObject info = new JsonObject();
        info.addProperty("name", "eClauding Built-in MCP");
        info.addProperty("version", "1.0");
        result.add("serverInfo", info);
        return result;
    }

    private JsonObject toolsList() {
        JsonArray list = new JsonArray();
        for (JsonObject definition : tools.definitions()) {
            JsonObject function = definition.getAsJsonObject("function");
            if (function == null) continue;
            JsonObject tool = new JsonObject();
            tool.addProperty("name", string(function, "name", ""));
            tool.addProperty("description", string(function, "description", ""));
            JsonElement schema = function.get("parameters");
            tool.add("inputSchema", schema == null || schema.isJsonNull()
                    ? emptyObject() : schema);
            list.add(tool);
        }
        JsonObject result = new JsonObject();
        result.add("tools", list);
        return result;
    }

    private JsonObject toolsCall(JsonObject params) {
        if (params == null) throw new McpRequestException(-32602, "Missing tool name");
        String name = string(params, "name", "");
        if (name.isBlank()) throw new McpRequestException(-32602, "Missing tool name");
        if (!knownTools().containsKey(name)) {
            throw new McpRequestException(-32602, "Unknown tool: " + name);
        }
        JsonElement argumentsElement = params.get("arguments");
        if (argumentsElement != null && !argumentsElement.isJsonNull() && !argumentsElement.isJsonObject()) {
            throw new McpRequestException(-32602, "Tool arguments must be a JSON object");
        }
        JsonObject arguments = argumentsElement == null || argumentsElement.isJsonNull()
                ? new JsonObject() : argumentsElement.getAsJsonObject();
        String output = tools.execute(name, arguments.toString());
        JsonObject result = new JsonObject();
        JsonArray content = new JsonArray();
        JsonObject text = new JsonObject();
        text.addProperty("type", "text");
        text.addProperty("text", output == null ? "" : output);
        content.add(text);
        result.add("content", content);
        result.addProperty("isError", output != null && output.startsWith("Native Burp tool failed:"));
        return result;
    }

    private Map<String, Boolean> knownTools() {
        Map<String, Boolean> names = new LinkedHashMap<>();
        for (JsonObject definition : tools.definitions()) {
            JsonObject function = definition.getAsJsonObject("function");
            if (function != null) names.put(string(function, "name", ""), Boolean.TRUE);
        }
        return names;
    }

    private boolean isAuthorized(HttpExchange exchange) {
        String query = exchange.getRequestURI().getRawQuery();
        if (query == null || query.isBlank()) return false;
        for (String part : query.split("&")) {
            int eq = part.indexOf('=');
            if (eq <= 0) continue;
            String key = part.substring(0, eq);
            if (!"token".equals(key)) continue;
            try {
                String value = URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8);
                return token.equals(value);
            } catch (RuntimeException ignored) {
                return false;
            }
        }
        return false;
    }

    private byte[] readBody(HttpExchange exchange) throws IOException {
        try (InputStream input = exchange.getRequestBody()) {
            byte[] body = input.readNBytes(MAX_BODY + 1);
            return body.length > MAX_BODY ? null : body;
        }
    }

    private void sendJson(HttpExchange exchange, int status, JsonObject body) throws IOException {
        byte[] bytes = body.toString().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        if (!sessionId.isBlank()) exchange.getResponseHeaders().set("Mcp-Session-Id", sessionId);
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    private void sendText(HttpExchange exchange, int status, String text) throws IOException {
        byte[] bytes = (text == null ? "" : text).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    private void sendEmpty(HttpExchange exchange, int status) throws IOException {
        if (!sessionId.isBlank()) exchange.getResponseHeaders().set("Mcp-Session-Id", sessionId);
        exchange.sendResponseHeaders(status, -1);
        exchange.close();
    }

    private static JsonObject error(JsonElement id, int code, String message) {
        JsonObject response = new JsonObject();
        response.addProperty("jsonrpc", "2.0");
        response.add("id", id == null ? JsonNull.INSTANCE : id);
        JsonObject error = new JsonObject();
        error.addProperty("code", code);
        error.addProperty("message", message == null ? "" : message);
        response.add("error", error);
        return response;
    }

    private static JsonObject emptyObject() { return new JsonObject(); }

    private static String string(JsonObject object, String name, String fallback) {
        if (object == null) return fallback;
        JsonElement value = object.get(name);
        return value == null || value.isJsonNull() ? fallback : value.getAsString();
    }

    private static String message(Throwable error) {
        String message = error == null ? "" : error.getMessage();
        return message == null || message.isBlank() ? (error == null ? "error" : error.getClass().getSimpleName()) : message;
    }

    private void logInfo(String message) {
        try { api.logging().logToOutput(message); } catch (RuntimeException ignored) { }
    }

    private void logError(String message) {
        try { api.logging().logToError(GraphQLRequest.redactSecrets(message)); } catch (RuntimeException ignored) { }
    }

    private static final class McpRequestException extends RuntimeException {
        private final int code;
        private McpRequestException(int code, String message) {
            super(message);
            this.code = code;
        }
    }
}