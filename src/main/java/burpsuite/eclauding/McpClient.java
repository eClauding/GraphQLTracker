package burpsuite.eclauding;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Auto-discovering MCP (Streamable HTTP) client. The engine gives it the
 * runtime endpoint of the embedded server, so eClauding does not need an
 * external MCP client configuration file: initialize, tools/list and tools/call
 * are all performed from inside the extension. A configured URL remains only as
 * a compatibility fallback for isolated tests or advanced use.
 */
public final class McpClient {
    private static final String DEFAULT_URL = "http://127.0.0.1:9876/mcp";
    private static final String[] PROTOCOL_VERSIONS = {"2025-03-26", "2024-11-05"};

    public static final class McpTool {
        private final String name;
        private final String description;
        private final JsonObject schema;

        McpTool(String name, String description, JsonObject schema) {
            this.name = name;
            this.description = description;
            this.schema = schema;
        }

        public String name() { return name; }
        public String description() { return description; }
        public JsonObject schema() { return schema; }

        public JsonObject toOpenAiTool() {
            JsonObject function = new JsonObject();
            function.addProperty("name", name);
            function.addProperty("description", description == null ? "" : description);
            JsonObject parameters = schema == null ? new JsonObject() : schema.deepCopy();
            parameters.remove("$schema");
            if (!parameters.has("type")) parameters.addProperty("type", "object");
            if (!parameters.has("properties")) parameters.add("properties", new JsonObject());
            function.add("parameters", parameters);
            JsonObject tool = new JsonObject();
            tool.addProperty("type", "function");
            tool.add("function", function);
            return tool;
        }

        private static JsonObject emptySchema() {
            JsonObject schema = new JsonObject();
            schema.addProperty("type", "object");
            schema.add("properties", new JsonObject());
            return schema;
        }
    }

    private final EClaudingConfig config;
    private final HttpClient http;
    private final AtomicInteger ids = new AtomicInteger(1);
    private final List<McpTool> tools = new CopyOnWriteArrayList<>();

    private volatile boolean connected;
    private volatile boolean stopped;
    private volatile String sessionId;
    private volatile String protocolVersion;
    private volatile String serverName = "";
    private volatile String lastError = "";
    private volatile long connectedAt;
    private volatile String toolsSignature = "";
    private volatile String endpointOverride = "";

    public McpClient(EClaudingConfig config) {
        this.config = config;
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    /** Runtime endpoint supplied by the embedded server; never persisted. */
    public void setEndpoint(String endpoint) {
        this.endpointOverride = endpoint == null ? "" : endpoint.trim();
    }

    public String endpoint() {
        String override = endpointOverride;
        if (!override.isBlank()) return override;
        String configured = config.mcpUrl();
        return configured == null || configured.isBlank() ? DEFAULT_URL : configured;
    }

    public String displayEndpoint() {
        String value = endpoint();
        int query = value.indexOf('?');
        return query < 0 ? value : value.substring(0, query);
    }

    public synchronized boolean connect() {
        if (stopped) return false;
        if (connected) return true;
        tools.clear();
        toolsSignature = "";
        lastError = "";
        serverName = "";
        String url = endpoint();
        try {
            JsonObject initResult = null;
            for (String version : PROTOCOL_VERSIONS) {
                try {
                    sessionId = null;
                    protocolVersion = version;
                    JsonObject params = new JsonObject();
                    params.addProperty("protocolVersion", version);
                    params.add("capabilities", new JsonObject());
                    JsonObject clientInfo = new JsonObject();
                    clientInfo.addProperty("name", "eClauding");
                    clientInfo.addProperty("version", "1.0.0");
                    params.add("clientInfo", clientInfo);

                    JsonObject result = rpc(url, "initialize", params, false);
                    if (result != null) {
                        initResult = result;
                        break;
                    }
                } catch (IOException e) {
                    lastError = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                    String lower = lastError.toLowerCase(java.util.Locale.ROOT);
                    if (!lower.contains("protocol") && !lower.contains("version")) throw e;
                }
            }
            if (initResult == null) throw new IOException(lastError.isBlank() ? "MCP initialize failed" : lastError);

            JsonElement negotiated = initResult.get("protocolVersion");
            if (negotiated != null && negotiated.isJsonPrimitive()
                    && !negotiated.getAsString().isBlank()) {
                protocolVersion = negotiated.getAsString();
            }
            JsonElement serverInfo = initResult.get("serverInfo");
            if (serverInfo != null && serverInfo.isJsonObject()) {
                JsonElement name = serverInfo.getAsJsonObject().get("name");
                if (name != null && !name.isJsonNull()) serverName = name.getAsString();
            }
            sendInitialized(url);
            listTools(url);
            connected = true;
            // Close the race where unload marks the client stopped between the
            // check above and this assignment.
            if (stopped) {
                disconnectInternal();
                return false;
            }
            connectedAt = System.currentTimeMillis();
            lastError = "";
            return true;
        } catch (Exception e) {
            connected = false;
            lastError = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            return false;
        }
    }

    public synchronized void reconnect() {
        stopped = false;
        disconnectInternal();
        connect();
    }

    public void disconnect() {
        // Do not block Burp's unload thread behind an in-flight initialize
        // request. Mark the client stopped; a late connect() result is discarded.
        stopped = true;
        disconnectInternal();
    }

    private void disconnectInternal() {
        connected = false;
        sessionId = null;
        protocolVersion = null;
        serverName = "";
        connectedAt = 0;
        tools.clear();
        toolsSignature = "";
    }

    public boolean isConnected() { return connected; }
    public String lastError() { return lastError; }
    public String serverName() { return serverName; }
    public long connectedAt() { return connectedAt; }
    public List<McpTool> tools() { return new ArrayList<>(tools); }
    public String toolsSignature() { return toolsSignature; }

    public String callTool(String name, String argumentsJson) {
        if (!connected) return "MCP is not connected: " + lastError;
        String url = endpoint();
        try {
            JsonObject arguments;
            if (argumentsJson == null || argumentsJson.isBlank()) {
                arguments = new JsonObject();
            } else {
                JsonElement element = JsonParser.parseString(argumentsJson);
                if (!element.isJsonObject()) {
                    return "MCP call failed: tool arguments must be a JSON object";
                }
                arguments = element.getAsJsonObject();
            }
            JsonObject params = new JsonObject();
            params.addProperty("name", name);
            params.add("arguments", arguments);
            JsonObject result = rpc(url, "tools/call", params, false);
            if (result == null) return "MCP returned no result";
            boolean isError = result.has("isError") && result.get("isError").getAsBoolean();
            String text = contentText(result);
            return isError ? "MCP tool error: " + text : text;
        } catch (Exception e) {
            return "MCP call failed: " + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
        }
    }

    private void listTools(String url) throws IOException, InterruptedException {
        String cursor = null;
        for (int page = 0; page < 10; page++) {
            JsonObject params = new JsonObject();
            if (cursor != null) params.addProperty("cursor", cursor);
            JsonObject result = rpc(url, "tools/list", params, false);
            if (result == null) break;
            JsonArray list = result.getAsJsonArray("tools");
            if (list != null) {
                for (JsonElement element : list) {
                    if (!element.isJsonObject()) continue;
                    JsonObject tool = element.getAsJsonObject();
                    String name = string(tool, "name", "");
                    if (name.isBlank()) continue;
                    JsonElement schema = tool.get("inputSchema");
                    JsonObject schemaObject = schema != null && schema.isJsonObject()
                            ? schema.getAsJsonObject() : new JsonObject();
                    tools.add(new McpTool(name, string(tool, "description", ""), schemaObject));
                }
            }
            cursor = string(result, "nextCursor", null);
            if (cursor == null || cursor.isBlank()) break;
        }
        StringBuilder signature = new StringBuilder();
        for (McpTool tool : tools) signature.append(tool.name()).append(',');
        toolsSignature = signature.toString();
    }

    private void sendInitialized(String url) {
        try {
            rpc(url, "notifications/initialized", new JsonObject(), true);
        } catch (Exception ignored) {
            // A few older MCP servers do not require this notification.
        }
    }

    private JsonObject rpc(String url, String method, JsonObject params, boolean notification)
            throws IOException, InterruptedException {
        JsonObject request = new JsonObject();
        request.addProperty("jsonrpc", "2.0");
        if (!notification) request.addProperty("id", ids.getAndIncrement());
        request.addProperty("method", method);
        request.add("params", params);

        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(notification ? 10 : 30))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .POST(HttpRequest.BodyPublishers.ofString(request.toString(), StandardCharsets.UTF_8));
        if (sessionId != null && !sessionId.isBlank()) builder.header("Mcp-Session-Id", sessionId);
        if (protocolVersion != null) builder.header("MCP-Protocol-Version", protocolVersion);

        HttpResponse<String> response = http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        String newSession = response.headers().firstValue("Mcp-Session-Id").orElse(null);
        if (newSession != null && !newSession.isBlank()) sessionId = newSession;

        if (response.statusCode() == 202 || response.statusCode() == 204) return null;
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("MCP HTTP " + response.statusCode() + ": " + abbreviate(response.body(), 500));
        }
        if (notification) return null;

        JsonObject envelope = parseEnvelope(response);
        if (envelope == null) throw new IOException("MCP returned an empty response");
        if (envelope.has("error")) {
            throw new IOException("MCP error: " + envelope.get("error"));
        }
        JsonElement result = envelope.get("result");
        return result != null && result.isJsonObject() ? result.getAsJsonObject() : new JsonObject();
    }

    private JsonObject parseEnvelope(HttpResponse<String> response) {
        String body = response.body();
        String contentType = response.headers().firstValue("Content-Type").orElse("");
        if (contentType.contains("text/event-stream") || body.startsWith("event:") || body.startsWith("data:")) {
            String[] lines = body.split("\\R");
            for (String line : lines) {
                if (!line.startsWith("data:")) continue;
                String data = line.substring(5).trim();
                if (data.isEmpty() || data.equals("[DONE]")) continue;
                try {
                    JsonElement element = JsonParser.parseString(data);
                    if (element.isJsonObject()) {
                        JsonObject object = element.getAsJsonObject();
                        if (object.has("result") || object.has("error")) return object;
                    }
                } catch (RuntimeException ignored) {
                    // Ignore non-JSON SSE events.
                }
            }
            return null;
        }
        try {
            JsonElement element = JsonParser.parseString(body);
            return element.isJsonObject() ? element.getAsJsonObject() : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String contentText(JsonObject result) {
        JsonElement content = result.get("content");
        if (content == null || !content.isJsonArray()) {
            JsonElement structured = result.get("structuredContent");
            return structured == null ? result.toString() : structured.toString();
        }
        StringBuilder out = new StringBuilder();
        for (JsonElement element : content.getAsJsonArray()) {
            if (!element.isJsonObject()) continue;
            JsonObject block = element.getAsJsonObject();
            String type = string(block, "type", "");
            if ("text".equals(type)) {
                if (!out.isEmpty()) out.append('\n');
                out.append(string(block, "text", ""));
            }
        }
        if (out.isEmpty()) {
            JsonElement structured = result.get("structuredContent");
            if (structured != null) return structured.toString();
            return result.toString();
        }
        return out.toString();
    }

    private static String string(JsonObject object, String name, String fallback) {
        JsonElement element = object == null ? null : object.get(name);
        return element == null || element.isJsonNull() ? fallback : element.getAsString();
    }

    private static String abbreviate(String value, int max) {
        if (value == null) return "";
        return value.length() <= max ? value : value.substring(0, max) + "...";
    }
}