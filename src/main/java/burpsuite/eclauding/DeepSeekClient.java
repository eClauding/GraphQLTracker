package burpsuite.eclauding;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Minimal DeepSeek OpenAI-compatible chat client with SSE streaming and
 * function/tool calling. No third-party HTTP library is required.
 */
public final class DeepSeekClient {
    private static final Gson GSON = new Gson();

    public interface StreamListener {
        void onText(String delta);
        void onReasoning(String delta);
        void onToolCall(String name);
    }

    public static final class ToolCall {
        private final String id;
        private final String name;
        private final String arguments;

        ToolCall(String id, String name, String arguments) {
            this.id = id;
            this.name = name;
            this.arguments = arguments;
        }

        public String id() { return id; }
        public String name() { return name; }
        public String arguments() { return arguments; }
    }

    public static final class Result {
        private final String content;
        private final String reasoning;
        private final List<ToolCall> toolCalls;
        private final String finishReason;

        Result(String content, String reasoning, List<ToolCall> toolCalls, String finishReason) {
            this.content = content == null ? "" : content;
            this.reasoning = reasoning == null ? "" : reasoning;
            this.toolCalls = toolCalls;
            this.finishReason = finishReason;
        }

        public String content() { return content; }
        public String reasoning() { return reasoning; }
        public List<ToolCall> toolCalls() { return toolCalls; }
        public String finishReason() { return finishReason; }
        public boolean hasToolCalls() { return !toolCalls.isEmpty(); }
    }

    private final HttpClient http;

    public DeepSeekClient() {
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    public void verify(String apiKey, String baseUrl) throws IOException, InterruptedException {
        java.net.http.HttpRequest request = java.net.http.HttpRequest.newBuilder()
                .uri(URI.create(apiRoot(baseUrl) + "/models"))
                .timeout(Duration.ofSeconds(20))
                .header("Authorization", "Bearer " + apiKey)
                .GET()
                .build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("DeepSeek returned HTTP " + response.statusCode() + ": " + abbreviate(response.body(), 500));
        }
    }

    public Result chat(String apiKey, String baseUrl, String model, List<JsonObject> messages,
                       List<JsonObject> tools, StreamListener listener, AtomicBoolean cancelled)
            throws IOException, InterruptedException {
        if (apiKey == null || apiKey.isBlank()) throw new IOException("DeepSeek API key is not configured");

        JsonObject body = new JsonObject();
        body.addProperty("model", model);
        body.addProperty("stream", true);
        body.addProperty("temperature", 0.2);
        JsonArray messageArray = new JsonArray();
        for (JsonObject message : messages) messageArray.add(message);
        body.add("messages", messageArray);
        if (tools != null && !tools.isEmpty()) {
            JsonArray toolArray = new JsonArray();
            for (JsonObject tool : tools) toolArray.add(tool);
            body.add("tools", toolArray);
            body.addProperty("tool_choice", "auto");
        }

        java.net.http.HttpRequest request = java.net.http.HttpRequest.newBuilder()
                .uri(URI.create(chatUrl(baseUrl)))
                .timeout(Duration.ofSeconds(180))
                .header("Authorization", "Bearer " + apiKey)
                .header("Content-Type", "application/json")
                .header("Accept", "text/event-stream, application/json")
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8))
                .build();

        HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            String error = readAll(response.body());
            throw new IOException("DeepSeek returned HTTP " + response.statusCode() + ": " + abbreviate(error, 800));
        }

        String contentType = response.headers().firstValue("Content-Type").orElse("");
        if (contentType.contains("text/event-stream")) {
            return readStream(response.body(), listener, cancelled);
        }
        return readJson(readAll(response.body()));
    }

    private Result readStream(InputStream stream, StreamListener listener, AtomicBoolean cancelled)
            throws IOException, InterruptedException {
        StringBuilder content = new StringBuilder();
        StringBuilder reasoning = new StringBuilder();
        Map<Integer, ToolCallBuilder> toolCalls = new LinkedHashMap<>();
        String finishReason = "";
        AtomicBoolean finished = new AtomicBoolean(false);
        Thread watchdog = cancellationWatchdog(stream, cancelled, finished);

        try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (cancelled != null && cancelled.get()) {
                    throw new InterruptedException("Chat cancelled");
                }
                if (line.isEmpty() || line.startsWith(":")) continue;
                if (!line.startsWith("data:")) continue;
                String data = line.substring(5).trim();
                if (data.isEmpty() || data.equals("[DONE]")) continue;
                try {
                    JsonObject event = JsonParser.parseString(data).getAsJsonObject();
                    if (event.has("error")) {
                        throw new IOException(errorMessage(event));
                    }
                    JsonArray choices = event.getAsJsonArray("choices");
                    if (choices == null || choices.isEmpty()) continue;
                    JsonObject choice = choices.get(0).getAsJsonObject();
                    if (choice.has("finish_reason") && !choice.get("finish_reason").isJsonNull()) {
                        finishReason = choice.get("finish_reason").getAsString();
                    }
                    JsonObject delta = choice.has("delta") ? choice.getAsJsonObject("delta") : null;
                    if (delta == null && choice.has("message")) delta = choice.getAsJsonObject("message");
                    if (delta == null) continue;
                    if (delta.has("content") && !delta.get("content").isJsonNull()) {
                        String text = delta.get("content").getAsString();
                        content.append(text);
                        if (listener != null && !text.isEmpty()) listener.onText(text);
                    }
                    if (delta.has("reasoning_content") && !delta.get("reasoning_content").isJsonNull()) {
                        String text = delta.get("reasoning_content").getAsString();
                        reasoning.append(text);
                        if (listener != null && !text.isEmpty()) listener.onReasoning(text);
                    }
                    if (delta.has("tool_calls") && delta.get("tool_calls").isJsonArray()) {
                        mergeToolCalls(delta.getAsJsonArray("tool_calls"), toolCalls, listener);
                    }
                } catch (RuntimeException ignored) {
                    // Keep-alives and non-standard events are ignored.
                }
            }
        } finally {
            finished.set(true);
            if (watchdog != null) watchdog.interrupt();
        }

        List<ToolCall> calls = new ArrayList<>();
        for (ToolCallBuilder builder : toolCalls.values()) {
            if (builder.name != null && !builder.name.isBlank()) calls.add(builder.build());
        }
        return new Result(content.toString(), reasoning.toString(), calls, finishReason);
    }

    /**
     * Closing the response stream unblocks a read that is waiting on a slow
     * or stalled SSE connection, so the Stop button does not leave a chat
     * thread stuck until the server eventually closes the socket.
     */
    private static Thread cancellationWatchdog(InputStream stream, AtomicBoolean cancelled,
                                               AtomicBoolean finished) {
        if (stream == null || cancelled == null) return null;
        Thread thread = new Thread(() -> {
            try {
                while (!finished.get() && !cancelled.get()) Thread.sleep(200);
                if (cancelled.get() && !finished.get()) {
                    try {
                        stream.close();
                    } catch (IOException ignored) {
                        // The reader will observe the closed stream.
                    }
                }
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }, "eClauding-deepseek-cancel");
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private Result readJson(String body) throws IOException {
        try {
            JsonObject root = JsonParser.parseString(body).getAsJsonObject();
            if (root.has("error")) throw new IOException(errorMessage(root));
            JsonArray choices = root.getAsJsonArray("choices");
            if (choices == null || choices.isEmpty()) throw new IOException("DeepSeek returned no choices");
            JsonObject message = choices.get(0).getAsJsonObject().getAsJsonObject("message");
            String content = message.has("content") && !message.get("content").isJsonNull()
                    ? message.get("content").getAsString() : "";
            String reasoning = message.has("reasoning_content") && !message.get("reasoning_content").isJsonNull()
                    ? message.get("reasoning_content").getAsString() : "";
            JsonElement finishElement = choices.get(0).getAsJsonObject().get("finish_reason");
            String finish = finishElement == null || finishElement.isJsonNull()
                    ? "" : finishElement.getAsString();
            List<ToolCall> calls = new ArrayList<>();
            if (message.has("tool_calls") && message.get("tool_calls").isJsonArray()) {
                for (JsonElement element : message.getAsJsonArray("tool_calls")) {
                    JsonObject call = element.getAsJsonObject();
                    JsonObject function = call.getAsJsonObject("function");
                    calls.add(new ToolCall(
                            string(call, "id", "call_" + calls.size()),
                            string(function, "name", ""),
                            string(function, "arguments", "{}")));
                }
            }
            return new Result(content, reasoning, calls, finish);
        } catch (RuntimeException e) {
            throw new IOException("Invalid DeepSeek response: " + abbreviate(body, 500), e);
        }
    }

    private void mergeToolCalls(JsonArray deltas, Map<Integer, ToolCallBuilder> builders, StreamListener listener) {
        for (JsonElement element : deltas) {
            try {
                JsonObject delta = element.getAsJsonObject();
                int index = delta.has("index") ? delta.get("index").getAsInt() : builders.size();
                ToolCallBuilder builder = builders.computeIfAbsent(index, ignored -> new ToolCallBuilder());
                if (delta.has("id") && !delta.get("id").isJsonNull()) builder.id = delta.get("id").getAsString();
                if (delta.has("function") && delta.get("function").isJsonObject()) {
                    JsonObject function = delta.getAsJsonObject("function");
                    if (function.has("name") && !function.get("name").isJsonNull()) {
                        String previous = builder.name;
                        builder.name = function.get("name").getAsString();
                        if (listener != null && !builder.name.equals(previous)) listener.onToolCall(builder.name);
                    }
                    if (function.has("arguments") && !function.get("arguments").isJsonNull()) {
                        builder.arguments.append(function.get("arguments").getAsString());
                    }
                }
            } catch (RuntimeException ignored) {
                // Ignore malformed tool-call deltas.
            }
        }
    }

    private static String errorMessage(JsonObject root) {
        JsonElement error = root.get("error");
        if (error != null && error.isJsonObject()) {
            return string(error.getAsJsonObject(), "message", error.toString());
        }
        return error == null ? "Unknown DeepSeek error" : error.toString();
    }

    private static String readAll(InputStream stream) throws IOException {
        try (InputStream in = stream) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static String string(JsonObject object, String name, String fallback) {
        JsonElement element = object == null ? null : object.get(name);
        return element == null || element.isJsonNull() ? fallback : element.getAsString();
    }

    private static String chatUrl(String baseUrl) {
        String root = apiRoot(baseUrl);
        return root.endsWith("/chat/completions") ? root : root + "/chat/completions";
    }

    private static String apiRoot(String baseUrl) {
        String value = baseUrl == null || baseUrl.isBlank() ? "https://api.deepseek.com" : baseUrl.trim();
        while (value.endsWith("/")) value = value.substring(0, value.length() - 1);
        if (value.endsWith("/chat/completions")) value = value.substring(0, value.length() - "/chat/completions".length());
        return value;
    }

    private static String abbreviate(String value, int max) {
        if (value == null) return "";
        return value.length() <= max ? value : value.substring(0, max) + "...";
    }

    private static final class ToolCallBuilder {
        String id;
        String name;
        final StringBuilder arguments = new StringBuilder();

        ToolCall build() {
            String argumentsValue = arguments.length() == 0 ? "{}" : arguments.toString();
            return new ToolCall(id == null || id.isBlank() ? "call_" + Integer.toHexString(name.hashCode()) : id,
                    name, argumentsValue);
        }
    }
}