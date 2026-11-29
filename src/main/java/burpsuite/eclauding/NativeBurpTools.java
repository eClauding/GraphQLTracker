package burpsuite.eclauding;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Small native tool surface used when the MCP server is unavailable. It keeps
 * chat useful even before the user has installed/configured the MCP extension.
 */
public final class NativeBurpTools {
    private final MontoyaApi api;

    public NativeBurpTools(MontoyaApi api) {
        this.api = api;
    }

    public List<JsonObject> definitions() {
        List<JsonObject> tools = new ArrayList<>();
        tools.add(tool("/request",
                "Send an HTTP request through Burp and return the response. "
                        + "If content is omitted, send the current operation's request. "
                        + "Use only for authorized testing.",
                schema(new String[]{"content"}, new String[]{"Raw HTTP request including request line, headers, blank line and body. Omit to send the current operation request."})));
        tools.add(tool("/autoHelper",
                "Fuzz the selected eClauding operation using variable values discovered across ALL tracked operations. "
                        + "Sends modified requests, compares responses to the baseline, and reports likely bugs as Burp Scanner issues.",
                schema(new String[]{"max_per_var", "max_total"}, new String[]{"Max alternate values to try per variable (default 5, max 20)", "Max total fuzz requests to send (default 30, max 60)"})));
        tools.add(tool("/goal",
                "Keep fuzzing the selected eClauding operation until a specific target string is found in a response. "
                        + "Applies fixed variable overrides (data) to every request, then fuzzes other discovered variable values. "
                        + "Stops as soon as the target string appears in an HTTP response body/status/headers.",
                goalSchema()));
        tools.add(tool("/project",
                "Ask a project-wide question across ALL eClauding chats. DeepSeek revisits every message "
                        + "of every conversation in the project, answers the prompt for each one, then combines "
                        + "all answers into one overall report (e.g. the whole scheme of the target).",
                projectSchema()));
        return tools;
    }

    public String execute(String name, String argumentsJson) {
        try {
            JsonObject arguments = argumentsJson == null || argumentsJson.isBlank()
                    ? new JsonObject() : JsonParser.parseString(argumentsJson).getAsJsonObject();
            return switch (name) {
                case "/request" -> sendRequest(string(arguments, "content", ""));
                case "/history" -> "The /history tool requires the current eClauding operation context.";
                case "/autoHelper" -> "The /autoHelper tool requires the current eClauding operation context.";
                case "/goal" -> "The /goal tool requires the current eClauding operation context.";
                case "/project" -> "The /project tool requires a project-wide prompt.";
                default -> "Unknown native tool: " + name;
            };
        } catch (Exception e) {
            String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            return "Native Burp tool failed: " + GraphQLRequest.redactSecrets(message);
        }
    }

    private String sendRequest(String content) {
        if (content == null || content.isBlank()) return "No request content supplied";
        HttpRequest request = HttpRequest.httpRequest(content);
        HttpRequestResponse response = api.http().sendRequest(request,
                RequestOptions.requestOptions().withResponseTimeout(20_000));
        if (response == null || response.response() == null) return "No response (request may have failed)";
        return "HTTP " + response.response().statusCode() + " " + response.response().reasonPhrase() + "\n\n"
                + truncate(GraphQLRequest.redactSecrets(response.response().toString()), 20000);
    }

    private static JsonObject tool(String name, String description, JsonObject parameters) {
        JsonObject function = new JsonObject();
        function.addProperty("name", name);
        function.addProperty("description", description);
        function.add("parameters", parameters);
        JsonObject tool = new JsonObject();
        tool.addProperty("type", "function");
        tool.add("function", function);
        return tool;
    }

    private static JsonObject schema(String[] names, String[] descriptions, String... requiredNames) {
        JsonObject properties = new JsonObject();
        for (int i = 0; i < names.length; i++) {
            JsonObject property = new JsonObject();
            property.addProperty("type", "limit".equals(names[i]) ? "integer" : "string");
            property.addProperty("description", descriptions[i]);
            properties.add(names[i], property);
        }
        JsonArray required = new JsonArray();
        for (String name : requiredNames) required.add(name);
        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.add("properties", properties);
        schema.add("required", required);
        return schema;
    }

    private static JsonObject goalSchema() {
        JsonObject properties = new JsonObject();

        JsonObject target = new JsonObject();
        target.addProperty("type", "string");
        target.addProperty("description",
                "Required. The exact string to search for in HTTP responses (body, headers, or status line). "
                        + "The goal run stops when this string is found.");
        properties.add("target", target);

        JsonObject variables = new JsonObject();
        variables.addProperty("type", "string");
        variables.addProperty("description",
                "Optional fixed data to inject into every fuzzed request. Accepts a JSON object "
                        + "(e.g. {\"userID\":1}) or comma/space separated key=value pairs (e.g. userID=1, role=admin). "
                        + "These values override matching variables in each request.");
        properties.add("variables", variables);

        JsonObject maxRequests = new JsonObject();
        maxRequests.addProperty("type", "integer");
        maxRequests.addProperty("description",
                "Optional safety cap on total requests sent. Default 200, max 1000.");
        properties.add("max_requests", maxRequests);

        JsonObject maxPerVar = new JsonObject();
        maxPerVar.addProperty("type", "integer");
        maxPerVar.addProperty("description",
                "Optional max alternate discovered values to try per variable. Default 10, max 50.");
        properties.add("max_per_var", maxPerVar);

        JsonArray required = new JsonArray();
        required.add("target");

        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.add("properties", properties);
        schema.add("required", required);
        return schema;
    }

    private static JsonObject projectSchema() {
        JsonObject properties = new JsonObject();

        JsonObject prompt = new JsonObject();
        prompt.addProperty("type", "string");
        prompt.addProperty("description",
                "Required. The project-wide prompt, e.g. 'give me the whole scheme'. DeepSeek answers it "
                        + "against every message of every chat, then merges the answers.");
        properties.add("prompt", prompt);

        JsonObject maxSessions = new JsonObject();
        maxSessions.addProperty("type", "integer");
        maxSessions.addProperty("description",
                "Optional cap on how many chats to revisit. Default 12, max 30.");
        properties.add("max_sessions", maxSessions);

        JsonObject maxMessages = new JsonObject();
        maxMessages.addProperty("type", "integer");
        maxMessages.addProperty("description",
                "Optional cap on messages read per chat. Default 20, max 100.");
        properties.add("max_messages", maxMessages);

        JsonArray required = new JsonArray();
        required.add("prompt");

        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.add("properties", properties);
        schema.add("required", required);
        return schema;
    }

    private static String string(JsonObject object, String name, String fallback) {
        var element = object.get(name);
        return element == null || element.isJsonNull() ? fallback : element.getAsString();
    }

    private static int intValue(JsonObject object, String name, int fallback) {
        try {
            var element = object.get(name);
            return element == null || element.isJsonNull() ? fallback : element.getAsInt();
        } catch (RuntimeException e) {
            return fallback;
        }
    }

    private static String truncate(String value, int max) {
        if (value == null) return "";
        return value.length() <= max ? value : value.substring(0, max) + "...<truncated>";
    }
}