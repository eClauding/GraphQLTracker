package burpsuite.eclauding;

import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A parsed GraphQL-over-HTTP request. It preserves the original wire format
 * (JSON, form, query-string, or raw GraphQL) so generated requests look exactly
 * like the traffic they came from.
 */
public final class GraphQLRequest {
    public enum BodyKind { JSON, FORM, URL, RAW, NONE }

    private static final Gson GSON = new GsonBuilder().serializeNulls().create();
    private static final Pattern OPERATION = Pattern.compile(
            "(?i)\\b(query|mutation|subscription)\\s+([_A-Za-z][_0-9A-Za-z]*)");
    private static final Pattern VARIABLE_DEFINITION = Pattern.compile("\\$([_A-Za-z][_0-9A-Za-z]*)");
    private static final Pattern ARGUMENT = Pattern.compile("(?<![\\w$])([_A-Za-z][_0-9A-Za-z]*)\\s*:");
    private static final Pattern RAW_OPERATION = Pattern.compile("(?i)^(query|mutation|subscription)\\b");
    private static final Pattern ANONYMOUS_OPERATION = Pattern.compile("(?i)\\b(mutation|subscription)\\s*(?:\\(|\\{)");
    private static final Pattern SECRET_HEADER = Pattern.compile(
            "(?im)^(set-cookie|cookie|authorization|proxy-authorization|x-api-key|x-csrf-token)\\s*:\\s*.*$");
    private static final Pattern SECRET_FIELD = Pattern.compile(
            "(?i)(password|passwd|pwd|token|secret|authorization|api[_-]?key|cookie|session(?:id)?|csrf|ssn|credit[_-]?card|card[_-]?number|email|phone|address)(\"?\\s*[:=]\\s*)(\"[^\"]*\"|[^&\\s,}]+)");
    private static final Set<String> NON_ARGUMENTS = Set.of(
            "true", "false", "null", "query", "mutation", "subscription", "fragment", "on");

    private final HttpRequest request;
    private final GraphQLSettings settings;
    private final String operationName;
    private final String operationType;
    private final String query;
    private final Map<String, Object> variables;
    private final BodyKind bodyKind;
    private final JsonObject jsonBody;
    private final String host;
    private final String path;
    private final Set<String> argumentNames;

    private GraphQLRequest(HttpRequest request, GraphQLSettings settings, String operationName,
                           String operationType, String query, Map<String, Object> variables,
                           BodyKind bodyKind, JsonObject jsonBody, Set<String> argumentNames) {
        this.request = request;
        this.settings = settings;
        this.operationName = operationName;
        this.operationType = operationType;
        this.query = query == null ? "" : query;
        this.variables = Collections.unmodifiableMap(new LinkedHashMap<>(variables));
        this.bodyKind = bodyKind;
        this.jsonBody = jsonBody;
        this.argumentNames = Collections.unmodifiableSet(new LinkedHashSet<>(argumentNames));
        this.host = value(request.headerValue("Host"), request.httpService() == null ? "" : request.httpService().host());
        String requestPath = request.pathWithoutQuery();
        this.path = requestPath == null ? "" : requestPath;
    }

    public static Optional<GraphQLRequest> parse(HttpRequest request, GraphQLSettings settings) {
        if (request == null || settings == null) return Optional.empty();
        try {
            String body = safe(request.bodyToString());
            String lowerContentType = lower(request.headerValue("Content-Type"));
            Map<String, String> urlParams = parseForm(request.query());
            String trimmedBody = body.trim();
            // Avoid splitting a large JSON document on '&' just to discover it
            // is JSON. Form parsing is only meaningful for non-JSON bodies.
            Map<String, String> bodyParams = trimmedBody.startsWith("{") || trimmedBody.startsWith("[")
                    ? Map.of() : parseForm(body);

            JsonObject json = parseJsonObject(body);
            boolean bodyIsForm = lowerContentType.contains("application/x-www-form-urlencoded");
            boolean urlHasGraphQL = urlParams.containsKey("query") || urlParams.containsKey("variables");
            boolean bodyHasGraphQL = bodyParams.containsKey("query") || bodyParams.containsKey("variables");

            String query = null;
            String operationNameField = null;
            String variablesRaw = null;
            BodyKind kind = BodyKind.NONE;

            if (json != null && (json.has("query") || json.has("variables"))) {
                query = text(json, "query");
                operationNameField = text(json, "operationName");
                variablesRaw = elementText(json.get("variables"));
                kind = BodyKind.JSON;
            } else if (bodyHasGraphQL && (bodyIsForm || body.trim().startsWith("query=") || body.trim().startsWith("variables="))) {
                query = bodyParams.get("query");
                operationNameField = bodyParams.get("operationName");
                variablesRaw = bodyParams.get("variables");
                kind = BodyKind.FORM;
            } else if (urlHasGraphQL) {
                query = urlParams.get("query");
                operationNameField = urlParams.get("operationName");
                variablesRaw = urlParams.get("variables");
                kind = BodyKind.URL;
            } else if (looksLikeRawGraphQL(body)) {
                query = body.trim();
                kind = BodyKind.RAW;
            }

            String friendly = findFriendlyName(request, json, bodyParams, urlParams, settings.operationNamesParameter());
            String docId = findDocId(request, json, bodyParams, urlParams, settings);

            boolean endpointMatches = settings.matchesEndpoint(request.pathWithoutQuery());
            // Persisted queries often omit the document entirely and send only
            // operationName + variables + extensions.persistedQuery. Keep those
            // requests instead of discarding them as non-GraphQL JSON.
            boolean persistedEnvelope = persistedEnvelope(json, bodyParams, urlParams, bodyHasGraphQL);
            if (query == null && friendly == null && docId == null && !persistedEnvelope) {
                return Optional.empty();
            }
            // Avoid treating arbitrary JSON APIs that happen to have a
            // "query" property as GraphQL. Persisted-query traffic is accepted
            // through its friendly name / doc id; endpoint traffic is accepted
            // as configured by GraphQL Tracker.
            if (!endpointMatches && friendly == null && docId == null && !looksLikeGraphQL(query)) {
                return Optional.empty();
            }

            String operationName = firstNonBlank(operationNameField, operationNameFromQuery(query), friendly, docId, "anonymous");
            String operationType = operationTypeFromQuery(query);
            Map<String, Object> variables = parseVariables(variablesRaw);
            Set<String> arguments = extractArgumentNames(query);

            return Optional.of(new GraphQLRequest(request, settings, operationName, operationType,
                    query, variables, kind, json == null ? null : json.deepCopy(), arguments));
        } catch (RuntimeException ignored) {
            return Optional.empty();
        }
    }

    /**
     * Last-resort capture for endpoint traffic that the GraphQL Tracker
     * records but the full GraphQL parser cannot classify (for example a
     * batched or malformed body). It is deliberately gated by the configured
     * operation-name parameter so ordinary JSON APIs on the same endpoint do
     * not appear as operations.
     */
    public static Optional<GraphQLRequest> fallback(HttpRequest request, GraphQLSettings settings) {
        if (request == null || settings == null || !settings.matchesEndpoint(request.pathWithoutQuery())) {
            return Optional.empty();
        }
        try {
            String body = safe(request.bodyToString());
            Map<String, String> bodyParams = parseForm(body);
            Map<String, String> urlParams = parseForm(request.query());
            JsonObject json = parseJsonObject(body);
            String friendly = findFriendlyName(request, json, bodyParams, urlParams, settings.operationNamesParameter());
            String docId = findDocId(request, json, bodyParams, urlParams, settings);
            String operationName = firstNonBlank(friendly, docId,
                    parameterValue(request, settings.operationNamesParameter(), settings.httpParameterType()));
            if (isBlank(operationName)) return Optional.empty();
            String variablesRaw = firstNonBlank(
                    json == null ? null : elementText(json.get("variables")),
                    bodyParams.get("variables"), urlParams.get("variables"));
            Map<String, Object> variables = parseVariables(variablesRaw);
            return Optional.of(new GraphQLRequest(request, settings, operationName, "query",
                    "", variables, BodyKind.NONE, json == null ? null : json.deepCopy(), Set.of()));
        } catch (RuntimeException ignored) {
            return Optional.empty();
        }
    }

    private static String parameterValue(HttpRequest request, String name, HttpParameterType type) {
        if (name == null || name.isBlank()) return null;
        try {
            return request.parameterValue(name, type);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    public HttpRequest request() { return request; }
    public GraphQLSettings settings() { return settings; }
    public String operationName() { return operationName; }
    public String operationType() { return operationType; }
    public String query() { return query; }
    public Map<String, Object> variables() { return variables; }
    public BodyKind bodyKind() { return bodyKind; }
    public String host() { return host; }
    public String path() { return path; }
    public Set<String> argumentNames() { return argumentNames; }

    public String operationKey() {
        // Named operations are stable across formatting changes. Anonymous
        // documents need a query hash so unrelated queries at the same
        // endpoint do not collapse into one record.
        String queryKey = operationName.equalsIgnoreCase("anonymous") && !query.isBlank()
                ? sha256(normalize(query)).substring(0, 16) : "";
        return (host + "|" + path + "|" + operationName + "|" + operationType
                + (queryKey.isBlank() ? "" : "|" + queryKey)).toLowerCase(Locale.ROOT);
    }

    public String bodySignature() {
        return sha256(request.method() + " " + request.url() + "\n" + request.bodyToString());
    }

    public String parameterSignature() {
        List<String> keys = new ArrayList<>(variables.keySet());
        Collections.sort(keys);
        return operationKey() + "|" + keys;
    }

    public boolean sameOperation(GraphQLRequest other) {
        if (other == null) return false;
        if (!operationName.equalsIgnoreCase(other.operationName)) return false;
        // A persisted-query envelope has no document, so its operation type is
        // unknown and defaults to "query". Do not lose a persisted mutation
        // merely because the historical request that declares the document
        // says "mutation". Known types still have to agree.
        if (!operationType.equalsIgnoreCase(other.operationType)) {
            boolean thisTypeKnown = !query.isBlank();
            boolean otherTypeKnown = !other.query.isBlank();
            if (thisTypeKnown && otherTypeKnown) return false;
            return !operationName.equalsIgnoreCase("anonymous");
        }
        // Named operations are identified by operation name + type, even if
        // the document formatting or selected fields changed. Anonymous
        // documents need a normalized-query comparison so unrelated queries at
        // the same endpoint do not get mixed together. Persisted-query traffic
        // falls back to its friendly name / doc id.
        if (!operationName.equalsIgnoreCase("anonymous")) return true;
        if (!query.isBlank() && !other.query.isBlank()) {
            return normalizedQuery().equals(other.normalizedQuery());
        }
        return true;
    }

    public Set<String> allParameterNames() {
        Set<String> names = new LinkedHashSet<>(variables.keySet());
        names.addAll(argumentNames);
        return names;
    }

    public String prettyVariables() {
        if (variables.isEmpty()) return "{}";
        return GSON.newBuilder().setPrettyPrinting().create().toJson(variables);
    }

    /**
     * Creates a new request in the original wire format with a merged variable
     * map. Content-Length is removed so Burp recalculates it.
     */
    public HttpRequest withVariables(Map<String, Object> newVariables) {
        Map<String, Object> merged = new LinkedHashMap<>(newVariables);
        String variablesJson = GSON.toJson(merged);
        switch (bodyKind) {
            case JSON -> {
                JsonObject copy = jsonBody == null ? new JsonObject() : jsonBody.deepCopy();
                JsonElement current = copy.get("variables");
                if (current != null && current.isJsonPrimitive()
                        && current.getAsJsonPrimitive().isString()) {
                    // Some clients send variables as a JSON-encoded string.
                    copy.addProperty("variables", variablesJson);
                } else {
                    copy.add("variables", JsonParser.parseString(variablesJson));
                }
                return clean(request.withBody(copy.toString()));
            }
            case FORM -> {
                return setBodyParameter(request, settings.variablesParameter(), variablesJson);
            }
            case URL -> {
                return setUrlParameter(request, settings.variablesParameter(), variablesJson);
            }
            default -> {
                return request;
            }
        }
    }

    public HttpRequest withQuery(String newQuery) {
        if (newQuery == null || bodyKind == BodyKind.NONE || bodyKind == BodyKind.RAW) return request;
        if (bodyKind == BodyKind.JSON) {
            JsonObject copy = jsonBody == null ? new JsonObject() : jsonBody.deepCopy();
            copy.addProperty("query", newQuery);
            // A persisted-query hint or document id would make the server
            // ignore the explicit document we are adding. Clear only those
            // identifiers; keep unrelated extension data and headers.
            removePersistedHints(copy);
            return clean(request.withBody(copy.toString()));
        }
        if (bodyKind == BodyKind.FORM) {
            HttpRequest out = setBodyParameter(request, "query", newQuery);
            out = removeParameter(out, settings.docIdParameter(), HttpParameterType.BODY);
            out = removeParameter(out, settings.docIdParameterTwo(), HttpParameterType.BODY);
            return removePersistedExtensionParameter(out, HttpParameterType.BODY);
        }
        if (bodyKind == BodyKind.URL) {
            HttpRequest out = setUrlParameter(request, "query", newQuery);
            out = removeParameter(out, settings.docIdParameter(), HttpParameterType.URL);
            out = removeParameter(out, settings.docIdParameterTwo(), HttpParameterType.URL);
            return removePersistedExtensionParameter(out, HttpParameterType.URL);
        }
        return request;
    }

    private void removePersistedHints(JsonObject copy) {
        if (!settings.docIdParameter().isBlank()) copy.remove(settings.docIdParameter());
        if (!settings.docIdParameterTwo().isBlank()) copy.remove(settings.docIdParameterTwo());
        JsonElement extensions = copy.get("extensions");
        if (extensions != null && extensions.isJsonObject()) {
            JsonObject object = extensions.getAsJsonObject();
            object.remove("persistedQuery");
            object.remove("persisted_query");
            if (object.size() == 0) copy.remove("extensions");
        }
    }

    private static HttpRequest removeParameter(HttpRequest request, String name, HttpParameterType type) {
        if (name == null || name.isBlank() || !request.hasParameter(name, type)) return request;
        String value = request.parameterValue(name, type);
        if (value == null) return request;
        return clean(request.withRemovedParameters(HttpParameter.parameter(name, value, type)));
    }

    private static HttpRequest removePersistedExtensionParameter(HttpRequest request, HttpParameterType type) {
        if (!request.hasParameter("extensions", type)) return request;
        String value = request.parameterValue("extensions", type);
        if (value == null
                || (!value.contains("persistedQuery") && !value.contains("persisted_query"))) {
            return request;
        }
        return removeParameter(request, "extensions", type);
    }

    public String redactedRawRequest() {
        StringBuilder out = new StringBuilder();
        String path = request.pathWithoutQuery();
        String query = request.query();
        if (query != null && !query.isBlank()) {
            // Decode before redacting so percent-encoded field names and
            // variable values are caught as well.
            try {
                query = URLDecoder.decode(query, StandardCharsets.UTF_8);
            } catch (RuntimeException ignored) {
                // Keep the original query if it is not valid percent encoding.
            }
            path = path + "?" + redactSecrets(query);
        }
        out.append(request.method()).append(' ').append(path).append(' ').append(request.httpVersion()).append("\r\n");
        for (var header : request.headers()) {
            String name = lower(header.name());
            if (isSensitiveKey(name) || name.equals("authorization") || name.equals("cookie")
                    || name.equals("proxy-authorization")) {
                out.append(header.name()).append(": <redacted>\r\n");
            } else {
                out.append(header.name()).append(": ").append(header.value()).append("\r\n");
            }
        }
        out.append("\r\n");
        String body = redactSecrets(request.bodyToString());
        out.append(body.length() > 12000 ? body.substring(0, 12000) + "\n...<truncated>" : body);
        return out.toString();
    }

    /** Redacts common credential fields in JSON, form and raw GraphQL text. */
    public static String redactSecrets(String text) {
        if (text == null || text.isEmpty()) return "";
        String trimmed = text.trim();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            try {
                JsonElement parsed = JsonParser.parseString(trimmed);
                if (parsed.isJsonObject() || parsed.isJsonArray()) return redactJson(parsed).toString();
            } catch (RuntimeException ignored) {
                // Fall through to the textual form redactor.
            }
        }
        String withoutHeaders = SECRET_HEADER.matcher(text).replaceAll("$1: <redacted>");
        Matcher matcher = SECRET_FIELD.matcher(withoutHeaders);
        StringBuilder out = new StringBuilder();
        int last = 0;
        while (matcher.find()) {
            out.append(withoutHeaders, last, matcher.start());
            out.append(matcher.group(1)).append(matcher.group(2));
            String value = matcher.group(3);
            out.append(value != null && value.startsWith("\"") ? "\"<redacted>\"" : "<redacted>");
            last = matcher.end();
        }
        out.append(withoutHeaders.substring(last));
        return out.toString();
    }

    private static JsonElement redactJson(JsonElement element) {
        if (element == null || element.isJsonNull()) return element;
        if (element.isJsonObject()) {
            JsonObject copy = new JsonObject();
            for (Map.Entry<String, JsonElement> entry : element.getAsJsonObject().entrySet()) {
                if (isSensitiveKey(entry.getKey())) copy.addProperty(entry.getKey(), "<redacted>");
                else copy.add(entry.getKey(), redactJson(entry.getValue()));
            }
            return copy;
        }
        if (element.isJsonArray()) {
            JsonArray copy = new JsonArray();
            for (JsonElement item : element.getAsJsonArray()) copy.add(redactJson(item));
            return copy;
        }
        return element.deepCopy();
    }

    public static boolean isSensitiveKey(String key) {
        if (key == null) return false;
        String normalized = lower(key).replace("_", "").replace("-", "").replace(" ", "");
        return normalized.contains("password") || normalized.contains("passwd")
                || normalized.equals("pwd") || normalized.contains("token")
                || normalized.contains("secret") || normalized.contains("authorization")
                || normalized.contains("apikey") || normalized.contains("cookie")
                || normalized.startsWith("session") || normalized.contains("csrf")
                || normalized.equals("ssn") || normalized.contains("creditcard")
                || normalized.contains("cardnumber") || normalized.contains("email")
                || normalized.equals("phone") || normalized.contains("phonenumber")
                || normalized.equals("address");
    }

    public String normalizedQuery() {
        return normalize(query);
    }

    private static HttpRequest setBodyParameter(HttpRequest request, String name, String value) {
        HttpParameter parameter = HttpParameter.parameter(name, value, HttpParameterType.BODY);
        if (request.hasParameter(name, HttpParameterType.BODY)) {
            return clean(request.withUpdatedParameters(parameter));
        }
        return clean(request.withAddedParameters(parameter));
    }

    private static HttpRequest setUrlParameter(HttpRequest request, String name, String value) {
        HttpParameter parameter = HttpParameter.parameter(name, value, HttpParameterType.URL);
        if (request.hasParameter(name, HttpParameterType.URL)) {
            return clean(request.withUpdatedParameters(parameter));
        }
        return clean(request.withAddedParameters(parameter));
    }

    /**
     * Removes framing/integrity headers that become stale when the body is
     * rewritten. Burp recalculates Content-Length for us.
     */
    private static HttpRequest clean(HttpRequest request) {
        return request.withRemovedHeader("Content-Length")
                .withRemovedHeader("Content-Encoding")
                .withRemovedHeader("Content-MD5");
    }

    private static String findFriendlyName(HttpRequest request, JsonObject json, Map<String, String> bodyParams,
                                           Map<String, String> urlParams, String name) {
        if (name == null || name.isBlank()) return null;
        String value = findAny(request, json, bodyParams, urlParams, name);
        return isBlank(value) ? null : value;
    }

    private static String findDocId(HttpRequest request, JsonObject json, Map<String, String> bodyParams,
                                    Map<String, String> urlParams, GraphQLSettings settings) {
        // Persisted-query identifiers are fully user-configurable in the
        // GraphQL Settings tab, so eClauding follows any target, not one vendor.
        for (String name : new String[]{settings.docIdParameter(), settings.docIdParameterTwo()}) {
            String value = findAny(request, json, bodyParams, urlParams, name);
            if (!isBlank(value)) return value;
        }
        return null;
    }

    private static String findAny(HttpRequest request, JsonObject json, Map<String, String> bodyParams,
                                  Map<String, String> urlParams, String name) {
        if (json != null && json.has(name) && json.get(name).isJsonPrimitive()) return json.get(name).getAsString();
        String bodyValue = bodyParams.get(name);
        if (!isBlank(bodyValue)) return bodyValue;
        String urlValue = urlParams.get(name);
        if (!isBlank(urlValue)) return urlValue;
        String headerValue = request.headerValue(name);
        return isBlank(headerValue) ? null : headerValue;
    }

    private static boolean persistedEnvelope(JsonObject json, Map<String, String> bodyParams,
                                             Map<String, String> urlParams, boolean bodyHasGraphQL) {
        if (json != null && json.has("operationName") && !text(json, "operationName").isBlank()) {
            if (json.has("variables") || hasPersistedExtension(json)) return true;
        }
        if (bodyHasGraphQL && !isBlank(bodyParams.get("operationName"))
                && !isBlank(bodyParams.get("variables"))) return true;
        return !isBlank(urlParams.get("operationName")) && !isBlank(urlParams.get("variables"));
    }

    private static boolean hasPersistedExtension(JsonObject json) {
        JsonElement extensions = json == null ? null : json.get("extensions");
        if (extensions == null || !extensions.isJsonObject()) return false;
        JsonObject object = extensions.getAsJsonObject();
        return object.has("persistedQuery") || object.has("persisted_query");
    }

    private static Map<String, Object> parseVariables(String raw) {
        Map<String, Object> variables = new LinkedHashMap<>();
        if (isBlank(raw)) return variables;
        try {
            JsonElement element = JsonParser.parseString(raw);
            if (element.isJsonObject()) {
                for (Map.Entry<String, JsonElement> entry : element.getAsJsonObject().entrySet()) {
                    variables.put(entry.getKey(), GSON.fromJson(entry.getValue(), Object.class));
                }
            }
        } catch (RuntimeException ignored) {
            // A malformed variables field is still useful to show; leave it empty.
        }
        return variables;
    }

    private static Set<String> extractArgumentNames(String query) {
        Set<String> names = new LinkedHashSet<>();
        if (isBlank(query)) return names;

        StringBuilder parentheses = new StringBuilder();
        int depth = 0;
        for (int i = 0; i < query.length(); i++) {
            char c = query.charAt(i);
            if (c == '(') {
                depth++;
                continue;
            }
            if (c == ')') {
                if (depth > 0) depth--;
                parentheses.append(' ');
                continue;
            }
            if (depth > 0) parentheses.append(c);
        }
        Matcher matcher = ARGUMENT.matcher(parentheses);
        while (matcher.find()) {
            String candidate = matcher.group(1);
            if (!candidate.startsWith("$") && !NON_ARGUMENTS.contains(lower(candidate))) {
                names.add(candidate);
            }
        }
        Matcher variables = VARIABLE_DEFINITION.matcher(query);
        while (variables.find()) names.add(variables.group(1));
        return names;
    }

    private static String operationNameFromQuery(String query) {
        if (isBlank(query)) return null;
        Matcher matcher = OPERATION.matcher(query);
        return matcher.find() ? matcher.group(2) : null;
    }

    private static String operationTypeFromQuery(String query) {
        if (isBlank(query)) return "query";
        // Find a named operation anywhere in the document: fragments may
        // precede it, and the operation keyword is not always the first token.
        Matcher operation = OPERATION.matcher(query);
        if (operation.find()) {
            String type = lower(operation.group(1));
            if (type.equals("mutation") || type.equals("subscription")) return type;
            return "query";
        }
        Matcher anonymous = ANONYMOUS_OPERATION.matcher(query);
        if (anonymous.find()) return lower(anonymous.group(1));
        return "query";
    }

    private static boolean looksLikeGraphQL(String query) {
        if (isBlank(query)) return false;
        String trimmed = query.trim();
        if (trimmed.startsWith("{")) return trimmed.contains("}");
        return OPERATION.matcher(trimmed).find()
                || trimmed.toLowerCase(Locale.ROOT).contains("fragment ")
                || trimmed.toLowerCase(Locale.ROOT).startsWith("fragment");
    }

    private static boolean looksLikeRawGraphQL(String body) {
        if (isBlank(body)) return false;
        String trimmed = body.trim();
        String lower = lower(trimmed);
        return RAW_OPERATION.matcher(trimmed).find()
                || lower.startsWith("fragment")
                || OPERATION.matcher(trimmed).find()
                || (trimmed.startsWith("{") && trimmed.contains("}") && !trimmed.startsWith("{\""));
    }

    private static JsonObject parseJsonObject(String body) {
        if (isBlank(body)) return null;
        String trimmed = body.trim();
        if (!trimmed.startsWith("{")) return null;
        try {
            JsonElement element = JsonParser.parseString(trimmed);
            return element.isJsonObject() ? element.getAsJsonObject() : null;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static Map<String, String> parseForm(String encoded) {
        Map<String, String> values = new LinkedHashMap<>();
        if (isBlank(encoded)) return values;
        for (String pair : encoded.split("&")) {
            if (pair.isEmpty()) continue;
            int index = pair.indexOf('=');
            String name = index < 0 ? pair : pair.substring(0, index);
            String value = index < 0 ? "" : pair.substring(index + 1);
            values.put(decode(name), decode(value));
        }
        return values;
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (RuntimeException ignored) {
            return value;
        }
    }

    private static String text(JsonObject object, String name) {
        JsonElement element = object.get(name);
        if (element == null || element.isJsonNull()) return null;
        if (element.isJsonPrimitive()) return element.getAsString();
        return element.toString();
    }

    private static String elementText(JsonElement element) {
        if (element == null || element.isJsonNull()) return null;
        return element.isJsonPrimitive() ? element.getAsString() : element.toString();
    }

    private static String normalize(String value) {
        if (value == null) return "";
        return value.replaceAll("(?m)#.*$", " ")
                .replaceAll("\\s+", " ")
                .trim();
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder();
            for (byte b : hash) out.append(String.format("%02x", b));
            return out.toString();
        } catch (Exception e) {
            return Integer.toHexString(value.hashCode());
        }
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (!isBlank(value)) return value;
        }
        return "anonymous";
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static String safe(String value) { return value == null ? "" : value; }
    private static String lower(String value) { return value == null ? "" : value.toLowerCase(Locale.ROOT); }
    private static String value(String value, String fallback) { return isBlank(value) ? (fallback == null ? "" : fallback) : value; }
}