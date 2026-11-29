package burpsuite.eclauding;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Correlates one GraphQL operation with every matching request that Burp has
 * seen (Proxy history + Target site map + requests captured by eClauding).
 *
 * <p>The output is a bounded set of candidate requests. Each candidate keeps
 * the original wire format but fills in variable names/values that were
 * observed on the same operation elsewhere. When the base query document does
 * not declare a newly discovered variable, a matching query document from the
 * same operation is used so the generated request is syntactically valid.</p>
 */
public final class GraphQLDiscovery {
    private static final Gson GSON = new Gson();
    private static final int MAX_HISTORY = 30000;
    private static final Pattern SENSITIVE_LITERAL = Pattern.compile(
            "(?<!\\$)\\b([A-Za-z_][A-Za-z0-9_]*)\\s*:\\s*(?:\"[^\"]*\"|-?\\d+(?:\\.\\d+)?|true|false|null|\\[[^\\]]*\\])");

    public static final class Candidate {
        private final HttpRequest request;
        private final Map<String, Object> variables;
        private final Set<String> addedVariables;
        private final String origin;
        private final String label;

        Candidate(HttpRequest request, Map<String, Object> variables, Set<String> addedVariables,
                  String origin, String label) {
            this.request = request;
            this.variables = variables;
            this.addedVariables = addedVariables;
            this.origin = origin;
            this.label = label;
        }

        public HttpRequest request() { return request; }
        public Map<String, Object> variables() { return variables; }
        public Set<String> addedVariables() { return addedVariables; }
        public String origin() { return origin; }
        public String label() { return label; }

        /** Candidate variables with credentials/PII redacted, for review and prompts. */
        public String redactedVariables() {
            String json = new GsonBuilder().setPrettyPrinting().create().toJson(variables);
            return GraphQLRequest.redactSecrets(json);
        }
    }

    public static final class Result {
        private final List<Candidate> candidates;
        private final int matchCount;
        private final Map<String, List<String>> variableSamples;
        private final Set<String> newVariables;
        private final Set<String> argumentNames;
        private final Set<String> hosts;
        private final String summary;
        private final String error;

        Result(List<Candidate> candidates, int matchCount, Map<String, List<String>> variableSamples,
               Set<String> newVariables, Set<String> argumentNames, Set<String> hosts,
               String summary, String error) {
            this.candidates = candidates;
            this.matchCount = matchCount;
            this.variableSamples = variableSamples;
            this.newVariables = newVariables;
            this.argumentNames = argumentNames;
            this.hosts = hosts;
            this.summary = summary;
            this.error = error;
        }

        public List<Candidate> candidates() { return candidates; }
        public int matchCount() { return matchCount; }
        public Map<String, List<String>> variableSamples() { return variableSamples; }
        public Set<String> newVariables() { return newVariables; }
        public Set<String> argumentNames() { return argumentNames; }
        public Set<String> hosts() { return hosts; }
        public String summary() { return summary; }
        public String error() { return error; }
        public boolean hasCandidates() { return !candidates.isEmpty(); }
    }

    private final MontoyaApi api;
    private final GraphQLSettings settings;
    private final int maxCandidates;

    public GraphQLDiscovery(MontoyaApi api, GraphQLSettings settings, int maxCandidates) {
        this.api = api;
        this.settings = settings;
        this.maxCandidates = Math.max(1, maxCandidates);
    }

    public Result discover(GraphQLRequest base, List<HttpRequest> extraRequests) {
        return discover(base, extraRequests, Set.of());
    }

    public Result discover(GraphQLRequest base, List<HttpRequest> extraRequests, Set<String> excluded) {
        try {
            List<HttpRequest> all = collectRequests(extraRequests);
            List<GraphQLRequest> matches = new ArrayList<>();
            String wanted = base.operationName().toLowerCase(Locale.ROOT);
            String baseHost = base.host() == null ? "" : base.host().toLowerCase(Locale.ROOT);
            String baseHash = base.bodySignature();

            Set<String> skipped = excluded == null ? Set.of() : excluded;
            for (HttpRequest request : all) {
                checkInterrupted();
                if (request == null) continue;
                if (skipped.contains(signature(request))) continue;
                String body = request.bodyToString();
                // Include the full URL: URL-carried GraphQL (query/variables
                // in the query string, empty body) must survive the prefilter.
                String quick = (request.url() + " " + body).toLowerCase(Locale.ROOT);
                // Persisted/friendly-name requests may contain neither a query
                // document nor the operation name in the query string. Include
                // the common GraphQL envelope keys and the user-configured
                // parameter names from the GraphQL Settings tab so requests
                // for ANY target are correlated instead of silently skipped.
                if (!quick.contains(wanted)
                        && !quick.contains("graphql")
                        && !quick.contains("query")
                        && !quick.contains("mutation")
                        && !quick.contains("subscription")
                        && !quick.contains("variables")
                        && !quick.contains(settings.operationNamesParameter().toLowerCase(Locale.ROOT))
                        && !quick.contains(settings.docIdParameter().toLowerCase(Locale.ROOT))
                        && !quick.contains(settings.docIdParameterTwo().toLowerCase(Locale.ROOT))) {
                    continue;
                }
                GraphQLRequest parsed = GraphQLRequest.parse(request, settings).orElse(null);
                if (parsed == null || !parsed.sameOperation(base)) continue;
                if (parsed.bodySignature().equals(baseHash)) continue;
                matches.add(parsed);
            }

            matches.sort(Comparator
                    .comparing((GraphQLRequest r) -> !host(r).equalsIgnoreCase(baseHost))
                    .thenComparing(GraphQLRequest::bodySignature));

            Map<String, List<String>> samples = new LinkedHashMap<>();
            Map<String, Object> sampleValues = new LinkedHashMap<>();
            Set<String> argumentNames = new LinkedHashSet<>(base.argumentNames());
            Set<String> hosts = new LinkedHashSet<>();

            for (GraphQLRequest match : matches) {
                checkInterrupted();
                hosts.add(host(match));
                argumentNames.addAll(match.argumentNames());
                for (Map.Entry<String, Object> entry : match.variables().entrySet()) {
                    // Never synthesize values for credentials/PII. The variable
                    // name is still reported, and the base request keeps its own
                    // value, but eClauding must not replay another user's secret
                    // or personal data in an automatically generated request.
                    if (GraphQLRequest.isSensitiveKey(entry.getKey())) {
                        samples.computeIfAbsent(entry.getKey(), ignored -> new ArrayList<>());
                        continue;
                    }
                    String rendered = render(entry.getValue());
                    if (rendered.isBlank()) continue;
                    samples.computeIfAbsent(entry.getKey(), ignored -> new ArrayList<>());
                    List<String> values = samples.get(entry.getKey());
                    if (!values.contains(rendered) && values.size() < 5) values.add(rendered);
                    // Keep the first real value so aggregate candidates
                    // preserve JSON object/array types instead of turning them
                    // into rendered strings.
                    if (!sampleValues.containsKey(entry.getKey())) {
                        sampleValues.put(entry.getKey(), entry.getValue());
                    }
                }
            }

            Set<String> newVariables = new LinkedHashSet<>(samples.keySet());
            newVariables.removeAll(base.variables().keySet());
            argumentNames.removeAll(base.argumentNames());

            List<Candidate> candidates = buildCandidates(base, matches, sampleValues, newVariables);
            String summary = buildSummary(base, matches.size(), candidates.size(), samples, newVariables, argumentNames, hosts);
            return new Result(candidates, matches.size(), samples, newVariables, argumentNames, hosts, summary, null);
        } catch (RuntimeException e) {
            String detail = GraphQLRequest.redactSecrets(e.getMessage());
            return new Result(List.of(), 0, Map.of(), Set.of(), Set.of(), Set.of(),
                    "History scan failed: " + detail, detail);
        }
    }

    private List<Candidate> buildCandidates(GraphQLRequest base, List<GraphQLRequest> matches,
                                            Map<String, Object> sampleValues, Set<String> newVariables) {
        List<Candidate> candidates = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        seen.add(base.bodySignature());
        String baseHost = base.host() == null ? "" : base.host().toLowerCase(Locale.ROOT);

        // First pass: use each matching request's own variable values. This
        // preserves meaningful combinations (for example an admin role value
        // seen together with an email value) and, crucially, also creates a
        // candidate when a key already exists in the base request but the
        // history exercised a different value for it.
        for (GraphQLRequest match : matches) {
            checkInterrupted();
            Map<String, Object> merged = new LinkedHashMap<>(base.variables());
            Set<String> changed = new LinkedHashSet<>();
            for (Map.Entry<String, Object> entry : match.variables().entrySet()) {
                if (GraphQLRequest.isSensitiveKey(entry.getKey())) continue;
                Object existing = merged.get(entry.getKey());
                if (!merged.containsKey(entry.getKey()) || !java.util.Objects.equals(existing, entry.getValue())) {
                    merged.put(entry.getKey(), entry.getValue());
                    changed.add(entry.getKey());
                }
            }
            // Keep this candidate faithful to the request it came from. The
            // aggregate candidate below combines values across requests.
            if (changed.isEmpty()) continue;
            String queryOverride = queryFor(base, matches, changed);
            addCandidate(candidates, seen, base, merged, changed, host(match),
                    (host(match).equalsIgnoreCase(baseHost) ? "same host" : "cross host") + " / " + match.path(),
                    queryOverride);
            if (candidates.size() >= maxCandidates) return candidates;
        }

        // Second pass: one aggregate candidate containing every discovered
        // variable. This is useful when the useful values are spread over
        // several requests rather than a single one.
        if (!newVariables.isEmpty() || !sampleValues.isEmpty()) {
            Map<String, Object> merged = new LinkedHashMap<>(base.variables());
            Set<String> changed = new LinkedHashSet<>();
            for (Map.Entry<String, Object> entry : sampleValues.entrySet()) {
                if (!merged.containsKey(entry.getKey())) {
                    merged.put(entry.getKey(), entry.getValue());
                    changed.add(entry.getKey());
                }
            }
            if (!changed.isEmpty() && candidates.size() < maxCandidates) {
                addCandidate(candidates, seen, base, merged, changed, "aggregate",
                        "all discovered parameters", queryFor(base, matches, changed));
            }
        }
        return candidates;
    }

    private void addCandidate(List<Candidate> candidates, Set<String> seen, GraphQLRequest base,
                              Map<String, Object> variables, Set<String> added, String origin, String label,
                              String queryOverride) {
        try {
            // A variable that is not declared in the document would make the
            // server reject the request. Do not add a broken candidate when no
            // safe historical document declares every new variable.
            if (queryOverride == null && !base.query().isBlank()
                    && !declaresAll(base.query(), added)) return;
            HttpRequest generated;
            String suffix = "";
            if (queryOverride != null && !queryOverride.equals(base.query())) {
                GraphQLRequest withQuery = GraphQLRequest.parse(base.withQuery(queryOverride), base.settings())
                        .orElse(null);
                if (withQuery == null) return;
                generated = withQuery.withVariables(variables);
                suffix = " / query document from history";
            } else {
                generated = base.withVariables(variables);
            }
            String signature = generated.method() + " " + generated.url() + "\n" + generated.bodyToString();
            if (!seen.add(signature)) return;
            String description = (added.isEmpty() ? "new combination" : "added: " + String.join(", ", added));
            candidates.add(new Candidate(generated, new LinkedHashMap<>(variables), new LinkedHashSet<>(added),
                    origin, description + " (" + label + suffix + ")"));
        } catch (RuntimeException ignored) {
            // A request format we cannot safely rewrite is skipped, not fatal.
        }
    }

    /**
     * If the base document does not declare every newly discovered variable,
     * prefer a query document seen for the same operation that does. Adding a
     * variable to the JSON alone would otherwise produce a request the server
     * rejects as an undeclared variable.
     */
    private static String queryFor(GraphQLRequest base, List<GraphQLRequest> matches, Set<String> names) {
        if (names == null || names.isEmpty() || declaresAll(base.query(), names)) return null;
        for (GraphQLRequest match : matches) {
            if (!match.query().isBlank() && !hasSensitiveLiteral(match.query())
                    && declaresAll(match.query(), names)) {
                return match.query();
            }
        }
        return null;
    }

    private static boolean hasSensitiveLiteral(String query) {
        if (query == null || query.isBlank()) return false;
        Matcher matcher = SENSITIVE_LITERAL.matcher(query);
        while (matcher.find()) {
            if (GraphQLRequest.isSensitiveKey(matcher.group(1))) return true;
        }
        return false;
    }

    private static boolean declaresAll(String query, Set<String> names) {
        if (query == null || query.isBlank()) return false;
        for (String name : names) {
            if (name == null || name.isBlank()) return false;
            Pattern reference = Pattern.compile("\\$" + Pattern.quote(name) + "(?![A-Za-z0-9_])");
            if (!reference.matcher(query).find()) return false;
        }
        return true;
    }

    private List<HttpRequest> collectRequests(List<HttpRequest> extra) {
        Map<String, HttpRequest> unique = new LinkedHashMap<>();
        try {
            for (ProxyHttpRequestResponse item : api.proxy().history()) {
                checkInterrupted();
                if (item == null) continue;
                addRequest(unique, item.finalRequest() != null ? item.finalRequest() : item.request());
                if (unique.size() >= MAX_HISTORY) break;
            }
        } catch (RuntimeException ignored) {
            // Proxy history can be unavailable during shutdown.
        }
        if (unique.size() < MAX_HISTORY) {
            try {
                for (HttpRequestResponse item : api.siteMap().requestResponses()) {
                    checkInterrupted();
                    if (item == null) continue;
                    addRequest(unique, item.request());
                    if (unique.size() >= MAX_HISTORY) break;
                }
            } catch (RuntimeException ignored) {
                // Site map access is best effort.
            }
        }
        if (extra != null) {
            for (HttpRequest request : extra) {
                checkInterrupted();
                addRequest(unique, request);
                if (unique.size() >= MAX_HISTORY) break;
            }
        }
        return new ArrayList<>(unique.values());
    }

    private void addRequest(Map<String, HttpRequest> unique, HttpRequest request) {
        if (request == null) return;
        unique.putIfAbsent(signature(request), request);
    }

    private static String signature(HttpRequest request) {
        return request.method() + " " + request.url() + "\n" + request.bodyToString();
    }

    private static String buildSummary(GraphQLRequest base, int matches, int candidates,
                                       Map<String, List<String>> samples, Set<String> newVariables,
                                       Set<String> argumentNames, Set<String> hosts) {
        StringBuilder out = new StringBuilder();
        out.append("Operation: ").append(base.operationName()).append(" (").append(base.operationType()).append(")\n");
        out.append("Endpoint: ").append(base.host()).append(base.path()).append("\n");
        out.append("Matching requests in Burp history: ").append(matches).append("\n");
        out.append("Hosts observed: ").append(hosts.isEmpty() ? "(none)" : String.join(", ", hosts)).append("\n");
        out.append("Generated candidates: ").append(candidates).append("\n");
        out.append("Variables in this request: ")
                .append(base.variables().isEmpty() ? "(none)" : String.join(", ", base.variables().keySet())).append("\n");
        out.append("New variables discovered: ")
                .append(newVariables.isEmpty() ? "(none)" : String.join(", ", newVariables)).append("\n");
        out.append("Query arguments discovered: ")
                .append(argumentNames.isEmpty() ? "(none)" : String.join(", ", argumentNames)).append("\n");
        if (!samples.isEmpty()) {
            out.append("\nObserved values:\n");
            for (Map.Entry<String, List<String>> entry : samples.entrySet()) {
                String values = GraphQLRequest.isSensitiveKey(entry.getKey())
                        ? "<redacted>" : String.join(" | ", entry.getValue());
                out.append("  ").append(entry.getKey()).append(" = ").append(values).append("\n");
            }
        }
        return out.toString();
    }

    private static void checkInterrupted() {
        if (Thread.currentThread().isInterrupted()) {
            throw new IllegalStateException("Scan interrupted");
        }
    }

    private static String host(GraphQLRequest request) {
        return request.host() == null ? "" : request.host();
    }

    private static String render(Object value) {
        String rendered = value == null ? "null"
                : value instanceof String string ? string : GSON.toJson(value);
        return rendered.length() > 400 ? rendered.substring(0, 400) + "...<truncated>" : rendered;
    }

    private static boolean isBlank(Object value) {
        return value == null || String.valueOf(value).isBlank();
    }
}