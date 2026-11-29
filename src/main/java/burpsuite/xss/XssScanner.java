package burpsuite.xss;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Marker;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;

/**
 * Reflection-based XSS scanner, a Montoya rewrite of the Reflector extension.
 *
 * <p>Passive mode: every response Burp sees is searched for URL-decoded
 * copies of request parameter, cookie and header values. Reflections are
 * classified into an injection context and logged in the XSS tab.</p>
 *
 * <p>Aggressive mode (opt-in): for each reflected value the request is replayed
 * with the multi-decode probe payload
 * {@code <xss>%3Cxss%3E%253Cxss%253E\u003Cxss\u003E}
 * (raw, single-encoded, double-encoded and JSON-unicode-escaped forms). The
 * response is then checked for each form to determine whether the server
 * decodes one or more layers, and the surviving context characters decide the
 * "Vulnerable" verdict.</p>
 */
public final class XssScanner {
    /**
     * Probe payload: the same value in four encoding layers. Any layer that
     * appears decoded in a response proves server-side decoding of that kind.
     */
    static final String PAYLOAD = "<xss>%3Cxss%3E%253Cxss%253E\\u003Cxss\\u003E";
    private static final String FORM_RAW = "<xss>";
    private static final String FORM_SINGLE = "%3Cxss%3E";
    private static final String FORM_DOUBLE = "%253Cxss%253E";
    private static final String FORM_UNICODE = "\\u003Cxss\\u003E";
    /** Smallest value worth searching for (matches the original Reflector). */
    private static final int MIN_VALUE_LENGTH = 3;
    private static final int MAX_BODY_SCAN = 2_000_000;
    private static final int MAX_MATCHES_PER_VALUE = 50;
    private static final int MAX_FINDINGS_PER_RESPONSE = 40;
    private static final int MAX_AGGRESSIVE_PER_RESPONSE = 8;

    private final MontoyaApi api;
    private final XssConfig config;
    private volatile Consumer<XssFinding> listener;
    private final ExecutorService passivePool;
    private final ExecutorService aggressivePool;
    /** Bounded memory of completed aggressive probes, keyed by request+value. */
    private final Set<String> aggressiveDone = ConcurrentHashMap.newKeySet();

    public XssScanner(MontoyaApi api, XssConfig config, Consumer<XssFinding> listener) {
        this.api = api;
        this.config = config;
        this.listener = listener;
        // Bounded queues with a discard policy: when the scanner cannot keep
        // up, excess responses are skipped instead of queuing without limit
        // and instead of ever blocking Burp's HTTP pipeline.
        java.util.concurrent.ThreadFactory passiveFactory = runnable -> {
            Thread thread = new Thread(runnable, "xss-passive");
            thread.setDaemon(true);
            return thread;
        };
        this.passivePool = new java.util.concurrent.ThreadPoolExecutor(1, 1, 0L,
                java.util.concurrent.TimeUnit.MILLISECONDS,
                new java.util.concurrent.ArrayBlockingQueue<>(256),
                passiveFactory, new java.util.concurrent.ThreadPoolExecutor.DiscardPolicy());
        java.util.concurrent.ThreadFactory aggressiveFactory = runnable -> {
            Thread thread = new Thread(runnable, "xss-aggressive");
            thread.setDaemon(true);
            return thread;
        };
        this.aggressivePool = new java.util.concurrent.ThreadPoolExecutor(2, 2, 0L,
                java.util.concurrent.TimeUnit.MILLISECONDS,
                new java.util.concurrent.ArrayBlockingQueue<>(64),
                aggressiveFactory, new java.util.concurrent.ThreadPoolExecutor.DiscardPolicy());
    }

    /** Sets the finding sink after construction (used by the XSS tab). */
    public void setListener(Consumer<XssFinding> listener) {
        this.listener = listener;
    }

    /** Called for every HTTP response Burp processes, from any tool. */
    public void observe(HttpResponseReceived responseReceived) {
        XssConfig active = config;
        if (!active.enabled() || responseReceived == null) return;
        try {
            // Bounded queue behaviour: offer() drops the work when the scanner
            // cannot keep up, instead of blocking Burp's HTTP pipeline.
            passivePool.submit(() -> scanPassive(active, responseReceived));
        } catch (RejectedExecutionException ignored) {
            // Scanner is shutting down or queue full.
        }
    }

    public void shutdown() {
        passivePool.shutdownNow();
        aggressivePool.shutdownNow();
    }

    // ------------------------------------------------------------------
    // Passive scan
    // ------------------------------------------------------------------

    private void scanPassive(XssConfig active, HttpResponseReceived responseReceived) {
        try {
            HttpResponse response = responseReceived;
            HttpRequest request = responseReceived.initiatingRequest();
            if (request == null) return;

            if (active.scopeOnly() && !request.isInScope()) return;
            if (!active.contentTypeAllowed(statedType(response))) return;
            // Never scan our own probe responses: their values contain the
            // payload by construction and would only produce echo noise.
            if (request.toString().contains(FORM_SINGLE)) return;

            String body = clip(response.bodyToString(), MAX_BODY_SCAN);
            if (body.isEmpty()) return;

            List<ValueSource> sources = collectSources(request);
            int emitted = 0;
            for (ValueSource source : sources) {
                if (emitted >= MAX_FINDINGS_PER_RESPONSE) break;
                String value = source.value;
                if (value == null || value.length() < MIN_VALUE_LENGTH) continue;
                String decoded = urlDecode(value);
                if (decoded == null || decoded.length() < MIN_VALUE_LENGTH) continue;
                // Skip constant identifiers: pure alphanumeric reflections are
                // IDs that match everywhere and carry no XSS signal.
                if (!hasSpecialChar(decoded)) continue;

                int bodyMatches = countMatches(body, decoded);
                if (bodyMatches == 0) continue;
                int headerMatches = countHeaderMatches(response, decoded);

                List<int[]> offsets = matchOffsets(body, decoded);
                List<Marker> markers = markersFor(response, offsets);
                String contextLabel;
                String breakChars;
                if (active.checkContext()) {
                    StringBuilder contexts = new StringBuilder();
                    StringBuilder chars = new StringBuilder();
                    for (int[] offset : offsets) {
                        XssContextAnalyzer.Analysis analysis =
                                XssContextAnalyzer.analyze(body, offset[0]);
                        if (contexts.indexOf(analysis.context().label) < 0) {
                            if (contexts.length() > 0) contexts.append(" / ");
                            contexts.append(analysis.context().label);
                        }
                        String surviving = XssContextAnalyzer.survivingBreakChars(decoded, analysis.context());
                        for (int i = 0; i < surviving.length(); i++) {
                            char c = surviving.charAt(i);
                            if (chars.toString().indexOf(c) < 0) chars.append(c);
                        }
                    }
                    contextLabel = contexts.toString();
                    breakChars = chars.toString();
                } else {
                    contextLabel = "n/a";
                    breakChars = "";
                }

                String detail = "Reflected decoded value (" + bodyMatches + "x in body"
                        + (headerMatches > 0 ? ", " + headerMatches + "x in headers" : "") + ")";
                if (!breakChars.isBlank()) {
                    detail += "; breaks context with: " + breakChars;
                }
                XssFinding.ReflectedIn where = headerMatches > 0
                        ? (bodyMatches > 0 ? XssFinding.ReflectedIn.BOTH : XssFinding.ReflectedIn.HEADERS)
                        : XssFinding.ReflectedIn.BODY;
                emit(new XssFinding(request, response, source.label, source.type, where,
                        contextLabel, detail, bodyMatches + headerMatches,
                        !breakChars.isBlank(), markers));
                emitted++;
            }

            if (active.aggressive() && emitted > 0) {
                scheduleAggressive(active, responseReceived);
            }
        } catch (RuntimeException e) {
            log("Passive XSS scan failed: " + e);
        }
    }

    private void emit(XssFinding finding) {
        Consumer<XssFinding> current = listener;
        if (current != null) current.accept(finding);
    }

    // ------------------------------------------------------------------
    // Aggressive probe
    // ------------------------------------------------------------------

    private void scheduleAggressive(XssConfig active, HttpResponseReceived base) {
        try {
            aggressivePool.submit(() -> runAggressive(active, base));
        } catch (RejectedExecutionException ignored) {
            // Scanner is shutting down.
        }
    }

    private void runAggressive(XssConfig active, HttpResponseReceived base) {
        try {
            HttpRequest request = base.initiatingRequest();
            if (request == null) return;
            String signature = requestSignature(request);
            int sent = 0;
            for (ValueSource source : collectSources(request)) {
                if (sent >= MAX_AGGRESSIVE_PER_RESPONSE) return;
                String value = source.value;
                if (value == null || value.length() < MIN_VALUE_LENGTH) continue;
                String probeKey = signature + "|" + source.type + "|" + source.label;
                if (!aggressiveDone.add(probeKey)) continue;
                if (aggressiveDone.size() > 1024) aggressiveDone.clear();

                HttpRequest probe = withPayload(request, source, payloadFor(source));
                if (probe == null) continue;
                throttle();
                HttpRequestResponse response;
                try {
                    response = api.http().sendRequest(probe,
                            RequestOptions.requestOptions().withResponseTimeout(15_000));
                } catch (RuntimeException e) {
                    continue;
                }
                if (response == null || response.response() == null) continue;
                sent++;
                analyseProbeResponse(response, source);
            }
        } catch (RuntimeException e) {
            log("Aggressive XSS scan failed: " + e);
        }
    }

    /**
     * Sends the probe with the value re-encoded for transport: URL parameters
     * need {@code <}/{@code >} percent-encoded to survive the request line;
     * JSON values need the backslash doubled so the server-side JSON parser
     * reconstructs the literal {@code \u003C} sequence.
     */
    private String payloadFor(ValueSource source) {
        if (source.type == XssFinding.Source.URL_PARAM) {
            return PAYLOAD.replace("<", "%3C").replace(">", "%3E");
        }
        if (source.type == XssFinding.Source.JSON_PARAM) {
            return PAYLOAD.replace("\\", "\\\\");
        }
        return PAYLOAD;
    }

    private void analyseProbeResponse(HttpRequestResponse probe, ValueSource source) {
        HttpResponse response = probe.response();
        String body = clip(response.bodyToString(), MAX_BODY_SCAN);
        boolean raw = body.contains(FORM_RAW) || countHeaderMatches(response, FORM_RAW) > 0;
        boolean singleEcho = body.contains(FORM_SINGLE) || countHeaderMatches(response, FORM_SINGLE) > 0;
        boolean doubleEcho = body.contains(FORM_DOUBLE) || countHeaderMatches(response, FORM_DOUBLE) > 0;
        boolean unicodeEcho = body.contains(FORM_UNICODE) || countHeaderMatches(response, FORM_UNICODE) > 0;
        if (!raw && !singleEcho && !doubleEcho && !unicodeEcho) return;

        int matches = countMatches(body, FORM_RAW);
        String decode;
        if (raw && !singleEcho && !doubleEcho) {
            decode = "server decoded 2+ layers (raw, single and double encoded forms all vanished into <xss>)";
        } else if (raw) {
            decode = "server decoded at least one layer";
        } else {
            decode = "no decoding - payload echoed as-is";
        }
        if (unicodeEcho) decode += "; JSON-escape echoed literally";
        else if (raw) decode += "; JSON-escape decoded";

        String contextLabel = "n/a";
        String breakChars = "";
        boolean vulnerable = false;
        List<Marker> markers = raw ? markersFor(response, matchOffsets(body, FORM_RAW)) : List.of();
        if (raw && matches > 0) {
            StringBuilder contexts = new StringBuilder();
            for (int[] offset : matchOffsets(body, FORM_RAW)) {
                XssContextAnalyzer.Analysis analysis = XssContextAnalyzer.analyze(body, offset[0]);
                if (contexts.indexOf(analysis.context().label) < 0) {
                    if (contexts.length() > 0) contexts.append(" / ");
                    contexts.append(analysis.context().label);
                }
                String surviving = XssContextAnalyzer.survivingBreakChars(FORM_RAW, analysis.context());
                if (!surviving.isEmpty()) vulnerable = true;
                for (int i = 0; i < surviving.length(); i++) {
                    char c = surviving.charAt(i);
                    if (breakChars.indexOf(c) < 0) breakChars += c;
                }
            }
            contextLabel = contexts.toString();
        }

        String detail = "Probe payload reflected: <xss> x" + matches
                + (singleEcho ? ", %3C form echoed" : "")
                + (doubleEcho ? ", %253C form echoed" : "")
                + (unicodeEcho ? ", \\u003C form echoed" : "")
                + " - " + decode;
        if (!breakChars.isBlank()) detail += "; breaks context with: " + breakChars;

        emit(new XssFinding(probe.request(), response, source.label + " (probe)", source.type,
                XssFinding.ReflectedIn.BODY, contextLabel, detail, matches, vulnerable, markers));
    }

    /**
     * Replaces the value of one source with the probe payload. Body length
     * changes are compensated by rewriting Content-Length.
     */
    private HttpRequest withPayload(HttpRequest request, ValueSource source, String payload) {
        try {
            switch (source.type) {
                case URL_PARAM -> {
                    return request.withUpdatedParameters(
                            HttpParameter.urlParameter(source.label, payload));
                }
                case BODY_PARAM -> {
                    return request.withUpdatedParameters(
                            HttpParameter.bodyParameter(source.label, payload));
                }
                case JSON_PARAM -> {
                    return request.withUpdatedParameters(
                            HttpParameter.parameter(source.label, payload, HttpParameterType.JSON));
                }
                case COOKIE -> {
                    return request.withUpdatedParameters(
                            HttpParameter.cookieParameter(source.label, payload));
                }
                case HEADER -> {
                    return request.withHeader(source.label, payload);
                }
            }
        } catch (RuntimeException e) {
            return null;
        }
        return request;
    }

    // ------------------------------------------------------------------
    // Value extraction
    // ------------------------------------------------------------------

    private record ValueSource(String label, String value, XssFinding.Source type) { }

    private List<ValueSource> collectSources(HttpRequest request) {
        List<ValueSource> out = new ArrayList<>();
        try {
            for (ParsedHttpParameter parameter : request.parameters()) {
                HttpParameterType type = parameter.type();
                XssFinding.Source source;
                switch (type) {
                    case URL -> source = XssFinding.Source.URL_PARAM;
                    case COOKIE -> source = XssFinding.Source.COOKIE;
                    case JSON -> source = XssFinding.Source.JSON_PARAM;
                    default -> source = XssFinding.Source.BODY_PARAM;
                }
                out.add(new ValueSource(parameter.name(), parameter.value(), source));
            }
            for (burp.api.montoya.http.message.HttpHeader header : request.headers()) {
                String name = header.name();
                String lower = name.toLowerCase(Locale.ROOT);
                // Content-Length never carries user-controlled reflection; a
                // modified Cookie header is covered by the cookie parameter.
                if (lower.equals("content-length") || lower.equals("cookie")) continue;
                out.add(new ValueSource(name, header.value(), XssFinding.Source.HEADER));
            }
        } catch (RuntimeException e) {
            log("Failed to parse request values: " + e);
        }
        return out;
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static String statedType(HttpResponse response) {
        try {
            var stated = response.statedMimeType();
            if (stated != null && stated != burp.api.montoya.http.message.MimeType.NONE
                    && stated != burp.api.montoya.http.message.MimeType.UNRECOGNIZED
                    && stated != burp.api.montoya.http.message.MimeType.AMBIGUOUS) {
                return stated.toString();
            }
            var inferred = response.inferredMimeType();
            if (inferred != null) return inferred.toString();
        } catch (RuntimeException ignored) { }
        return "";
    }

    private static String urlDecode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (RuntimeException e) {
            return value;
        }
    }

    private static boolean hasSpecialChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!(Character.isLetterOrDigit(c))) return true;
        }
        return false;
    }

    private static int countMatches(String haystack, String needle) {
        if (haystack == null || needle == null || needle.isEmpty()) return 0;
        int count = 0;
        int index = 0;
        while ((index = haystack.indexOf(needle, index)) >= 0 && count < MAX_MATCHES_PER_VALUE * 4) {
            count++;
            index += needle.length();
        }
        return count;
    }

    private static List<int[]> matchOffsets(String haystack, String needle) {
        List<int[]> out = new ArrayList<>();
        if (haystack == null || needle == null || needle.isEmpty()) return out;
        int index = 0;
        while (out.size() < MAX_MATCHES_PER_VALUE
                && (index = haystack.indexOf(needle, index)) >= 0) {
            out.add(new int[]{index, index + needle.length()});
            index += needle.length();
        }
        return out;
    }

    /** Converts body-relative match offsets into whole-response markers. */
    private static List<Marker> markersFor(HttpResponse response, List<int[]> bodyOffsets) {
        int bodyOffset;
        try {
            bodyOffset = response.bodyOffset();
        } catch (RuntimeException e) {
            bodyOffset = 0;
        }
        List<Marker> out = new ArrayList<>();
        for (int[] range : bodyOffsets) {
            try {
                out.add(Marker.marker(bodyOffset + range[0], bodyOffset + range[1]));
            } catch (RuntimeException ignored) {
                // Out-of-range marker would break the editor.
            }
        }
        return out;
    }

    private static int countHeaderMatches(HttpResponse response, String needle) {
        int count = 0;
        for (burp.api.montoya.http.message.HttpHeader header : response.headers()) {
            String value = header.value();
            if (value != null && value.contains(needle)) count++;
        }
        return count;
    }

    private static String clip(String value, int max) {
        if (value == null) return "";
        return value.length() <= max ? value : value.substring(0, max);
    }

    private static String requestSignature(HttpRequest request) {
        try {
            return request.method() + " " + request.url() + "\n" + request.bodyToString();
        } catch (RuntimeException e) {
            return String.valueOf(System.identityHashCode(request));
        }
    }

    private void throttle() {
        try {
            Thread.sleep(100);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void log(String message) {
        try {
            api.logging().logToError(message);
        } catch (RuntimeException ignored) { }
    }
}
