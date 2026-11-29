package burpsuite.xss;

import burp.api.montoya.core.Marker;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.List;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/** One row of the XSS tab: a reflected value with its context and verdict. */
public final class XssFinding {
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    enum Source { URL_PARAM, BODY_PARAM, JSON_PARAM, COOKIE, HEADER }
    enum ReflectedIn { BODY, HEADERS, BOTH }

    private final HttpRequest request;
    private final HttpResponse response;
    private final String source;
    private final Source sourceType;
    private final ReflectedIn reflectedIn;
    private final String context;
    private final String detail;
    private final int matches;
    private final boolean vulnerable;
    private final long time;
    private final List<Marker> markers;

    XssFinding(HttpRequest request, HttpResponse response, String source, Source sourceType,
               ReflectedIn reflectedIn, String context, String detail, int matches,
               boolean vulnerable, List<Marker> markers) {
        this.request = request;
        this.response = response;
        this.source = source;
        this.sourceType = sourceType;
        this.reflectedIn = reflectedIn;
        this.context = context;
        this.detail = detail;
        this.matches = matches;
        this.vulnerable = vulnerable;
        this.time = System.currentTimeMillis();
        this.markers = markers == null ? List.of() : markers;
    }

    HttpRequest request() { return request; }
    HttpResponse response() { return response; }
    String source() { return source; }
    Source sourceType() { return sourceType; }
    ReflectedIn reflectedIn() { return reflectedIn; }
    String context() { return context; }
    String detail() { return detail; }
    int matches() { return matches; }
    boolean vulnerable() { return vulnerable; }

    String host() {
        try {
            return request == null ? "" : request.headerValue("Host");
        } catch (RuntimeException e) {
            return "";
        }
    }

    String path() {
        try {
            return request == null ? "" : request.pathWithoutQuery();
        } catch (RuntimeException e) {
            return "";
        }
    }

    String severity() { return vulnerable ? "Vulnerable" : "Possible"; }
    String timeLabel() { return TIME.format(java.time.Instant.ofEpochMilli(time)); }

    /** Response with the reflected ranges highlighted for the viewer. */
    HttpResponse highlightedResponse() {
        if (response == null || markers.isEmpty()) return response;
        try {
            return response.withMarkers(markers);
        } catch (RuntimeException e) {
            return response;
        }
    }
}
