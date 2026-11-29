package burpsuite.eclauding;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

public final class OperationEntry {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final HttpRequest request;
    private final HttpResponse response;
    private final String source;
    private final boolean generated;
    private final Set<String> addedVariables;
    private final long timestamp;

    public OperationEntry(HttpRequest request, HttpResponse response, String source,
                          boolean generated, Set<String> addedVariables) {
        this(request, response, source, generated, addedVariables, System.currentTimeMillis());
    }

    public OperationEntry(HttpRequest request, HttpResponse response, String source,
                          boolean generated, Set<String> addedVariables, long timestamp) {
        this.request = request;
        this.response = response;
        this.source = source == null ? "Burp" : source;
        this.generated = generated;
        this.addedVariables = addedVariables == null
                ? Collections.emptySet()
                : Collections.unmodifiableSet(new LinkedHashSet<>(addedVariables));
        this.timestamp = timestamp <= 0 ? System.currentTimeMillis() : timestamp;
    }

    public HttpRequest request() { return request; }
    public HttpResponse response() { return response; }
    public String source() { return source; }
    public boolean generated() { return generated; }
    public Set<String> addedVariables() { return addedVariables; }
    public long timestamp() { return timestamp; }
    public String timeLabel() {
        return TIME.format(Instant.ofEpochMilli(timestamp).atZone(ZoneId.systemDefault()));
    }

    public String signature() {
        return request.method() + " " + request.url() + "\n" + request.bodyToString();
    }

    public String statusLabel() {
        if (response == null) return generated ? "not sent" : "captured";
        return String.valueOf(response.statusCode());
    }
}