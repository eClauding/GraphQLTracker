package burpsuite.eclauding;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burpsuite.xss.XssScanner;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;

/**
 * Feeds eClauding from Proxy HTTP history only. Incoming traffic already
 * lands in history, so capturing other tools would duplicate work and
 * pollute the operation table with tool-generated noise.
 * <p>
 * When a delegate is supplied it also runs the original GraphQL Tracker
 * handler, so both tabs are fed by one registered HTTP handler.
 */
public final class EClaudingHttpHandler implements HttpHandler {
    private final EClaudingEngine engine;
    private final HttpHandler delegate;
    private final XssScanner xssScanner;

    public EClaudingHttpHandler(EClaudingEngine engine) {
        this(engine, null, null);
    }

    public EClaudingHttpHandler(EClaudingEngine engine, HttpHandler delegate) {
        this(engine, delegate, null);
    }

    public EClaudingHttpHandler(EClaudingEngine engine, HttpHandler delegate, XssScanner xssScanner) {
        this.engine = engine;
        this.delegate = delegate;
        this.xssScanner = xssScanner;
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        if (delegate == null) return RequestToBeSentAction.continueWith(requestToBeSent);
        try {
            return delegate.handleHttpRequestToBeSent(requestToBeSent);
        } catch (RuntimeException ignored) {
            return RequestToBeSentAction.continueWith(requestToBeSent);
        }
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        ResponseReceivedAction action = ResponseReceivedAction.continueWith(responseReceived);
        if (delegate != null) {
            try {
                action = delegate.handleHttpResponseReceived(responseReceived);
            } catch (RuntimeException ignored) {
                // Keep the original Logger failure from breaking eClauding capture.
            }
        }
        // The XSS scanner is tool-agnostic: it checks every response Burp
        // processes, not only Proxy traffic.
        if (xssScanner != null) {
            try {
                xssScanner.observe(responseReceived);
            } catch (RuntimeException ignored) {
                // An extension handler must never break Burp traffic.
            }
        }
        if (engine != null && isHistoryTraffic(responseReceived)) {
            String source = "Proxy history";
            try {
                if (responseReceived.toolSource() != null && responseReceived.toolSource().toolType() != null) {
                    source = responseReceived.toolSource().toolType().toolName();
                }
            } catch (RuntimeException ignored) {
                // Tool metadata is optional; capture the traffic with a generic source.
            }
            try {
                engine.capture(responseReceived.initiatingRequest(), responseReceived, source);
            } catch (RuntimeException ignored) {
                // An extension handler must never break Burp traffic.
            }
        }
        return action;
    }

    /**
     * Only Proxy traffic is ingested for eClauding. Proxy covers the HTTP
     * history that the user asked to trace; other Burp tools are ignored
     * because their relevant traffic already arrives through history.
     */
    private static boolean isHistoryTraffic(HttpResponseReceived responseReceived) {
        try {
            return responseReceived.toolSource() != null
                    && responseReceived.toolSource().toolType() == ToolType.PROXY;
        } catch (RuntimeException ignored) {
            return false;
        }
    }
}
