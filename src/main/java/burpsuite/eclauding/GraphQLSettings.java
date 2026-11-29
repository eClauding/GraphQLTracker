package burpsuite.eclauding;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.persistence.PersistedObject;

import java.util.Locale;

import static burp.api.montoya.http.message.params.HttpParameter.parameter;

/**
 * The subset of GraphQL Tracker settings that eClauding needs. Keeping this as
 * a value object makes the parser testable without a live Montoya API.
 */
public final class GraphQLSettings {
    private final String endpoint;
    private final String operationNamesParameter;
    private final String variablesParameter;
    private final String docIdParameter;
    private final String docIdParameterTwo;
    private final String parameterType;

    public GraphQLSettings(String endpoint, String operationNamesParameter, String variablesParameter,
                           String docIdParameter, String docIdParameterTwo, String parameterType) {
        this.endpoint = endpoint == null ? "" : endpoint.trim();
        this.operationNamesParameter = blankTo(operationNamesParameter, "fb_api_req_friendly_name");
        this.variablesParameter = blankTo(variablesParameter, "variables");
        this.docIdParameter = blankTo(docIdParameter, "doc_id");
        this.docIdParameterTwo = blankTo(docIdParameterTwo, "client_doc_id");
        this.parameterType = blankTo(parameterType, "BODY");
    }

    public GraphQLSettings(String endpoint, String operationNamesParameter, String variablesParameter,
                           String parameterType) {
        this(endpoint, operationNamesParameter, variablesParameter, "doc_id", "client_doc_id", parameterType);
    }

    public static GraphQLSettings from(PersistedObject persistence) {
        return new GraphQLSettings(
                persistence.getString("graphQLEndpoint"),
                persistence.getString("operationNamesParameter"),
                persistence.getString("variablesParameter"),
                persistence.getString("docIDParameter"),
                persistence.getString("docIDParameterTwo"),
                persistence.getString("parameterType")
        );
    }

    public String endpoint() { return endpoint; }
    public String operationNamesParameter() { return operationNamesParameter; }
    public String variablesParameter() { return variablesParameter; }
    public String docIdParameter() { return docIdParameter; }
    public String docIdParameterTwo() { return docIdParameterTwo; }
    public String parameterType() { return parameterType; }

    public boolean matchesEndpoint(String pathWithoutQuery) {
        if (endpoint.isBlank()) return true;
        return pathWithoutQuery != null
                && pathWithoutQuery.toLowerCase(Locale.ROOT).contains(endpoint.toLowerCase(Locale.ROOT));
    }

    public HttpParameterType httpParameterType() {
        return switch (parameterType.toUpperCase(Locale.ROOT)) {
            case "URL" -> HttpParameterType.URL;
            case "JSON" -> HttpParameterType.JSON;
            default -> HttpParameterType.BODY;
        };
    }

    /**
     * Applies the same request-display transform as the Logger tab: when the
     * request targets the configured GraphQL endpoint and carries the configured
     * variables parameter, show that value as the query parameter so the GraphQL
     * operation is visible in Burp's editor.
     */
    public HttpRequest displayRequest(HttpRequest request) {
        if (request == null) return null;
        String endpointValue = endpoint();
        if (endpointValue.isBlank() || !request.pathWithoutQuery().contains(endpointValue)) return request;
        HttpParameterType type = httpParameterType();
        String varParam = variablesParameter();
        if (!request.hasParameter(varParam, type)) return request;
        String value = request.parameterValue(varParam, type);
        HttpRequest modified = request.withAddedParameters(parameter("query", value, type));
        return modified.withRemovedParameters(parameter(varParam, value, type));
    }

    private static String blankTo(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }
}