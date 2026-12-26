package io.floci.gcp.services.iam.authorization;

import tools.jackson.databind.JsonNode;

import java.util.Map;

/**
 * The request an {@link AuditedMethod} is described from: the REST verb or gRPC method, the request
 * body or gRPC message as JSON (lowerCamelCase), the REST query parameters and the REST path parameters
 * as the caller sent them (both empty over gRPC).
 */
public record AuditRequest(String transportMethod, JsonNode body, Map<String, String> query, boolean grpc,
        Map<String, String> path) {

    public AuditRequest(String transportMethod, JsonNode body, Map<String, String> query, boolean grpc) {
        this(transportMethod, body, query, grpc, Map.of());
    }
}
