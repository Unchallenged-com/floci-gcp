package io.floci.gcp.services.cloudlogging;

import com.google.logging.v2.DeleteLogMetricRequest;
import com.google.logging.v2.MetricsServiceV2Grpc;
import io.floci.gcp.services.credentials.CredentialTokenService;
import io.floci.gcp.testing.IamEnforceProfile;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.stub.MetadataUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static io.floci.gcp.services.cloudlogging.AuditLogIntegrationTest.project;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

@QuarkusTest
@TestProfile(IamEnforceProfile.class)
class CloudLoggingMetricsIamIntegrationTest {

    @Inject
    CredentialTokenService tokens;
    @TestHTTPResource
    URI endpoint;

    /**
     * Editor "includes all permissions granted by the Logs Viewer (roles/logging.viewer) role, and the permissions to
     * write log entries, delete logs, and create log-based metrics. However, this role doesn't let users create sinks"
     * (https://docs.cloud.google.com/logging/docs/access-control); the Logging roles reference lists Editor among the
     * roles holding logging.logMetrics.create, update and delete
     * (https://docs.cloud.google.com/iam/docs/roles-permissions/logging).
     */
    @Test
    void editorManagesLogBasedMetricsButNotSinksAndViewerOnlyReadsThem() throws Exception {
        String project = project();
        String member = "basic@" + project + ".iam.gserviceaccount.com";
        String token = "Bearer " + tokens.mintImpersonatedToken(member, Instant.now().plusSeconds(300)).getTokenValue();
        String metrics = "/v2/projects/" + project + "/metrics";

        bind(project, "roles/viewer", member);
        given().header("Authorization", token).contentType("application/json")
                .body(Map.of("name", "errors", "filter", "severity>=ERROR"))
                .when().post(metrics)
                .then().statusCode(403).body("error.details[0].metadata.permission", equalTo("logging.logMetrics.create"));

        bind(project, "roles/editor", member);
        given().header("Authorization", token).contentType("application/json")
                .body(Map.of("name", "errors", "filter", "severity>=ERROR"))
                .when().post(metrics).then().statusCode(200).body("name", equalTo("errors"));
        given().header("Authorization", token).contentType("application/json")
                .body(Map.of("name", "errors", "filter", "severity>=WARNING"))
                .when().put(metrics + "/errors").then().statusCode(200).body("filter", equalTo("severity>=WARNING"));
        grpcDelete(token, "projects/" + project + "/metrics/errors");
        given().header("Authorization", token).when().get(metrics + "/errors").then().statusCode(404);

        given().header("Authorization", token).contentType("application/json")
                .body(Map.of("name", "out", "destination", "storage.googleapis.com/out-" + project))
                .when().post("/v2/projects/" + project + "/sinks")
                .then().statusCode(403).body("error.details[0].metadata.permission", equalTo("logging.sinks.create"));
    }

    private static void bind(String project, String role, String member) {
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("policy", Map.of("bindings", List.of(Map.of("role", role,
                        "members", List.of("serviceAccount:" + member)))), "updateMask", "bindings,etag"))
                .when().post("/v1/projects/" + project + ":setIamPolicy").then().statusCode(200);
    }

    private void grpcDelete(String token, String metric) throws InterruptedException {
        ManagedChannel channel = ManagedChannelBuilder.forAddress(endpoint.getHost(), endpoint.getPort())
                .usePlaintext().build();
        try {
            Metadata headers = new Metadata();
            headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), token);
            MetricsServiceV2Grpc.newBlockingStub(channel)
                    .withInterceptors(MetadataUtils.newAttachHeadersInterceptor(headers))
                    .withDeadlineAfter(10, TimeUnit.SECONDS)
                    .deleteLogMetric(DeleteLogMetricRequest.newBuilder().setMetricName(metric).build());
        } finally {
            channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }
}
