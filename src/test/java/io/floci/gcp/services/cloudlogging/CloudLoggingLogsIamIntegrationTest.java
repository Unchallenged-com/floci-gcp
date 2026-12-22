package io.floci.gcp.services.cloudlogging;

import com.google.logging.v2.DeleteLogRequest;
import com.google.logging.v2.ListLogsRequest;
import com.google.logging.v2.LogEntry;
import com.google.logging.v2.LoggingServiceV2Grpc;
import com.google.logging.v2.WriteLogEntriesRequest;
import io.floci.gcp.services.credentials.CredentialTokenService;
import io.floci.gcp.testing.IamEnforceProfile;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.MetadataUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import static io.floci.gcp.services.cloudlogging.AuditLogIntegrationTest.project;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * entries.write needs logging.logEntries.create "on each project, organization, billing account, or folder that is
 * receiving new log entries, whether the resource is specified in logName or in an individual log entry"
 * (https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/write); logs.list needs logging.logs.list
 * on parent and logs.delete logging.logs.delete on logName
 * (https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.logs/list and .../delete).
 */
@QuarkusTest
@TestProfile(IamEnforceProfile.class)
class CloudLoggingLogsIamIntegrationTest {

    @Inject
    CredentialTokenService tokens;
    @TestHTTPResource
    URI endpoint;

    @Test
    void writingNeedsLogEntriesCreateOnEveryReceivingResource() throws Exception {
        String project = project();
        String other = project();
        String writer = "writer@" + project + ".iam.gserviceaccount.com";
        String token = token(writer);
        String log = "projects/" + project + "/logs/app";

        denied(write(token, Map.of("logName", log, "entries", List.of(Map.of("textPayload", "x")))),
                "logging.logEntries.create", "projects/" + project);
        assertEquals(Status.Code.PERMISSION_DENIED, assertThrows(StatusRuntimeException.class,
                () -> grpc(token, stub -> stub.writeLogEntries(WriteLogEntriesRequest.newBuilder().setLogName(log)
                        .addEntries(LogEntry.newBuilder().setTextPayload("x")).build()))).getStatus().getCode());

        bind(project, "roles/logging.logWriter", writer);
        write(token, Map.of("logName", log, "entries", List.of(Map.of("textPayload", "rest")))).then().statusCode(200);
        grpc(token, stub -> stub.writeLogEntries(WriteLogEntriesRequest.newBuilder().setLogName(log)
                .addEntries(LogEntry.newBuilder().setTextPayload("grpc")).build()));

        denied(write(token, Map.of("logName", log, "entries", List.of(Map.of("textPayload", "here"),
                        Map.of("logName", "projects/" + other + "/logs/app", "textPayload", "elsewhere")))),
                "logging.logEntries.create", "projects/" + other);
        assertEquals(List.of(), logNames(null, other), "a refused write stores nothing");
    }

    @Test
    void listingLogsNeedsLogsList() throws Exception {
        String project = project();
        String reader = "lister@" + project + ".iam.gserviceaccount.com";
        String token = token(reader);
        write(null, Map.of("logName", "projects/" + project + "/logs/app", "entries", List.of(Map.of("textPayload", "x"))))
                .then().statusCode(200);

        denied(request(token).when().get("/v2/projects/" + project + "/logs"), "logging.logs.list", "projects/" + project);
        assertEquals(Status.Code.PERMISSION_DENIED, assertThrows(StatusRuntimeException.class,
                () -> grpc(token, stub -> stub.listLogs(ListLogsRequest.newBuilder().setParent("projects/" + project)
                        .build()))).getStatus().getCode());

        bind(project, "roles/logging.viewer", reader);
        assertTrue(logNames(token, project).contains("projects/" + project + "/logs/app"));
        assertTrue(grpc(token, stub -> stub.listLogs(ListLogsRequest.newBuilder().setParent("projects/" + project)
                .build())).getLogNamesList().contains("projects/" + project + "/logs/app"));
    }

    @Test
    void deletingALogNeedsLogsDelete() throws Exception {
        String project = project();
        String admin = "deleter@" + project + ".iam.gserviceaccount.com";
        String token = token(admin);
        for (String log : List.of("rest", "grpc")) {
            write(null, Map.of("logName", "projects/" + project + "/logs/" + log,
                    "entries", List.of(Map.of("textPayload", "x")))).then().statusCode(200);
        }

        bind(project, "roles/logging.viewer", admin);
        denied(request(token).when().delete("/v2/projects/" + project + "/logs/rest"),
                "logging.logs.delete", "projects/" + project);
        assertEquals(Status.Code.PERMISSION_DENIED, assertThrows(StatusRuntimeException.class,
                () -> grpc(token, stub -> stub.deleteLog(DeleteLogRequest.newBuilder()
                        .setLogName("projects/" + project + "/logs/grpc").build()))).getStatus().getCode());

        bind(project, "roles/logging.admin", admin);
        request(token).when().delete("/v2/projects/" + project + "/logs/rest").then().statusCode(200);
        grpc(token, stub -> stub.deleteLog(DeleteLogRequest.newBuilder()
                .setLogName("projects/" + project + "/logs/grpc").build()));
        List<String> left = logNames(token, project);
        assertTrue(!left.contains("projects/" + project + "/logs/rest") && !left.contains("projects/" + project + "/logs/grpc"));
    }

    /**
     * Viewer "includes all permissions granted by the Logs Viewer (roles/logging.viewer) role"; Editor adds "the
     * permissions to write log entries, delete logs, and create log-based metrics"
     * (https://docs.cloud.google.com/logging/docs/access-control).
     */
    @Test
    void viewerListsLogsAndEditorAlsoWritesAndDeletesThem() {
        String project = project();
        String member = "basic@" + project + ".iam.gserviceaccount.com";
        String token = token(member);
        String log = "projects/" + project + "/logs/app";
        write(null, Map.of("logName", log, "entries", List.of(Map.of("textPayload", "x")))).then().statusCode(200);

        bind(project, "roles/viewer", member);
        request(token).when().get("/v2/projects/" + project + "/logs").then().statusCode(200).body("logNames", hasItem(log));
        denied(write(token, Map.of("logName", log, "entries", List.of(Map.of("textPayload", "y")))),
                "logging.logEntries.create", "projects/" + project);
        denied(request(token).when().delete("/v2/" + log), "logging.logs.delete", "projects/" + project);

        bind(project, "roles/editor", member);
        write(token, Map.of("logName", log, "entries", List.of(Map.of("textPayload", "y")))).then().statusCode(200);
        request(token).when().delete("/v2/" + log).then().statusCode(200);
    }

    @Test
    void callersOutsideEnforcementKeepWritingListingAndDeleting() {
        String project = project();
        String log = "projects/" + project + "/logs/app";
        write(null, Map.of("logName", log, "entries", List.of(Map.of("textPayload", "x")))).then().statusCode(200);
        assertEquals(List.of(log), logNames(null, project));
        request(null).when().delete("/v2/" + log).then().statusCode(200);
    }

    private String token(String email) {
        return "Bearer " + tokens.mintImpersonatedToken(email, Instant.now().plusSeconds(300)).getTokenValue();
    }

    private static RequestSpecification request(String token) {
        RequestSpecification request = given().urlEncodingEnabled(false).contentType("application/json");
        return token == null ? request : request.header("Authorization", token);
    }

    private static io.restassured.response.Response write(String token, Map<String, Object> body) {
        return request(token).body(body).when().post("/v2/entries:write");
    }

    private static void denied(io.restassured.response.Response response, String permission, String resource) {
        response.then().statusCode(403).body("error.status", equalTo("PERMISSION_DENIED"))
                .body("error.details[0].metadata.permission", equalTo(permission))
                .body("error.details[0].metadata.resource", equalTo(resource));
    }

    /** The test project's logs, without the Admin Activity log its policy changes write. */
    private static List<String> logNames(String token, String project) {
        List<String> names = request(token).when().get("/v2/projects/" + project + "/logs")
                .then().statusCode(200).extract().jsonPath().getList("logNames");
        return names == null ? List.of() : names.stream()
                .filter(name -> !name.endsWith("/logs/cloudaudit.googleapis.com%2Factivity")).toList();
    }

    private static void bind(String project, String role, String member) {
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("policy", Map.of("bindings", List.of(Map.of("role", role,
                        "members", List.of("serviceAccount:" + member)))), "updateMask", "bindings,etag"))
                .when().post("/v1/projects/" + project + ":setIamPolicy").then().statusCode(200);
    }

    private <T> T grpc(String token, Function<LoggingServiceV2Grpc.LoggingServiceV2BlockingStub, T> call)
            throws InterruptedException {
        ManagedChannel channel = ManagedChannelBuilder.forAddress(endpoint.getHost(), endpoint.getPort())
                .usePlaintext().build();
        try {
            Metadata headers = new Metadata();
            headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), token);
            return call.apply(LoggingServiceV2Grpc.newBlockingStub(channel)
                    .withInterceptors(MetadataUtils.newAttachHeadersInterceptor(headers))
                    .withDeadlineAfter(10, TimeUnit.SECONDS));
        } finally {
            channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }
}
