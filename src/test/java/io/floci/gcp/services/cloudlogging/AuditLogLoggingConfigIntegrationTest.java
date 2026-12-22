package io.floci.gcp.services.cloudlogging;

import com.google.iam.v1.AuditConfig;
import com.google.iam.v1.AuditLogConfig;
import com.google.iam.v1.IAMPolicyGrpc;
import com.google.iam.v1.Policy;
import com.google.iam.v1.SetIamPolicyRequest;
import com.google.protobuf.FieldMask;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.json.JsonPath;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static io.floci.gcp.services.cloudlogging.AuditLogIntegrationTest.activity;
import static io.floci.gcp.services.cloudlogging.AuditLogIntegrationTest.payload;
import static io.floci.gcp.services.cloudlogging.AuditLogIntegrationTest.project;
import static io.floci.gcp.services.cloudlogging.AuditLogIntegrationTest.toJson;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class AuditLogLoggingConfigIntegrationTest {

    @TestHTTPResource
    URI endpoint;

    @Test
    void metricChangesWriteAdminActivityEntries() {
        String project = project();
        String metrics = "/v2/projects/" + project + "/metrics";
        given().contentType("application/json").body(Map.of("name", "errors", "filter", "severity>=ERROR"))
                .when().post(metrics).then().statusCode(200);
        given().contentType("application/json").body(Map.of("name", "errors", "filter", "severity>=WARNING"))
                .when().put(metrics + "/errors").then().statusCode(200);
        given().when().delete(metrics + "/errors").then().statusCode(200);

        List<Map<String, Object>> entries = activity(project);
        assertEquals(List.of("google.logging.v2.MetricsServiceV2.CreateLogMetric",
                "google.logging.v2.MetricsServiceV2.UpdateLogMetric", "google.logging.v2.MetricsServiceV2.DeleteLogMetric"),
                entries.stream().map(entry -> payload(entry).getString("methodName")).toList());

        JsonPath created = payload(entries.getFirst());
        assertEquals("projects/" + project + "/metrics/errors", created.getString("resourceName"));
        assertEquals("logging.logMetrics.create", created.getString("authorizationInfo[0].permission"));
        assertEquals("type.googleapis.com/google.logging.v2.CreateLogMetricRequest", created.getString("request.'@type'"));
        assertEquals("projects/" + project, created.getString("request.parent"));
        assertEquals("errors", created.getString("request.metric.name"));
        JsonPath createdEntry = new JsonPath(toJson(entries.getFirst()));
        assertEquals("metric", createdEntry.getString("resource.type"));
        assertEquals(Map.of("name", "logging.googleapis.com/user/errors", "project_id", project),
                createdEntry.getMap("resource.labels"));
    }

    @Test
    void organizationSinkChangesAreRecordedInTheOrganizationsActivityLog() {
        String organization = "organizations/8" + Math.abs(UUID.randomUUID().getLeastSignificantBits() % 100000000L);
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("name", "all-audit", "destination", "storage.googleapis.com/org-audit"))
                .when().post("/v2/" + organization + "/sinks").then().statusCode(200);
        given().when().delete("/v2/" + organization + "/sinks/all-audit").then().statusCode(200);

        List<Map<String, Object>> entries = given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("resourceNames", List.of(organization),
                        "filter", "logName=\"" + organization + "/logs/cloudaudit.googleapis.com%2Factivity\""))
                .when().post("/v2/entries:list").then().statusCode(200).extract().jsonPath().getList("entries");
        assertEquals(List.of("google.logging.v2.ConfigServiceV2.CreateSink", "google.logging.v2.ConfigServiceV2.DeleteSink"),
                entries.stream().map(entry -> payload(entry).getString("methodName")).toList());
        assertEquals(organization + "/sinks/all-audit", payload(entries.getFirst()).getString("resourceName"));
        assertEquals(Map.of("destination", "", "name", "all-audit"),
                new JsonPath(toJson(entries.getFirst())).getMap("resource.labels"));
    }

    @Test
    void organizationSinkReadsAreRecordedInTheOrganizationsDataAccessLogOnceItEnablesAdminRead() throws Exception {
        String organization = "organizations/6" + Math.abs(UUID.randomUUID().getLeastSignificantBits() % 100000000L);
        String sink = "/v2/" + organization + "/sinks/all-audit";
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("name", "all-audit", "destination", "storage.googleapis.com/org-audit"))
                .when().post("/v2/" + organization + "/sinks").then().statusCode(200);
        given().urlEncodingEnabled(false).when().get(sink).then().statusCode(200);
        assertTrue(dataAccess(organization).isEmpty(), "Data Access logs are disabled by default");

        ManagedChannel channel = ManagedChannelBuilder.forAddress(endpoint.getHost(), endpoint.getPort())
                .usePlaintext().build();
        try {
            IAMPolicyGrpc.newBlockingStub(channel).withDeadlineAfter(10, TimeUnit.SECONDS)
                    .setIamPolicy(SetIamPolicyRequest.newBuilder().setResource(organization)
                            .setPolicy(Policy.newBuilder().addAuditConfigs(AuditConfig.newBuilder()
                                    .setService("logging.googleapis.com").addAuditLogConfigs(AuditLogConfig.newBuilder()
                                            .setLogType(AuditLogConfig.LogType.ADMIN_READ))))
                            .setUpdateMask(FieldMask.newBuilder().addPaths("audit_configs")).build());
        } finally {
            channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
        given().urlEncodingEnabled(false).when().get(sink).then().statusCode(200);

        List<Map<String, Object>> entries = dataAccess(organization);
        assertEquals(List.of("google.logging.v2.ConfigServiceV2.GetSink"),
                entries.stream().map(entry -> payload(entry).getString("methodName")).toList());
        JsonPath read = payload(entries.getFirst());
        assertEquals(organization + "/sinks/all-audit", read.getString("resourceName"));
        assertEquals("logging.sinks.get", read.getString("authorizationInfo[0].permission"));
        assertEquals("ADMIN_READ", read.getString("authorizationInfo[0].permissionType"));
        assertEquals(organization + "/sinks/all-audit", read.getString("request.sinkName"));
        JsonPath entry = new JsonPath(toJson(entries.getFirst()));
        assertEquals("logging_sink", entry.getString("resource.type"));
        assertEquals(Map.of("destination", "", "name", "all-audit"), entry.getMap("resource.labels"));
    }

    private static List<Map<String, Object>> dataAccess(String container) {
        List<Map<String, Object>> entries = given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("resourceNames", List.of(container),
                        "filter", "logName=\"" + container + "/logs/cloudaudit.googleapis.com%2Fdata_access\""))
                .when().post("/v2/entries:list").then().statusCode(200).extract().jsonPath().getList("entries");
        return entries == null ? List.of() : entries;
    }
}
