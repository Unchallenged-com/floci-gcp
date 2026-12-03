package io.floci.gcp.services.cloudlogging;

import com.google.logging.type.LogSeverity;
import com.google.logging.v2.ListLogEntriesRequest;
import com.google.logging.v2.LogEntry;
import com.google.logging.v2.LoggingServiceV2Grpc;
import com.google.logging.v2.WriteLogEntriesRequest;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.json.JsonPath;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The severity and timestamp a write carries. Over REST the body is the proto3 JSON form of WriteLogEntriesRequest:
 * an enum is "The name of the enum value as specified in proto", or its integer, and a Timestamp "Uses RFC 3339"
 * (https://protobuf.dev/programming-guides/json/), so a value that is neither does not parse and the write is
 * refused. gRPC carries both as typed values; a severity number LogSeverity does not list is kept, since "The effect
 * of using numeric values other than those listed is undefined"
 * (https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry#logseverity).
 */
@QuarkusTest
class CloudLoggingEntryValuesIntegrationTest {
    private static final String PARENT = "projects/test-project";

    @TestHTTPResource
    URI endpoint;

    private ManagedChannel channel;
    private LoggingServiceV2Grpc.LoggingServiceV2BlockingStub logging;
    private String log;

    @BeforeEach
    void setUp() {
        channel = ManagedChannelBuilder.forAddress(endpoint.getHost(), endpoint.getPort()).usePlaintext().build();
        logging = LoggingServiceV2Grpc.newBlockingStub(channel).withDeadlineAfter(10, TimeUnit.SECONDS);
        log = PARENT + "/logs/values-" + UUID.randomUUID();
    }

    @AfterEach
    void tearDown() throws InterruptedException {
        channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
    }

    @Test
    void restWritesRefuseSeveritiesThatAreNotLogSeverityValues() {
        for (Object severity : List.of("bogus", "info", true, 1.5)) {
            given().urlEncodingEnabled(false).contentType("application/json")
                    .body(Map.of("logName", log, "entries", List.of(
                            Map.of("textPayload", "valid", "severity", "INFO"),
                            Map.of("textPayload", "invalid", "severity", severity))))
                    .post("/v2/entries:write")
                    .then().statusCode(400)
                    .body("error.status", equalTo("INVALID_ARGUMENT"))
                    .body("error.message", equalTo("Invalid value at 'entries[1].severity' "
                            + "(type.googleapis.com/google.logging.type.LogSeverity), "
                            + (severity instanceof String ? "\"" + severity + "\"" : String.valueOf(severity))));
        }

        assertEquals(List.of(), listRest().getList("entries"));
    }

    @Test
    void restWritesRefuseTimestampsThatAreNotRfc3339() {
        for (Object timestamp : List.of("yesterday", "2026-06-01", "2026-06-01T00:00:00", 1780272000)) {
            given().urlEncodingEnabled(false).contentType("application/json")
                    .body(Map.of("logName", log, "entries", List.of(
                            Map.of("textPayload", "valid"),
                            Map.of("textPayload", "invalid", "timestamp", timestamp))))
                    .post("/v2/entries:write")
                    .then().statusCode(400)
                    .body("error.status", equalTo("INVALID_ARGUMENT"));
        }

        assertEquals(List.of(), listRest().getList("entries"));
    }

    /**
     * A severity sent as the number of a LogSeverity value is that value, and a timestamp with an offset is the same
     * instant; "generated output will always be Z-normalized" (https://protobuf.dev/programming-guides/json/).
     */
    @Test
    void restWritesReadSeverityNumbersAndTimestampOffsetsAsTheirValues() {
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("logName", log, "entries", List.of(Map.of("textPayload", "numbered",
                        "severity", 400, "timestamp", "2026-06-01T02:00:00.5+02:00"))))
                .post("/v2/entries:write")
                .then().statusCode(200);

        JsonPath rest = listRest();
        assertEquals("WARNING", rest.getString("entries[0].severity"));
        assertEquals("2026-06-01T00:00:00.500Z", rest.getString("entries[0].timestamp"));
        LogEntry grpc = listGrpc().getFirst();
        assertEquals(LogSeverity.WARNING, grpc.getSeverity());
        assertEquals(1780272000L, grpc.getTimestamp().getSeconds());
        assertEquals(500_000_000, grpc.getTimestamp().getNanos());
    }

    @Test
    void severityNumbersLogSeverityDoesNotListAreKeptOverBothTransports() {
        logging.writeLogEntries(WriteLogEntriesRequest.newBuilder().setLogName(log)
                .addEntries(LogEntry.newBuilder().setSeverityValue(150).setTextPayload("grpc"))
                .build());
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("logName", log, "entries", List.of(Map.of("textPayload", "rest", "severity", 250))))
                .post("/v2/entries:write")
                .then().statusCode(200);

        List<LogEntry> grpc = listGrpc();
        assertEquals(List.of("grpc", "rest"), grpc.stream().map(LogEntry::getTextPayload).toList());
        assertEquals(List.of(150, 250), grpc.stream().map(LogEntry::getSeverityValue).toList());
        assertEquals(List.of(150, 250), listRest().getList("entries.severity", Integer.class));
        assertEquals(List.of("rest"), listRest("severity>INFO AND severity<NOTICE").getList("entries.textPayload"));
    }

    private JsonPath listRest() {
        return listRest(null);
    }

    private JsonPath listRest(String filter) {
        String logFilter = "logName=\"" + log + "\"" + (filter == null ? "" : " AND " + filter);
        return given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("resourceNames", List.of(PARENT), "filter", logFilter, "orderBy", "timestamp asc"))
                .post("/v2/entries:list")
                .then().statusCode(200).extract().jsonPath();
    }

    private List<LogEntry> listGrpc() {
        return logging.listLogEntries(ListLogEntriesRequest.newBuilder().addResourceNames(PARENT)
                .setFilter("logName=\"" + log + "\"").setOrderBy("timestamp asc").build()).getEntriesList();
    }
}
