package io.floci.gcp.services.bigquery;

import com.google.cloud.bigquery.storage.v1.AppendRowsRequest;
import com.google.cloud.bigquery.storage.v1.AppendRowsResponse;
import com.google.cloud.bigquery.storage.v1.BatchCommitWriteStreamsRequest;
import com.google.cloud.bigquery.storage.v1.BigQueryReadGrpc;
import com.google.cloud.bigquery.storage.v1.BigQueryWriteGrpc;
import com.google.cloud.bigquery.storage.v1.CreateReadSessionRequest;
import com.google.cloud.bigquery.storage.v1.CreateWriteStreamRequest;
import com.google.cloud.bigquery.storage.v1.DataFormat;
import com.google.cloud.bigquery.storage.v1.FinalizeWriteStreamRequest;
import com.google.cloud.bigquery.storage.v1.GetWriteStreamRequest;
import com.google.cloud.bigquery.storage.v1.ProtoRows;
import com.google.cloud.bigquery.storage.v1.ProtoSchema;
import com.google.cloud.bigquery.storage.v1.ReadRowsRequest;
import com.google.cloud.bigquery.storage.v1.ReadRowsResponse;
import com.google.cloud.bigquery.storage.v1.ReadSession;
import com.google.cloud.bigquery.storage.v1.SplitReadStreamRequest;
import com.google.cloud.bigquery.storage.v1.WriteStream;
import com.google.protobuf.ByteString;
import com.google.protobuf.DescriptorProtos.DescriptorProto;
import com.google.protobuf.DescriptorProtos.FieldDescriptorProto;
import com.google.protobuf.DescriptorProtos.FileDescriptorProto;
import com.google.protobuf.Descriptors.Descriptor;
import com.google.protobuf.Descriptors.FileDescriptor;
import com.google.protobuf.DynamicMessage;
import io.floci.gcp.services.credentials.CredentialTokenService;
import io.floci.gcp.testing.IamEnforceProfile;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.AbstractStub;
import io.grpc.stub.MetadataUtils;
import io.grpc.stub.StreamObserver;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The BigQuery Storage Read and Write APIs in IAM enforce mode, with the permissions their RPC reference names
 * per request field. Setup calls carry no credential, which enforce mode does not evaluate.
 */
@QuarkusTest
@TestProfile(IamEnforceProfile.class)
class BigQueryStorageIamEnforceIntegrationTest {

    private static final DescriptorProto ROW = DescriptorProto.newBuilder().setName("Row")
            .addField(FieldDescriptorProto.newBuilder().setName("name").setNumber(1)
                    .setType(FieldDescriptorProto.Type.TYPE_STRING)
                    .setLabel(FieldDescriptorProto.Label.LABEL_OPTIONAL))
            .build();

    @Inject
    CredentialTokenService tokens;

    @TestHTTPResource
    URI endpoint;

    private ManagedChannel channel;

    @BeforeEach
    void connect() {
        channel = ManagedChannelBuilder.forAddress(endpoint.getHost(), endpoint.getPort()).usePlaintext().build();
    }

    @AfterEach
    void close() throws InterruptedException {
        channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
    }

    @Test
    void aReadSessionNeedsReadSessionsCreateOnTheProjectAndGetDataOnTheTable() {
        String project = project();
        String table = createTable(project);
        String caller = "reader@" + project + ".iam.gserviceaccount.com";
        BigQueryReadGrpc.BigQueryReadBlockingStub read = as(BigQueryReadGrpc.newBlockingStub(channel), caller);

        denied(() -> createSession(read, project, table), "bigquery.readsessions.create");

        bindProject(project, Map.of("roles/bigquery.readSessionUser", caller));
        denied(() -> createSession(read, project, table), "bigquery.tables.getData");

        bindProject(project, Map.of("roles/bigquery.readSessionUser", caller, "roles/bigquery.dataViewer", caller));
        String stream = createSession(read, project, table).getStreams(0).getName();
        assertEquals(1, rowCount(read, stream));
        read.splitReadStream(SplitReadStreamRequest.newBuilder().setName(stream).setFraction(0.5).build());

        // Reading and splitting a session's streams check the read session permissions again, on every call.
        bindProject(project, Map.of("roles/bigquery.dataViewer", caller));
        denied(() -> rowCount(read, stream), "bigquery.readsessions.getData");
        denied(() -> read.splitReadStream(SplitReadStreamRequest.newBuilder().setName(stream).setFraction(0.5)
                .build()), "bigquery.readsessions.update");

        // BigQuery User holds the read session permissions as well.
        bindProject(project, Map.of("roles/bigquery.user", caller, "roles/bigquery.dataViewer", caller));
        assertEquals(1, rowCount(read, stream));
    }

    @Test
    void writingThroughTheStorageWriteApiNeedsUpdateDataOnTheTable() throws Exception {
        String project = project();
        String table = createTable(project);
        String caller = "writer@" + project + ".iam.gserviceaccount.com";
        BigQueryWriteGrpc.BigQueryWriteBlockingStub write = as(BigQueryWriteGrpc.newBlockingStub(channel), caller);
        GetWriteStreamRequest getDefault = GetWriteStreamRequest.newBuilder().setName(table + "/streams/_default")
                .build();

        denied(() -> write.getWriteStream(getDefault), "bigquery.tables.get");

        bindProject(project, Map.of("roles/bigquery.dataViewer", caller));
        write.getWriteStream(getDefault);
        denied(() -> write.createWriteStream(CreateWriteStreamRequest.newBuilder().setParent(table)
                .setWriteStream(WriteStream.newBuilder().setType(WriteStream.Type.PENDING)).build()),
                "bigquery.tables.updateData");
        try (Connection connection = new Connection(caller)) {
            denied(() -> connection.send(append(table + "/streams/_default", "mallory")),
                    "bigquery.tables.updateData");
        }

        bindProject(project, Map.of("roles/bigquery.dataEditor", caller));
        WriteStream pending = write.createWriteStream(CreateWriteStreamRequest.newBuilder().setParent(table)
                .setWriteStream(WriteStream.newBuilder().setType(WriteStream.Type.PENDING)).build());
        try (Connection connection = new Connection(caller)) {
            assertFalse(connection.send(append(pending.getName(), "bob")).hasError());
        }
        try (Connection connection = new Connection(caller)) {
            assertFalse(connection.send(append(table + "/streams/_default", "carol")).hasError());

            // A connection's later requests, which need not name the stream again, are checked as they come.
            bindProject(project, Map.of("roles/bigquery.dataViewer", caller));
            denied(() -> connection.send(append(null, "dave")), "bigquery.tables.updateData");
        }
        denied(() -> write.finalizeWriteStream(FinalizeWriteStreamRequest.newBuilder()
                .setName(pending.getName()).build()), "bigquery.tables.updateData");
        denied(() -> write.batchCommitWriteStreams(BatchCommitWriteStreamsRequest.newBuilder().setParent(table)
                .addWriteStreams(pending.getName()).build()), "bigquery.tables.updateData");

        bindProject(project, Map.of("roles/bigquery.dataEditor", caller));
        write.finalizeWriteStream(FinalizeWriteStreamRequest.newBuilder().setName(pending.getName()).build());
        write.batchCommitWriteStreams(BatchCommitWriteStreamsRequest.newBuilder().setParent(table)
                .addWriteStreams(pending.getName()).build());
        assertEquals(List.of("alice", "bob", "carol"), names(project));
    }

    private static void denied(Executable call, String permission) {
        StatusRuntimeException error = assertThrows(StatusRuntimeException.class, call);
        assertEquals(Status.Code.PERMISSION_DENIED, error.getStatus().getCode(), error.getMessage());
        assertTrue(error.getStatus().getDescription().contains(permission), error.getStatus().getDescription());
    }

    private static ReadSession createSession(BigQueryReadGrpc.BigQueryReadBlockingStub read, String project,
            String table) {
        return read.createReadSession(CreateReadSessionRequest.newBuilder().setParent("projects/" + project)
                .setReadSession(ReadSession.newBuilder().setTable(table).setDataFormat(DataFormat.AVRO))
                .setMaxStreamCount(1).build());
    }

    private static long rowCount(BigQueryReadGrpc.BigQueryReadBlockingStub read, String stream) {
        long rows = 0;
        Iterator<ReadRowsResponse> responses = read.readRows(ReadRowsRequest.newBuilder()
                .setReadStream(stream).build());
        while (responses.hasNext()) {
            rows += responses.next().getRowCount();
        }
        return rows;
    }

    private static AppendRowsRequest.Builder append(String stream, String name) {
        Descriptor descriptor = descriptor();
        ByteString row = DynamicMessage.newBuilder(descriptor).setField(descriptor.findFieldByName("name"), name)
                .build().toByteString();
        AppendRowsRequest.ProtoData.Builder data = AppendRowsRequest.ProtoData.newBuilder()
                .setRows(ProtoRows.newBuilder().addSerializedRows(row));
        AppendRowsRequest.Builder request = AppendRowsRequest.newBuilder();
        if (stream != null) {
            data.setWriterSchema(ProtoSchema.newBuilder().setProtoDescriptor(ROW));
            request.setWriteStream(stream);
        }
        return request.setProtoRows(data);
    }

    private static Descriptor descriptor() {
        try {
            return FileDescriptor.buildFrom(FileDescriptorProto.newBuilder().setName("row.proto")
                    .addMessageType(ROW).build(), new FileDescriptor[0]).findMessageTypeByName("Row");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** One AppendRows connection with the caller's credential; each request waits for its response. */
    private final class Connection implements AutoCloseable {
        private final BlockingQueue<Object> responses = new LinkedBlockingQueue<>();
        private final StreamObserver<AppendRowsRequest> requests;
        private boolean failed;

        Connection(String caller) {
            requests = as(BigQueryWriteGrpc.newStub(channel), caller).appendRows(new StreamObserver<>() {
                @Override
                public void onNext(AppendRowsResponse value) {
                    responses.add(value);
                }

                @Override
                public void onError(Throwable t) {
                    responses.add(t);
                }

                @Override
                public void onCompleted() {
                    responses.add("completed");
                }
            });
        }

        AppendRowsResponse send(AppendRowsRequest.Builder request) throws Exception {
            requests.onNext(request.build());
            Object response = responses.poll(30, TimeUnit.SECONDS);
            if (response instanceof StatusRuntimeException error) {
                failed = true;
                throw error;
            }
            return assertInstanceOf(AppendRowsResponse.class, response);
        }

        @Override
        public void close() throws Exception {
            if (!failed) {
                requests.onCompleted();
                assertEquals("completed", responses.poll(10, TimeUnit.SECONDS));
            }
        }
    }

    private <T extends AbstractStub<T>> T as(T stub, String email) {
        Metadata headers = new Metadata();
        headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), "Bearer "
                + tokens.mintImpersonatedToken(email, Instant.now().plusSeconds(300)).getTokenValue());
        return stub.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(headers));
    }

    private static String project() {
        return "bq-storage-iam-" + UUID.randomUUID().toString().substring(0, 8);
    }

    /** A dataset with BigQuery's default access entries, holding a table with one row. */
    private static String createTable(String project) {
        String base = "/bigquery/v2/projects/" + project;
        given().contentType("application/json").body(Map.of("datasetReference", Map.of("datasetId", "sales")))
                .post(base + "/datasets").then().statusCode(200);
        given().contentType("application/json").body(Map.of("tableReference", Map.of("tableId", "orders"),
                        "schema", Map.of("fields", List.of(Map.of("name", "name", "type", "STRING")))))
                .post(base + "/datasets/sales/tables").then().statusCode(200);
        given().contentType("application/json").body(Map.of("rows", List.of(Map.of("json", Map.of("name", "alice")))))
                .post(base + "/datasets/sales/tables/orders/insertAll").then().statusCode(200);
        return "projects/" + project + "/datasets/sales/tables/orders";
    }

    private static List<String> names(String project) {
        List<List<String>> rows = given().get("/bigquery/v2/projects/" + project + "/datasets/sales/tables/orders/data")
                .then().statusCode(200).extract().jsonPath().getList("rows.f.v");
        List<String> names = new ArrayList<>();
        rows.forEach(row -> names.add(row.getFirst()));
        names.sort(String::compareTo);
        return names;
    }

    /** Replaces the project's policy with these bindings (role to comma-separated service accounts). */
    private static void bindProject(String project, Map<String, String> bindings) {
        List<Map<String, Object>> list = bindings.entrySet().stream().map(binding -> Map.<String, Object>of(
                "role", binding.getKey(), "members", List.of(binding.getValue().split(",")).stream()
                        .map(member -> "serviceAccount:" + member).toList())).toList();
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("policy", Map.of("bindings", list), "updateMask", "bindings,etag"))
                .when().post("/v1/projects/" + project + ":setIamPolicy").then().statusCode(200);
    }
}
