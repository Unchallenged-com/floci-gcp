package io.floci.gcp.services.bigquery;

import com.google.cloud.bigquery.storage.v1.AppendRowsRequest;
import com.google.cloud.bigquery.storage.v1.BatchCommitWriteStreamsRequest;
import com.google.cloud.bigquery.storage.v1.BigQueryReadGrpc;
import com.google.cloud.bigquery.storage.v1.BigQueryWriteGrpc;
import com.google.cloud.bigquery.storage.v1.CreateReadSessionRequest;
import com.google.cloud.bigquery.storage.v1.CreateWriteStreamRequest;
import com.google.cloud.bigquery.storage.v1.FinalizeWriteStreamRequest;
import com.google.cloud.bigquery.storage.v1.FlushRowsRequest;
import com.google.cloud.bigquery.storage.v1.GetWriteStreamRequest;
import com.google.cloud.bigquery.storage.v1.ReadSession;
import com.google.protobuf.Message;
import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.core.common.JacksonConfig;
import io.floci.gcp.services.iam.IamResourceHierarchy;
import io.floci.gcp.services.iam.IamRoleCatalog;
import io.floci.gcp.services.iam.authorization.IamAuthorizationAdapter;
import io.floci.gcp.services.iam.authorization.IamAuthorizationRegistry;
import io.floci.gcp.services.iam.authorization.IamOperation;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import jakarta.ws.rs.Path;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

import java.lang.reflect.Method;
import io.grpc.MethodDescriptor;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BigQueryIamAuthorizationAdapterServiceTest {
    private static final String PROJECT = "projects/test";
    private static final String DATASET = PROJECT + "/datasets/sales";
    private static final String TABLE = DATASET + "/tables/orders";

    private final BigQueryIamAuthorizationAdapter adapter = new BigQueryIamAuthorizationAdapter();
    private final ObjectMapper mapper = JacksonConfig.jsonMapper();

    /** Each REST handler's checks; handlers checked by BigQueryAccess against the stored jobs map to none. */
    private static Map<String, List<String>> expected() {
        Map<String, List<String>> expected = new LinkedHashMap<>();
        expected.put("insertDataset", List.of("bigquery.datasets.create " + PROJECT));
        expected.put("listDatasets", List.of());
        expected.put("getDataset", List.of("bigquery.datasets.get " + DATASET));
        expected.put("patchDataset", List.of("bigquery.datasets.update " + DATASET,
                "bigquery.datasets.get " + DATASET));
        expected.put("postDatasetMethodOverride", expected.get("patchDataset"));
        expected.put("updateDataset", List.of("bigquery.datasets.update " + DATASET));
        expected.put("deleteDataset", List.of("bigquery.datasets.delete " + DATASET));
        expected.put("insertTable", List.of("bigquery.tables.create " + DATASET));
        expected.put("listTables", List.of("bigquery.tables.list " + DATASET));
        expected.put("getTable", List.of("bigquery.tables.get " + TABLE));
        expected.put("patchTable", List.of("bigquery.tables.update " + TABLE, "bigquery.tables.get " + TABLE));
        expected.put("postTableMethodOverride", expected.get("patchTable"));
        expected.put("updateTable", List.of("bigquery.tables.update " + TABLE));
        expected.put("deleteTable", List.of("bigquery.tables.delete " + TABLE));
        expected.put("getTableIamPolicy", List.of("bigquery.tables.getIamPolicy " + TABLE));
        expected.put("setTableIamPolicy", List.of("bigquery.tables.setIamPolicy " + TABLE));
        expected.put("testTableIamPermissions", List.of());
        expected.put("insertAll", List.of("bigquery.tables.updateData " + TABLE));
        expected.put("listTableData", List.of("bigquery.tables.getData " + TABLE));
        expected.put("query", List.of("bigquery.jobs.create " + PROJECT));
        expected.put("insertJob", List.of("bigquery.jobs.create " + PROJECT));
        expected.put("getQueryResults", List.of());
        expected.put("getJob", List.of());
        expected.put("listJobs", List.of());
        expected.put("cancelJob", List.of());
        expected.put("deleteJob", List.of("bigquery.jobs.delete " + PROJECT));
        return expected;
    }

    @Test
    void everyRestHandlerChecksItsPermissionOnTheProjectDatasetOrTableItNames() {
        Set<String> handlers = Arrays.stream(BigQueryController.class.getDeclaredMethods())
                .filter(method -> method.isAnnotationPresent(Path.class)).map(Method::getName)
                .collect(Collectors.toSet());
        assertEquals(expected().keySet(), handlers);
        Map<String, String> path = Map.of("projectId", "test", "datasetId", "sales", "tableId", "orders",
                "jobId", "job");
        expected().forEach((handler, checks) -> assertEquals(checks, adapter.checks(adapter.restOperation(handler,
                        path, mapper.createObjectNode())).stream()
                .map(check -> check.permission() + " " + check.resource().name()).toList(), handler));
    }

    @Test
    void everyStorageApiMethodChecksThePermissionItsReferenceNamesOnTheTable() {
        Set<String> methods = Arrays.asList(BigQueryReadGrpc.getServiceDescriptor(),
                        BigQueryWriteGrpc.getServiceDescriptor()).stream()
                .flatMap(service -> service.getMethods().stream()).map(MethodDescriptor::getBareMethodName)
                .collect(Collectors.toSet());
        assertEquals(Set.of("CreateReadSession", "ReadRows", "SplitReadStream", "CreateWriteStream", "AppendRows",
                "GetWriteStream", "FinalizeWriteStream", "BatchCommitWriteStreams", "FlushRows"), methods);
        String stream = TABLE + "/streams/s1";
        Map<String, Message> writes = new LinkedHashMap<>();
        writes.put("CreateWriteStream", CreateWriteStreamRequest.newBuilder().setParent(TABLE).build());
        writes.put("AppendRows", AppendRowsRequest.newBuilder().setWriteStream(TABLE + "/streams/_default").build());
        writes.put("FinalizeWriteStream", FinalizeWriteStreamRequest.newBuilder().setName(stream).build());
        writes.put("BatchCommitWriteStreams", BatchCommitWriteStreamsRequest.newBuilder().setParent(TABLE).build());
        writes.put("FlushRows", FlushRowsRequest.newBuilder().setWriteStream(stream).build());
        writes.forEach((method, request) -> assertEquals(List.of("bigquery.tables.updateData " + TABLE),
                checks(adapter.grpcOperation(method, request)), method));
        assertEquals(List.of("bigquery.tables.get " + TABLE), checks(adapter.grpcOperation("GetWriteStream",
                GetWriteStreamRequest.newBuilder().setName(TABLE + "/_default").build())));
        assertEquals(List.of("bigquery.readsessions.create " + PROJECT, "bigquery.tables.getData " + TABLE),
                checks(adapter.grpcOperation("CreateReadSession", CreateReadSessionRequest.newBuilder()
                        .setParent(PROJECT).setReadSession(ReadSession.newBuilder().setTable(TABLE)).build())));
        assertEquals(List.of("bigquery.readsessions.getData " + TABLE),
                checks(new IamOperation("ReadRows", TABLE)));
        assertEquals(List.of("bigquery.readsessions.update " + TABLE),
                checks(new IamOperation("SplitReadStream", TABLE)));
        // A malformed name is refused as the method refuses it, not mapped to another resource.
        GcpException malformed = assertThrows(GcpException.class, () -> adapter.grpcOperation("AppendRows",
                AppendRowsRequest.newBuilder().setWriteStream(PROJECT + "/streams/s1").build()));
        assertEquals(400, malformed.getHttpStatus());
        assertThrows(GcpException.class, () -> adapter.grpcOperation("AppendRows",
                AppendRowsRequest.getDefaultInstance()));
    }

    @Test
    void anAppendRowsConnectionsLaterRequestsKeepItsStream() {
        IamOperation first = adapter.grpcOperation("AppendRows", AppendRowsRequest.newBuilder()
                .setWriteStream(TABLE + "/_default").build());
        IamAuthorizationAdapter.GrpcStreamAuthorization authorization = adapter.grpcStreamAuthorization("AppendRows").orElseThrow();
        assertEquals(first, authorization.requestOperation(AppendRowsRequest.getDefaultInstance(), first));
        assertEquals(DATASET + "/tables/refunds", authorization.requestOperation(AppendRowsRequest.newBuilder()
                .setWriteStream(DATASET + "/tables/refunds/_default").build(), first).resource());
        assertTrue(adapter.grpcStreamAuthorization("CreateWriteStream").isEmpty());
    }

    private List<String> checks(IamOperation operation) {
        return adapter.checks(operation).stream().map(check -> check.permission() + " " + check.resource().name())
                .toList();
    }

    @Test
    void aTableInheritsItsDatasetsPolicyThenItsProjects() {
        IamResourceHierarchy hierarchy = new IamResourceHierarchy();
        assertEquals(List.of(TABLE, DATASET, PROJECT), hierarchy.policyResourcesFor(adapter.requireResource(TABLE)));
        assertEquals(List.of(DATASET, PROJECT), hierarchy.policyResourcesFor(adapter.requireResource(DATASET)));
        assertEquals("bigquery.googleapis.com/Table", adapter.requireResource(TABLE).type());
        assertEquals("bigquery.googleapis.com/Dataset", adapter.requireResource(DATASET).type());
        assertFalse(adapter.supportsIamPolicyMethod("SetIamPolicy", TABLE));
    }

    @Test
    void theDenialNamesTheProjectDatasetOrTableAsBigQueryDoes() {
        GcpException project = adapter.permissionDenied(
                adapter.checks(new IamOperation("jobs.insert", PROJECT)).getFirst());
        assertEquals(403, project.getHttpStatus());
        assertEquals("accessDenied", project.getReason());
        assertEquals("Access Denied: Project test: User does not have bigquery.jobs.create permission in project "
                + "test.", project.getMessage());
        assertEquals("Access Denied: Dataset test:sales: Permission bigquery.tables.create denied on dataset "
                + "test:sales (or it may not exist).", adapter.permissionDenied(
                adapter.checks(new IamOperation("tables.insert", DATASET)).getFirst()).getMessage());
        assertEquals("Access Denied: Table test:sales.orders: Permission bigquery.tables.get denied on table "
                + "test:sales.orders (or it may not exist).", adapter.permissionDenied(
                adapter.checks(new IamOperation("tables.get", TABLE)).getFirst()).getMessage());
    }

    @Test
    void predefinedAndBasicRolesGrantOnlyTheirDeclaredPermissions() {
        IamRoleCatalog catalog = new IamRoleCatalog(new IamAuthorizationRegistry(List.of(adapter)));
        assertTrue(catalog.grants("roles/bigquery.dataViewer", "bigquery.tables.getData"));
        assertFalse(catalog.grants("roles/bigquery.dataViewer", "bigquery.jobs.create"));
        assertFalse(catalog.grants("roles/bigquery.metadataViewer", "bigquery.tables.getData"));
        assertTrue(catalog.grants("roles/bigquery.jobUser", "bigquery.jobs.create"));
        assertFalse(catalog.grants("roles/bigquery.jobUser", "bigquery.tables.getData"));
        assertTrue(catalog.grants("roles/bigquery.dataEditor", "bigquery.tables.updateData"));
        assertFalse(catalog.grants("roles/bigquery.dataEditor", "bigquery.tables.setIamPolicy"));
        assertTrue(catalog.grants("roles/bigquery.dataOwner", "bigquery.tables.setIamPolicy"));
        assertTrue(catalog.grants("roles/bigquery.admin", "bigquery.jobs.get"));
        for (String basic : List.of("roles/owner", "roles/editor", "roles/viewer")) {
            assertTrue(catalog.grants(basic, "bigquery.jobs.create"), basic);
            assertFalse(catalog.grants(basic, "bigquery.tables.getData"), basic);
        }
        assertTrue(catalog.grants("roles/owner", "bigquery.datasets.delete"));
        for (String reader : List.of("roles/bigquery.readSessionUser", "roles/bigquery.user", "roles/bigquery.admin",
                "roles/owner", "roles/editor", "roles/viewer")) {
            assertTrue(catalog.grants(reader, "bigquery.readsessions.create"), reader);
            assertTrue(catalog.grants(reader, "bigquery.readsessions.getData"), reader);
        }
        assertFalse(catalog.grants("roles/bigquery.dataViewer", "bigquery.readsessions.create"));
        assertFalse(catalog.grants("roles/bigquery.readSessionUser", "bigquery.tables.getData"));
        assertFalse(catalog.grants("roles/editor", "bigquery.datasets.delete"));
    }

    @Test
    void unknownOperationsAndResourcesFailClosed() {
        assertThrows(GcpException.class, () -> adapter.checks(new IamOperation("routines.get", DATASET)));
        assertThrows(GcpException.class, () -> adapter.restOperation("unknown", Map.of("projectId", "test"),
                mapper.createObjectNode()));
        assertThrows(GcpException.class, () -> adapter.checks(new IamOperation("tables.get", TABLE + "/extra")));
        assertTrue(adapter.resource(PROJECT).isEmpty());
        assertTrue(adapter.resource(TABLE + "/rows/1").isEmpty());
    }
}
