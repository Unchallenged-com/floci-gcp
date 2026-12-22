package io.floci.gcp.services.cloudlogging;

import com.google.logging.v2.CreateLogMetricRequest;
import com.google.logging.v2.CreateSinkRequest;
import com.google.logging.v2.DeleteBucketRequest;
import com.google.logging.v2.DeleteLogMetricRequest;
import com.google.logging.v2.DeleteSinkRequest;
import com.google.logging.v2.GetBucketRequest;
import com.google.logging.v2.GetLogMetricRequest;
import com.google.logging.v2.GetSinkRequest;
import com.google.logging.v2.ListBucketsRequest;
import com.google.logging.v2.ListLogMetricsRequest;
import com.google.logging.v2.ListSinksRequest;
import com.google.logging.v2.LogMetric;
import com.google.logging.v2.LogSink;
import com.google.logging.v2.UpdateBucketRequest;
import com.google.logging.v2.UpdateLogMetricRequest;
import com.google.logging.v2.UpdateSinkRequest;
import io.floci.core.json.CoreJackson;
import io.floci.gcp.services.iam.authorization.IamOperation;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class CloudLoggingIamAuthorizationAdapterServiceTest {
    private final CloudLoggingIamAuthorizationAdapter adapter = new CloudLoggingIamAuthorizationAdapter();

    @Test
    void everySinkHandlerAndRpcMapsToTheSamePermission() {
        Set<String> handlers = Arrays.stream(CloudLoggingConfigHttpController.class.getDeclaredMethods())
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .map(Method::getName).collect(Collectors.toSet());
        assertEquals(Set.of("createSink", "listSinks", "getSink", "updateSink", "patchSink", "deleteSink"), handlers);
        Set<String> grpcHandlers = Arrays.stream(CloudLoggingConfigController.class.getDeclaredMethods())
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .map(Method::getName).collect(Collectors.toSet());
        assertEquals(Set.of("createSink", "listSinks", "getSink", "updateSink", "deleteSink", "listBuckets",
                "getBucket", "updateBucket", "deleteBucket"), grpcHandlers);

        Map<String, String> parent = Map.of("parentType", "projects", "parentId", "test-project");
        Map<String, String> sink = Map.of("parentType", "projects", "parentId", "test-project", "sinkId", "one");
        ObjectMapper mapper = CoreJackson.jsonMapper();
        assertCheck(adapter.restOperation("createSink", parent, mapper.createObjectNode().put("name", "one")),
                "logging.sinks.create", "projects/test-project/sinks/one");
        assertCheck(adapter.restOperation("listSinks", parent, mapper.createObjectNode()), "logging.sinks.list",
                "projects/test-project");
        assertCheck(adapter.restOperation("getSink", sink, mapper.createObjectNode()), "logging.sinks.get",
                "projects/test-project/sinks/one");
        assertCheck(adapter.restOperation("updateSink", sink, mapper.createObjectNode()), "logging.sinks.update",
                "projects/test-project/sinks/one");
        assertCheck(adapter.restOperation("patchSink", sink, mapper.createObjectNode()), "logging.sinks.update",
                "projects/test-project/sinks/one");
        assertCheck(adapter.restOperation("deleteSink", sink, mapper.createObjectNode()), "logging.sinks.delete",
                "projects/test-project/sinks/one");

        assertCheck(adapter.grpcOperation("CreateSink", CreateSinkRequest.newBuilder()
                .setParent("organizations/123").setSink(LogSink.newBuilder().setName("one"))
                .build()), "logging.sinks.create", "organizations/123/sinks/one");
        assertCheck(adapter.grpcOperation("ListSinks", ListSinksRequest.newBuilder()
                .setParent("organizations/123").build()), "logging.sinks.list", "organizations/123");
        assertCheck(adapter.grpcOperation("GetSink", GetSinkRequest.newBuilder()
                .setSinkName("organizations/123/sinks/one").build()), "logging.sinks.get",
                "organizations/123/sinks/one");
        assertCheck(adapter.grpcOperation("UpdateSink", UpdateSinkRequest.newBuilder()
                .setSinkName("organizations/123/sinks/one").build()), "logging.sinks.update",
                "organizations/123/sinks/one");
        assertCheck(adapter.grpcOperation("DeleteSink", DeleteSinkRequest.newBuilder()
                .setSinkName("organizations/123/sinks/one").build()), "logging.sinks.delete",
                "organizations/123/sinks/one");
    }

    @Test
    void everyBucketHandlerAndRpcMapsToItsBucketPermissionOnTheBucket() {
        Set<String> handlers = Arrays.stream(CloudLoggingBucketHttpController.class.getDeclaredMethods())
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .map(Method::getName).collect(Collectors.toSet());
        assertEquals(Set.of("listBuckets", "getBucket", "updateBucket", "deleteBucket"), handlers);
        String parent = "projects/test-project/locations/global";
        String bucket = parent + "/buckets/_Default";
        Map<String, String> location = Map.of("parentId", "test-project", "location", "global");
        Map<String, String> named = Map.of("parentId", "test-project", "location", "global", "bucketId", "_Default");
        ObjectMapper mapper = CoreJackson.jsonMapper();
        assertBucketCheck(adapter.restOperation("listBuckets", location, mapper.createObjectNode()),
                "logging.buckets.list", parent);
        assertBucketCheck(adapter.restOperation("getBucket", named, mapper.createObjectNode()),
                "logging.buckets.get", bucket);
        assertBucketCheck(adapter.restOperation("updateBucket", named, mapper.createObjectNode()),
                "logging.buckets.update", bucket);
        assertBucketCheck(adapter.restOperation("deleteBucket", named, mapper.createObjectNode()),
                "logging.buckets.delete", bucket);
        assertBucketCheck(adapter.grpcOperation("ListBuckets", ListBucketsRequest.newBuilder().setParent(parent)
                .build()), "logging.buckets.list", parent);
        assertBucketCheck(adapter.grpcOperation("GetBucket", GetBucketRequest.newBuilder().setName(bucket).build()),
                "logging.buckets.get", bucket);
        assertBucketCheck(adapter.grpcOperation("UpdateBucket", UpdateBucketRequest.newBuilder().setName(bucket)
                .build()), "logging.buckets.update", bucket);
        assertBucketCheck(adapter.grpcOperation("DeleteBucket", DeleteBucketRequest.newBuilder().setName(bucket)
                .build()), "logging.buckets.delete", bucket);
        assertEquals("projects/test-project", adapter.checks(adapter.grpcOperation("GetBucket",
                GetBucketRequest.newBuilder().setName(bucket).build())).getFirst().resource().policyResource());
        assertCheck(adapter.grpcOperation("UpdateSink", UpdateSinkRequest.newBuilder()
                .setSinkName("projects/test-project/sinks/_Default").build()), "logging.sinks.update",
                "projects/test-project/sinks/_Default");

        // An organization's buckets are checked on the organization's policy, as its sinks are.
        Map<String, String> organization = Map.of("parentType", "organizations", "parentId", "123",
                "location", "global", "bucketId", "_Default");
        String organizationBucket = "organizations/123/locations/global/buckets/_Default";
        assertBucketCheck(adapter.restOperation("updateBucket", organization, mapper.createObjectNode()),
                "logging.buckets.update", organizationBucket);
        assertEquals("organizations/123", adapter.checks(adapter.grpcOperation("GetBucket",
                GetBucketRequest.newBuilder().setName(organizationBucket).build())).getFirst().resource()
                .policyResource());
        assertBucketCheck(adapter.grpcOperation("ListBuckets", ListBucketsRequest.newBuilder()
                .setParent("organizations/123/locations/global").build()), "logging.buckets.list",
                "organizations/123/locations/global");
    }

    @Test
    void everyLogMetricHandlerAndRpcMapsToItsLogMetricsPermission() {
        Set<String> handlers = Arrays.stream(CloudLoggingMetricsHttpController.class.getDeclaredMethods())
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .map(Method::getName).collect(Collectors.toSet());
        assertEquals(Set.of("createLogMetric", "listLogMetrics", "getLogMetric", "updateLogMetric",
                "deleteLogMetric"), handlers);
        assertTrue(adapter.grpcServices().contains("google.logging.v2.MetricsServiceV2"));

        ObjectMapper mapper = CoreJackson.jsonMapper();
        Map<String, String> project = Map.of("project", "test-project");
        Map<String, String> metric = Map.of("project", "test-project", "metricId", "nginx/requests");
        String name = "projects/test-project/metrics/nginx/requests";
        assertMetricCheck(adapter.restOperation("createLogMetric", project,
                mapper.createObjectNode().put("name", "nginx/requests")), "logging.logMetrics.create", name);
        assertMetricCheck(adapter.restOperation("listLogMetrics", project, mapper.createObjectNode()),
                "logging.logMetrics.list", "projects/test-project");
        assertMetricCheck(adapter.restOperation("getLogMetric", metric, mapper.createObjectNode()),
                "logging.logMetrics.get", name);
        assertMetricCheck(adapter.restOperation("updateLogMetric", metric, mapper.createObjectNode()),
                "logging.logMetrics.update", name);
        assertMetricCheck(adapter.restOperation("deleteLogMetric", metric, mapper.createObjectNode()),
                "logging.logMetrics.delete", name);

        assertMetricCheck(adapter.grpcOperation("CreateLogMetric", CreateLogMetricRequest.newBuilder()
                .setParent("projects/test-project").setMetric(LogMetric.newBuilder().setName("nginx/requests"))
                .build()), "logging.logMetrics.create", name);
        assertMetricCheck(adapter.grpcOperation("ListLogMetrics", ListLogMetricsRequest.newBuilder()
                .setParent("projects/test-project").build()), "logging.logMetrics.list", "projects/test-project");
        assertMetricCheck(adapter.grpcOperation("GetLogMetric", GetLogMetricRequest.newBuilder()
                .setMetricName(name).build()), "logging.logMetrics.get", name);
        assertMetricCheck(adapter.grpcOperation("UpdateLogMetric", UpdateLogMetricRequest.newBuilder()
                .setMetricName(name).build()), "logging.logMetrics.update", name);
        assertMetricCheck(adapter.grpcOperation("DeleteLogMetric", DeleteLogMetricRequest.newBuilder()
                .setMetricName(name).build()), "logging.logMetrics.delete", name);

        assertTrue(adapter.roles().get("roles/logging.configWriter").contains("logging.logMetrics.create"));
        assertTrue(adapter.roles().get("roles/logging.viewer").contains("logging.logMetrics.list"));
        assertFalse(adapter.roles().get("roles/logging.viewer").contains("logging.logMetrics.update"));
        assertThrows(RuntimeException.class,
                () -> adapter.checks(new IamOperation("ListLogMetrics", "organizations/123")));
    }

    @Test
    void unsupportedParentsAndUnknownMethodsFailClosed() {
        assertTrue(adapter.resource("folders/123/sinks/one").isEmpty());
        assertTrue(adapter.resource("billingAccounts/123/sinks/one").isEmpty());
        assertThrows(RuntimeException.class,
                () -> adapter.checks(new IamOperation("CreateSink", "folders/123")));
        assertThrows(RuntimeException.class,
                () -> adapter.restOperation("futureMethod", Map.of(), CoreJackson.jsonMapper().createObjectNode()));
        String sink = "projects/test-project/sinks/one";
        assertFalse(adapter.supportsIamPolicyMethod("TestIamPermissions", sink));
        assertFalse(adapter.supportsIamPolicyMethod("GetIamPolicy", sink));
        assertFalse(adapter.supportsIamPolicyMethod("SetIamPolicy", sink));
        assertTrue(adapter.resource("organizations/123").isEmpty());
        assertFalse(adapter.supportsIamPolicyMethod("SetIamPolicy", "organizations/123"));
        assertEquals("projects/example.com:my-project/sinks/one", adapter.requireResource(
                "projects/example.com:my-project/sinks/one").name());
        assertCheck(adapter.restOperation("createSink",
                        Map.of("parentType", "projects", "parentId", "example.com:my-project"),
                        CoreJackson.jsonMapper().createObjectNode().put("name", "one")),
                "logging.sinks.create", "projects/example.com:my-project/sinks/one");
        assertThrows(RuntimeException.class,
                () -> adapter.checks(new IamOperation("SetIamPolicy", sink)));
        assertThrows(RuntimeException.class,
                () -> adapter.checks(new IamOperation("TestIamPermissions", sink)));
    }

    private void assertMetricCheck(IamOperation operation, String permission, String resource) {
        assertEquals(permission, adapter.checks(operation).getFirst().permission());
        assertEquals(resource, adapter.checks(operation).getFirst().resource().name());
        assertEquals("logging.googleapis.com/LogMetric", adapter.checks(operation).getFirst().resource().type());
    }

    private void assertBucketCheck(IamOperation operation, String permission, String resource) {
        assertEquals(permission, adapter.checks(operation).getFirst().permission());
        assertEquals(resource, adapter.checks(operation).getFirst().resource().name());
        assertEquals("logging.googleapis.com/LogBucket", adapter.checks(operation).getFirst().resource().type());
    }

    private void assertCheck(IamOperation operation, String permission, String resource) {
        assertEquals(permission, adapter.checks(operation).getFirst().permission());
        assertEquals(resource, adapter.checks(operation).getFirst().resource().name());
        assertEquals("logging.googleapis.com", adapter.checks(operation).getFirst().resource().service());
        assertEquals("logging.googleapis.com/LogSink", adapter.checks(operation).getFirst().resource().type());
    }
}
