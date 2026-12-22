package io.floci.gcp.services.cloudlogging;

import com.google.cloud.audit.AuthorizationInfo.PermissionType;
import com.google.logging.v2.CreateLogMetricRequest;
import com.google.logging.v2.CreateSinkRequest;
import com.google.logging.v2.DeleteBucketRequest;
import com.google.logging.v2.DeleteLogMetricRequest;
import com.google.logging.v2.DeleteLogRequest;
import com.google.logging.v2.DeleteSinkRequest;
import com.google.logging.v2.GetBucketRequest;
import com.google.logging.v2.GetLogMetricRequest;
import com.google.logging.v2.GetSinkRequest;
import com.google.logging.v2.ListBucketsRequest;
import com.google.logging.v2.ListLogEntriesRequest;
import com.google.logging.v2.ListLogMetricsRequest;
import com.google.logging.v2.ListLogsRequest;
import com.google.logging.v2.ListSinksRequest;
import com.google.logging.v2.UpdateBucketRequest;
import com.google.logging.v2.UpdateLogMetricRequest;
import com.google.logging.v2.UpdateSinkRequest;
import com.google.logging.v2.WriteLogEntriesRequest;
import com.google.protobuf.Message;
import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.core.common.JsonNodes;
import io.floci.gcp.services.iam.IamResource;
import io.floci.gcp.services.iam.authorization.AuditRequest;
import io.floci.gcp.services.iam.authorization.AuditedMethod;
import io.floci.gcp.services.iam.authorization.IamAuthorizationAdapter;
import io.floci.gcp.services.iam.authorization.IamOperation;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import jakarta.enterprise.context.ApplicationScoped;
import tools.jackson.databind.JsonNode;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@ApplicationScoped
public class CloudLoggingIamAuthorizationAdapter implements IamAuthorizationAdapter {
    private static final String PARENT = "(?:projects/[^/]+|organizations/[^/:]+)";
    private static final String SINK = PARENT + "/sinks/(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,99}|_Required|_Default)";
    private static final String BUCKET = PARENT + "/locations/[^/]+/buckets/[^/]+";
    private static final Set<String> BUCKET_READ = Set.of("logging.buckets.get", "logging.buckets.list");
    private static final Set<String> BUCKET_WRITE = Set.of("logging.buckets.get", "logging.buckets.list",
            "logging.buckets.update", "logging.buckets.delete");
    private static final String METRIC = "projects/[^/]+/metrics/[^\\s]+";
    private static final String CONTAINER = "(projects|organizations|folders|billingAccounts)/[^/]+";
    private static final Set<String> VIEWER = Set.of("logging.sinks.get", "logging.sinks.list",
            "logging.logMetrics.get", "logging.logMetrics.list", "logging.logEntries.list", "logging.logs.list");
    private static final Set<String> PRIVATE_VIEWER = Set.of("logging.sinks.get", "logging.sinks.list",
            "logging.logMetrics.get", "logging.logMetrics.list", "logging.logEntries.list", "logging.logs.list",
            "logging.privateLogEntries.list", "logging.views.access");
    private static final Set<String> CONFIG_WRITER = Set.of("logging.sinks.create", "logging.sinks.get",
            "logging.sinks.list", "logging.sinks.update", "logging.sinks.delete",
            "logging.logMetrics.create", "logging.logMetrics.get", "logging.logMetrics.list",
            "logging.logMetrics.update", "logging.logMetrics.delete");
    private static final Set<String> ADMIN = Set.of("logging.sinks.create", "logging.sinks.get",
            "logging.sinks.list", "logging.sinks.update", "logging.sinks.delete",
            "logging.logMetrics.create", "logging.logMetrics.get", "logging.logMetrics.list",
            "logging.logMetrics.update", "logging.logMetrics.delete", "logging.logEntries.list",
            "logging.logEntries.create", "logging.privateLogEntries.list", "logging.views.access",
            "logging.logs.list", "logging.logs.delete");
    private static final Set<String> AUDITED = Set.of("CreateSink", "UpdateSink", "DeleteSink", "GetSink",
            "ListBuckets", "GetBucket", "UpdateBucket", "DeleteBucket");

    @Override
    public String serviceName() {
        return "logging";
    }

    @Override
    public Set<Class<?>> restControllers() {
        return Set.of(CloudLoggingConfigHttpController.class, CloudLoggingBucketHttpController.class,
                CloudLoggingParentBucketHttpController.class,
                CloudLoggingMetricsHttpController.class, CloudLoggingHttpController.class);
    }

    @Override
    public Set<String> grpcServices() {
        return Set.of("google.logging.v2.ConfigServiceV2", "google.logging.v2.MetricsServiceV2",
                "google.logging.v2.LoggingServiceV2");
    }

    @Override
    public IamOperation restOperation(String method, Map<String, String> path, JsonNode body) {
        switch (method) {
            case "writeLogEntries" -> {
                String logName = JsonNodes.text(body.path("logName"), "");
                if (logName.isEmpty()) {
                    logName = JsonNodes.text(body.path("entries").path(0).path("logName"), "");
                }
                return new IamOperation("WriteLogEntries", logParent(logName));
            }
            case "listLogEntries" -> {
                return new IamOperation("ListLogEntries", JsonNodes.text(body.path("resourceNames").path(0), ""));
            }
            case "listLogs" -> {
                return new IamOperation("ListLogs", "projects/" + path.get("project"));
            }
            case "deleteLog" -> {
                return new IamOperation("DeleteLog", "projects/" + path.get("project"));
            }
            default -> {
                // Bucket, sink and metric methods below.
            }
        }
        if (method.endsWith("Bucket") || method.endsWith("Buckets")) {
            String parent = path.getOrDefault("parentType", "projects") + "/" + path.get("parentId") + "/locations/"
                    + path.get("location");
            String bucket = path.containsKey("bucketId") ? parent + "/buckets/" + path.get("bucketId") : parent;
            return switch (method) {
                case "listBuckets" -> new IamOperation("ListBuckets", parent);
                case "getBucket" -> new IamOperation("GetBucket", bucket);
                case "updateBucket" -> new IamOperation("UpdateBucket", bucket);
                case "deleteBucket" -> new IamOperation("DeleteBucket", bucket);
                default -> throw unsupported("REST method " + method);
            };
        }
        if (method.endsWith("LogMetric") || method.endsWith("LogMetrics")) {
            String project = "projects/" + path.get("project");
            String metric = path.containsKey("metricId") ? project + "/metrics/" + path.get("metricId") : project;
            return switch (method) {
                case "createLogMetric" -> new IamOperation("CreateLogMetric",
                        project + "/metrics/" + JsonNodes.text(body.path("name")));
                case "listLogMetrics" -> new IamOperation("ListLogMetrics", project);
                case "getLogMetric" -> new IamOperation("GetLogMetric", metric);
                case "updateLogMetric" -> new IamOperation("UpdateLogMetric", metric);
                case "deleteLogMetric" -> new IamOperation("DeleteLogMetric", metric);
                default -> throw unsupported("REST method " + method);
            };
        }
        String parent = path.get("parentType") + "/" + path.get("parentId");
        String name = path.containsKey("sinkId") ? parent + "/sinks/" + path.get("sinkId") : parent;
        return switch (method) {
            case "createSink" -> new IamOperation("CreateSink", parent + "/sinks/" + JsonNodes.text(body.path("name")));
            case "listSinks" -> new IamOperation("ListSinks", parent);
            case "getSink" -> new IamOperation("GetSink", name);
            case "updateSink", "patchSink" -> new IamOperation("UpdateSink", name);
            case "deleteSink" -> new IamOperation("DeleteSink", name);
            default -> throw unsupported("REST method " + method);
        };
    }

    @Override
    public IamOperation grpcOperation(String method, JsonNode request) {
        throw unsupported("gRPC JSON operation " + method);
    }

    /**
     * Sink creation, update and deletion in a project (Admin Activity), and GetSink (Data Access, ADMIN_READ), as real entries record them: a {@code logging_sink}
     * resource with an empty {@code destination} label, and the RPC request.
     */
    @Override
    public Optional<AuditedMethod> auditedMethod(IamOperation operation, AuditRequest request) {
        if (operation.name().endsWith("Bucket") || operation.name().endsWith("Buckets")) {
            return bucketAuditedMethod(operation, request);
        }
        if (!AUDITED.contains(operation.name())
                || !operation.resource().matches("projects/[^/]+/sinks/[^/]+")) {
            return Optional.empty();
        }
        String[] parts = operation.resource().split("/");
        String parent = "projects/" + parts[1];
        Map<String, Object> audited;
        if (request.grpc()) {
            audited = AuditedMethod.request("google.logging.v2." + operation.name() + "Request", request.body());
        } else {
            audited = AuditedMethod.request("google.logging.v2." + operation.name() + "Request", null);
            if ("CreateSink".equals(operation.name())) {
                audited.put("parent", parent);
            } else {
                audited.put("sinkName", operation.resource());
            }
            if (!Set.of("DeleteSink", "GetSink").contains(operation.name())) {
                audited.put("sink", AuditedMethod.value(request.body()));
                if (request.query().get("updateMask") != null) {
                    audited.put("updateMask", request.query().get("updateMask"));
                }
                if ("true".equals(request.query().get("uniqueWriterIdentity"))) {
                    audited.put("uniqueWriterIdentity", true);
                }
            }
        }
        Map<String, String> labels = new LinkedHashMap<>();
        labels.put("project_id", parts[1]);
        labels.put("destination", "");
        labels.put("name", parts[3]);
        return Optional.of(new AuditedMethod("logging.googleapis.com", "google.logging.v2.ConfigServiceV2."
                + operation.name(), operation.resource(), parent, "logging_sink", labels, audited, null,
                "GetSink".equals(operation.name()) ? PermissionType.ADMIN_READ : PermissionType.ADMIN_WRITE));
    }

    /**
     * UpdateBucket and DeleteBucket in a project (Admin Activity), GetBucket and ListBuckets (Data Access,
     * ADMIN_READ), per https://docs.cloud.google.com/logging/docs/audit-logging.
     */
    private static Optional<AuditedMethod> bucketAuditedMethod(IamOperation operation, AuditRequest request) {
        String resource = operation.resource();
        if (!resource.matches("projects/[^/]+/locations/[^/]+(?:/buckets/[^/]+)?")) {
            return Optional.empty();
        }
        String[] parts = resource.split("/");
        String requestType = "google.logging.v2." + operation.name() + "Request";
        Map<String, Object> audited;
        if (request.grpc()) {
            audited = AuditedMethod.request(requestType, request.body());
        } else {
            audited = AuditedMethod.request(requestType, null);
            audited.put("ListBuckets".equals(operation.name()) ? "parent" : "name", resource);
            if ("UpdateBucket".equals(operation.name())) {
                audited.put("bucket", AuditedMethod.value(request.body()));
                if (request.query().get("updateMask") != null) {
                    audited.put("updateMask", request.query().get("updateMask"));
                }
            }
        }
        String method = "google.logging.v2.ConfigServiceV2." + operation.name();
        // A captured UpdateBucket entry names an audited_resource, not a logging_bucket.
        Map<String, String> labels = new LinkedHashMap<>();
        labels.put("method", method);
        labels.put("project_id", parts[1]);
        labels.put("service", "logging.googleapis.com");
        PermissionType type = Set.of("UpdateBucket", "DeleteBucket").contains(operation.name())
                ? PermissionType.ADMIN_WRITE : PermissionType.ADMIN_READ;
        return Optional.of(new AuditedMethod("logging.googleapis.com", method, resource, "projects/" + parts[1],
                "audited_resource", labels, audited, null, type));
    }

    @Override
    public Set<String> auditedOperations() {
        return AUDITED;
    }

    @Override
    public IamOperation grpcOperation(String method, Message request) {
        return switch (request) {
            case WriteLogEntriesRequest value -> new IamOperation(method, logParent(value.getLogName().isEmpty()
                    && value.getEntriesCount() > 0 ? value.getEntries(0).getLogName() : value.getLogName()));
            case ListLogEntriesRequest value -> new IamOperation(method,
                    value.getResourceNamesCount() > 0 ? value.getResourceNames(0) : "");
            case ListLogsRequest value -> new IamOperation(method, value.getParent());
            case DeleteLogRequest value -> new IamOperation(method, logParent(value.getLogName()));
            case CreateSinkRequest value -> new IamOperation(method,
                    value.getParent() + "/sinks/" + value.getSink().getName());
            case ListSinksRequest value -> new IamOperation(method, value.getParent());
            case GetSinkRequest value -> new IamOperation(method, value.getSinkName());
            case UpdateSinkRequest value -> new IamOperation(method, value.getSinkName());
            case DeleteSinkRequest value -> new IamOperation(method, value.getSinkName());
            case ListBucketsRequest value -> new IamOperation(method, value.getParent());
            case GetBucketRequest value -> new IamOperation(method, value.getName());
            case UpdateBucketRequest value -> new IamOperation(method, value.getName());
            case DeleteBucketRequest value -> new IamOperation(method, value.getName());
            case CreateLogMetricRequest value -> new IamOperation(method,
                    value.getParent() + "/metrics/" + value.getMetric().getName());
            case ListLogMetricsRequest value -> new IamOperation(method, value.getParent());
            case GetLogMetricRequest value -> new IamOperation(method, value.getMetricName());
            case UpdateLogMetricRequest value -> new IamOperation(method, value.getMetricName());
            case DeleteLogMetricRequest value -> new IamOperation(method, value.getMetricName());
            default -> throw unsupported("gRPC operation " + method);
        };
    }

    @Override
    public List<IamPermissionCheck> checks(IamOperation operation) {
        if ("ListLogEntries".equals(operation.name())) {
            // CloudLoggingService checks each of its resourceNames for one of the permissions entries.list accepts.
            return List.of();
        }
        String entries = switch (operation.name()) {
            // entries.write needs "logging.logEntries.create", logs.list "logging.logs.list", logs.delete
            // "logging.logs.delete": https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/write
            // and siblings.
            case "WriteLogEntries" -> "logging.logEntries.create";
            case "ListLogs" -> "logging.logs.list";
            case "DeleteLog" -> "logging.logs.delete";
            default -> null;
        };
        if (entries != null) {
            if (!operation.resource().matches("projects/[^/]+")) {
                throw unsupported("log entries outside a project: " + operation.resource());
            }
            return List.of(new IamPermissionCheck(entries, IamResource.project(operation.resource())));
        }
        String permission = switch (operation.name()) {
            case "CreateSink" -> "logging.sinks.create";
            case "ListSinks" -> "logging.sinks.list";
            case "GetSink" -> "logging.sinks.get";
            case "UpdateSink" -> "logging.sinks.update";
            case "DeleteSink" -> "logging.sinks.delete";
            case "ListBuckets" -> "logging.buckets.list";
            case "GetBucket" -> "logging.buckets.get";
            case "UpdateBucket" -> "logging.buckets.update";
            case "DeleteBucket" -> "logging.buckets.delete";
            case "CreateLogMetric" -> "logging.logMetrics.create";
            case "ListLogMetrics" -> "logging.logMetrics.list";
            case "GetLogMetric" -> "logging.logMetrics.get";
            case "UpdateLogMetric" -> "logging.logMetrics.update";
            case "DeleteLogMetric" -> "logging.logMetrics.delete";
            default -> throw unsupported("operation " + operation.name());
        };
        IamResource target = switch (operation.name()) {
            case "ListSinks" -> listResource(operation.resource());
            case "ListLogMetrics" -> metricListResource(operation.resource());
            case "ListBuckets" -> bucketListResource(operation.resource());
            default -> requireResource(operation.resource());
        };
        return List.of(new IamPermissionCheck(permission, target));
    }

    @Override
    public Optional<IamResource> resource(String name) {
        if (name != null && name.matches(METRIC)) {
            String project = name.substring(0, name.indexOf("/metrics/"));
            return Optional.of(new IamResource("logging.googleapis.com", "logging.googleapis.com/LogMetric",
                    name, project, project, true));
        }
        if (name != null && name.matches(BUCKET)) {
            String parent = name.substring(0, name.indexOf("/locations/"));
            return Optional.of(new IamResource("logging.googleapis.com", "logging.googleapis.com/LogBucket",
                    name, parent, parent.startsWith("projects/") ? parent : null, true));
        }
        if (name != null && name.matches(SINK)) {
            String parent = name.substring(0, name.indexOf("/sinks/"));
            return Optional.of(new IamResource("logging.googleapis.com", "logging.googleapis.com/LogSink",
                    name, parent, parent.startsWith("projects/") ? parent : null, true));
        }
        return Optional.empty();
    }

    @Override
    public Map<String, Set<String>> roles() {
        // https://docs.cloud.google.com/iam/docs/roles-permissions/logging
        return Map.of("roles/logging.admin", with(ADMIN, BUCKET_WRITE),
                "roles/logging.configWriter", with(CONFIG_WRITER, BUCKET_WRITE),
                "roles/logging.privateLogViewer", with(PRIVATE_VIEWER, BUCKET_READ),
                "roles/logging.viewer", with(VIEWER, BUCKET_READ),
                "roles/logging.viewAccessor", Set.of("logging.views.access"),
                "roles/logging.logWriter", Set.of("logging.logEntries.create"));
    }

    @Override
    public boolean supportsIamPolicyMethod(String method, String resource) {
        return false;
    }

    @Override
    public GcpException permissionDenied(IamPermissionCheck check) {
        String resource = check.resource().name();
        String message = "Permission '" + check.permission() + "' denied on resource '//"
                + check.resource().service() + "/" + resource + "' (or it may not exist).";
        return GcpException.permissionDenied(message).withErrorInfo("IAM_PERMISSION_DENIED",
                "iam.googleapis.com", Map.of("permission", check.permission(), "resource", resource));
    }

    @Override
    public Map<String, Set<String>> basicRoles() {
        return Map.of("roles/owner", with(ADMIN, BUCKET_WRITE), "roles/editor", with(VIEWER, BUCKET_READ),
                "roles/viewer", with(VIEWER, BUCKET_READ));
    }

    private static Set<String> with(Set<String> permissions, Set<String> more) {
        Set<String> all = new HashSet<>(permissions);
        all.addAll(more);
        return Set.copyOf(all);
    }

    /**
     * The resource container whose policy entries.list checks for one of its {@code resourceNames}: a project,
     * organization, folder or billing account.
     */
    IamResource entriesResource(String resourceName) {
        Matcher container = Pattern.compile(CONTAINER).matcher(resourceName == null ? "" : resourceName);
        if (!container.matches()) {
            throw GcpException.invalidArgument("Invalid resource name: " + resourceName);
        }
        String type = switch (container.group(1)) {
            case "projects" -> "cloudresourcemanager.googleapis.com/Project";
            case "organizations" -> "cloudresourcemanager.googleapis.com/Organization";
            case "folders" -> "cloudresourcemanager.googleapis.com/Folder";
            default -> "cloudbilling.googleapis.com/BillingAccount";
        };
        return new IamResource("logging.googleapis.com", type, resourceName, resourceName,
                resourceName.startsWith("projects/") ? resourceName : null, true);
    }

    /** The project of a log name such as {@code projects/p/logs/app}, or the name when it is not one. */
    private static String logParent(String logName) {
        int marker = logName.indexOf("/logs/");
        return marker < 0 ? logName : logName.substring(0, marker);
    }

    private IamResource parentResource(String name) {
        if (!name.matches(PARENT)) {
            throw unsupported("sink parent " + name);
        }
        if (name.startsWith("projects/")) {
            return IamResource.project(name);
        }
        return new IamResource("cloudresourcemanager.googleapis.com",
                "cloudresourcemanager.googleapis.com/Organization", name, name);
    }

    private IamResource metricListResource(String name) {
        if (!name.matches("projects/[^/]+")) {
            throw unsupported("log-based metric parent " + name);
        }
        return new IamResource("logging.googleapis.com", "logging.googleapis.com/LogMetric", name, name, name, true);
    }

    private IamResource bucketListResource(String name) {
        if (!name.matches(PARENT + "/locations/[^/]+")) {
            throw unsupported("log bucket parent " + name);
        }
        String parent = name.substring(0, name.indexOf("/locations/"));
        return new IamResource("logging.googleapis.com", "logging.googleapis.com/LogBucket", name, parent,
                parent.startsWith("projects/") ? parent : null, true);
    }

    private IamResource listResource(String name) {
        parentResource(name);
        return new IamResource("logging.googleapis.com", "logging.googleapis.com/LogSink",
                name, name, name.startsWith("projects/") ? name : null, true);
    }
}
