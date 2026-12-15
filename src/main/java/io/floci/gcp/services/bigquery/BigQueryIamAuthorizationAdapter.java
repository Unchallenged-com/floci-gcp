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
import com.google.cloud.bigquery.storage.v1.ReadRowsRequest;
import com.google.cloud.bigquery.storage.v1.SplitReadStreamRequest;
import com.google.protobuf.Message;
import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.services.bigquery.model.DatasetAccessEntry;
import io.floci.gcp.services.iam.IamResource;
import io.floci.gcp.services.iam.IamService;
import io.floci.gcp.services.iam.authorization.IamAuthorizationAdapter;
import io.floci.gcp.services.iam.authorization.IamOperation;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import io.floci.gcp.services.iam.model.StoredPolicy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * BigQuery v2 REST datasets, tables, table data and jobs, and table policies over their REST methods.
 *
 * <p>Each method checks the permission BigQuery's access control pages name for it
 * (https://docs.cloud.google.com/bigquery/docs/access-control). A table inherits its dataset's policy, then its
 * project's. A dataset's policy is its {@code access} entries: {@code READER}, {@code WRITER} and {@code OWNER} are
 * {@code roles/bigquery.dataViewer}, {@code dataEditor} and {@code dataOwner}
 * (https://docs.cloud.google.com/bigquery/docs/access-control-basic-roles), and a dataset created without entries
 * has BigQuery's defaults, the project's readers, writers and owners
 * (https://docs.cloud.google.com/bigquery/docs/reference/rest/v2/datasets). What a job does with tables (the
 * tables a query reads, the statements it runs, load and copy targets) and who may see a job are checked by
 * {@link BigQueryAccess} while the job runs.
 *
 * <p>The Storage Read and Write APIs check, over gRPC, the permission their RPC reference names for each request
 * field (https://docs.cloud.google.com/bigquery/docs/reference/storage/rpc/google.cloud.bigquery.storage.v1):
 * CreateReadSession {@code bigquery.readsessions.create} on its parent project and {@code bigquery.tables.getData}
 * on the table; ReadRows and SplitReadStream {@code bigquery.readsessions.getData} and {@code .update} on the
 * stream, "on the table or higher" (https://docs.cloud.google.com/bigquery/docs/reference/storage), so on the
 * session's table; GetWriteStream {@code bigquery.tables.get} and every other write method
 * {@code bigquery.tables.updateData} on the table the stream writes to.
 */
@ApplicationScoped
public class BigQueryIamAuthorizationAdapter implements IamAuthorizationAdapter {
    static final String SERVICE = "bigquery.googleapis.com";
    private static final String SEGMENT = "[^/:]+";
    private static final Pattern NAME = Pattern.compile("projects/(" + SEGMENT + ")/datasets/(" + SEGMENT + ")"
            + "(?:/tables/(" + SEGMENT + "))?");
    private static final Map<String, String> LEGACY_ROLES = Map.of("READER", "roles/bigquery.dataViewer",
            "WRITER", "roles/bigquery.dataEditor", "OWNER", "roles/bigquery.dataOwner");
    /** The project's basic role each dataset special group names. */
    private static final Map<String, String> SPECIAL_GROUPS = Map.of("projectReaders", "roles/viewer",
            "projectWriters", "roles/editor", "projectOwners", "roles/owner");

    /** The permissions of the BigQuery Read Session User role. */
    private static final Set<String> READ_SESSIONS = Set.of("bigquery.readsessions.create",
            "bigquery.readsessions.getData", "bigquery.readsessions.update");
    private static final Set<String> METADATA_VIEWER = Set.of("bigquery.datasets.get", "bigquery.tables.get",
            "bigquery.tables.getIamPolicy", "bigquery.tables.list");
    private static final Set<String> DATA_VIEWER = union(METADATA_VIEWER, Set.of("bigquery.tables.getData"));
    private static final Set<String> DATA_EDITOR = union(DATA_VIEWER, Set.of("bigquery.datasets.create",
            "bigquery.tables.create", "bigquery.tables.delete", "bigquery.tables.update",
            "bigquery.tables.updateData"));
    private static final Set<String> DATA_OWNER = union(DATA_EDITOR, Set.of("bigquery.datasets.delete",
            "bigquery.datasets.update", "bigquery.tables.setIamPolicy"));
    private static final Set<String> ADMIN = union(union(DATA_OWNER, READ_SESSIONS), Set.of("bigquery.jobs.create",
            "bigquery.jobs.delete", "bigquery.jobs.get", "bigquery.jobs.list", "bigquery.jobs.update"));

    private final Instance<BigQueryService> bigquery;
    private final Instance<BigQueryStorageRead> reads;
    private final Instance<IamService> policies;

    BigQueryIamAuthorizationAdapter() {
        this(null, null, null);
    }

    @Inject
    public BigQueryIamAuthorizationAdapter(Instance<BigQueryService> bigquery, Instance<BigQueryStorageRead> reads,
            Instance<IamService> policies) {
        this.bigquery = bigquery;
        this.reads = reads;
        this.policies = policies;
    }

    @Override
    public String serviceName() {
        return "bigquery";
    }

    @Override
    public Set<Class<?>> restControllers() {
        return Set.of(BigQueryController.class);
    }

    @Override
    public Set<String> grpcServices() {
        return Set.of(BigQueryReadGrpc.SERVICE_NAME, BigQueryWriteGrpc.SERVICE_NAME);
    }

    @Override
    public IamOperation restOperation(String method, Map<String, String> path, JsonNode body) {
        String project = "projects/" + path.get("projectId");
        String dataset = project + "/datasets/" + path.get("datasetId");
        String table = dataset + "/tables/" + path.get("tableId");
        return switch (method) {
            case "insertDataset" -> new IamOperation("datasets.insert", project);
            case "listDatasets" -> new IamOperation("datasets.list", project);
            case "getDataset" -> new IamOperation("datasets.get", dataset);
            case "patchDataset", "postDatasetMethodOverride" -> new IamOperation("datasets.patch", dataset);
            case "updateDataset" -> new IamOperation("datasets.update", dataset);
            case "deleteDataset" -> new IamOperation("datasets.delete", dataset);
            case "insertTable" -> new IamOperation("tables.insert", dataset);
            case "listTables" -> new IamOperation("tables.list", dataset);
            case "getTable" -> new IamOperation("tables.get", table);
            case "patchTable", "postTableMethodOverride" -> new IamOperation("tables.patch", table);
            case "updateTable" -> new IamOperation("tables.update", table);
            case "deleteTable" -> new IamOperation("tables.delete", table);
            case "getTableIamPolicy" -> new IamOperation("GetIamPolicy", table);
            case "setTableIamPolicy" -> new IamOperation("SetIamPolicy", table);
            case "testTableIamPermissions" -> new IamOperation("TestIamPermissions", table);
            case "insertAll" -> new IamOperation("tabledata.insertAll", table);
            case "listTableData" -> new IamOperation("tabledata.list", table);
            case "query" -> new IamOperation("jobs.query", project);
            case "insertJob" -> new IamOperation("jobs.insert", project);
            case "getJob" -> new IamOperation("jobs.get", project);
            case "getQueryResults" -> new IamOperation("jobs.getQueryResults", project);
            case "listJobs" -> new IamOperation("jobs.list", project);
            case "cancelJob" -> new IamOperation("jobs.cancel", project);
            case "deleteJob" -> new IamOperation("jobs.delete", project);
            default -> throw unsupported("REST handler " + method);
        };
    }

    @Override
    public IamOperation grpcOperation(String method, JsonNode request) {
        throw unsupported("gRPC operation " + method);
    }

    /** A malformed name, or a read stream that does not exist, is refused as the method itself refuses it. */
    @Override
    public IamOperation grpcOperation(String method, Message request) {
        return switch (request) {
            case CreateReadSessionRequest value -> new IamOperation(method, BigQueryStorageRead.parent(value),
                    BigQueryStorageRead.table(value).group());
            case ReadRowsRequest value -> new IamOperation(method, reads.get().streamTable(value.getReadStream()));
            case SplitReadStreamRequest value -> new IamOperation(method, reads.get().streamTable(value.getName()));
            case CreateWriteStreamRequest value -> new IamOperation(method,
                    BigQueryStorageWrite.parentTable(value.getParent()));
            case BatchCommitWriteStreamsRequest value -> new IamOperation(method,
                    BigQueryStorageWrite.parentTable(value.getParent()));
            case GetWriteStreamRequest value -> new IamOperation(method,
                    BigQueryStorageWrite.streamTable(value.getName()));
            case FinalizeWriteStreamRequest value -> new IamOperation(method,
                    BigQueryStorageWrite.streamTable(value.getName()));
            case FlushRowsRequest value -> new IamOperation(method,
                    BigQueryStorageWrite.streamTable(value.getWriteStream()));
            case AppendRowsRequest value when !value.getWriteStream().isEmpty() -> new IamOperation(method,
                    BigQueryStorageWrite.streamTable(value.getWriteStream()));
            case AppendRowsRequest value -> throw BigQueryStorageWrite.missingWriteStream();
            default -> throw unsupported("gRPC operation " + method);
        };
    }

    /** An AppendRows connection's later requests may leave out the stream, which they keep writing to. */
    @Override
    public Optional<GrpcStreamAuthorization> grpcStreamAuthorization(String method) {
        if (!method.equals("AppendRows")) {
            return Optional.empty();
        }
        return Optional.of((request, previous) -> previous != null
                && request instanceof AppendRowsRequest append && append.getWriteStream().isEmpty()
                ? previous : grpcOperation(method, request));
    }

    @Override
    public List<IamPermissionCheck> checks(IamOperation operation) {
        if (operation.name().equals("CreateReadSession")) {
            return List.of(new IamPermissionCheck("bigquery.readsessions.create", target(operation.resource())),
                    new IamPermissionCheck("bigquery.tables.getData", target(operation.relatedResource())));
        }
        List<String> permissions = switch (operation.name()) {
            case "datasets.insert" -> List.of("bigquery.datasets.create");
            case "datasets.get" -> List.of("bigquery.datasets.get");
            case "datasets.patch" -> List.of("bigquery.datasets.update", "bigquery.datasets.get");
            case "datasets.update" -> List.of("bigquery.datasets.update");
            case "datasets.delete" -> List.of("bigquery.datasets.delete");
            case "tables.insert" -> List.of("bigquery.tables.create");
            case "tables.list" -> List.of("bigquery.tables.list");
            case "tables.get" -> List.of("bigquery.tables.get");
            case "tables.patch" -> List.of("bigquery.tables.update", "bigquery.tables.get");
            case "tables.update" -> List.of("bigquery.tables.update");
            case "tables.delete" -> List.of("bigquery.tables.delete");
            case "GetIamPolicy" -> List.of("bigquery.tables.getIamPolicy");
            case "SetIamPolicy" -> List.of("bigquery.tables.setIamPolicy");
            case "tabledata.insertAll" -> List.of("bigquery.tables.updateData");
            case "tabledata.list" -> List.of("bigquery.tables.getData");
            case "jobs.query", "jobs.insert" -> List.of("bigquery.jobs.create");
            case "jobs.delete" -> List.of("bigquery.jobs.delete");
            case "ReadRows" -> List.of("bigquery.readsessions.getData");
            case "SplitReadStream" -> List.of("bigquery.readsessions.update");
            case "GetWriteStream" -> List.of("bigquery.tables.get");
            case "CreateWriteStream", "AppendRows", "FinalizeWriteStream", "FlushRows", "BatchCommitWriteStreams" ->
                    List.of("bigquery.tables.updateData");
            // datasets.list returns the datasets the caller may get; job reads depend on who ran the job:
            // BigQueryAccess evaluates both against the stored datasets and jobs.
            case "datasets.list", "TestIamPermissions", "jobs.get", "jobs.getQueryResults", "jobs.list",
                    "jobs.cancel" -> List.of();
            default -> throw unsupported("operation " + operation.name());
        };
        if (permissions.isEmpty()) {
            target(operation.resource());
            return List.of();
        }
        IamResource target = target(operation.resource());
        return permissions.stream().map(permission -> new IamPermissionCheck(permission, target)).toList();
    }

    @Override
    public Optional<IamResource> resource(String name) {
        Matcher match = name == null ? null : NAME.matcher(name);
        if (match == null || !match.matches()) {
            return Optional.empty();
        }
        if (match.group(3) == null) {
            return Optional.of(IamResource.projectChild(SERVICE, "Dataset", name, name));
        }
        String dataset = name.substring(0, name.indexOf("/tables/"));
        return Optional.of(IamResource.projectChild(SERVICE, "Table", name, name, List.of(dataset)));
    }

    /** The resource a check names: the project, a dataset or a table. */
    IamResource target(String name) {
        if (name != null && name.matches("projects/" + SEGMENT)) {
            return IamResource.project(name);
        }
        return requireResource(name);
    }

    /** Table policies are served over BigQuery's REST methods; datasets keep theirs in their access entries. */
    @Override
    public boolean supportsIamPolicyMethod(String method, String resource) {
        return false;
    }

    /** A dataset's policy, from its access entries. */
    @Override
    public Optional<StoredPolicy> storedPolicy(String policyResource) {
        Matcher match = NAME.matcher(policyResource);
        if (bigquery == null || !match.matches() || match.group(3) != null) {
            return Optional.empty();
        }
        List<DatasetAccessEntry> access = bigquery.get().datasetAccess(match.group(1), match.group(2))
                .orElseGet(BigQueryIamAuthorizationAdapter::defaultAccess);
        return Optional.of(policy(access, "projects/" + match.group(1)));
    }

    /** BigQuery's denial, naming the project, dataset or table as {@code project:dataset.table}. */
    @Override
    public GcpException permissionDenied(IamPermissionCheck check) {
        Matcher match = NAME.matcher(check.resource().name());
        String message;
        if (!match.matches()) {
            String project = check.resource().name().substring("projects/".length());
            message = "Access Denied: Project " + project + ": User does not have " + check.permission()
                    + " permission in project " + project + ".";
        } else if (match.group(3) == null) {
            String dataset = match.group(1) + ":" + match.group(2);
            message = "Access Denied: Dataset " + dataset + ": Permission " + check.permission()
                    + " denied on dataset " + dataset + " (or it may not exist).";
        } else {
            String table = match.group(1) + ":" + match.group(2) + "." + match.group(3);
            message = "Access Denied: Table " + table + ": Permission " + check.permission()
                    + " denied on table " + table + " (or it may not exist).";
        }
        return GcpException.permissionDenied(message).withReason("accessDenied");
    }

    /** Role metadata of the IAM roles API (roles.get), restricted to the permissions these methods check. */
    @Override
    public Map<String, Set<String>> roles() {
        return Map.of(
                "roles/bigquery.admin", ADMIN,
                "roles/bigquery.dataOwner", DATA_OWNER,
                "roles/bigquery.dataEditor", DATA_EDITOR,
                "roles/bigquery.dataViewer", DATA_VIEWER,
                "roles/bigquery.metadataViewer", METADATA_VIEWER,
                "roles/bigquery.user", union(READ_SESSIONS, Set.of("bigquery.datasets.create",
                        "bigquery.datasets.get", "bigquery.jobs.create", "bigquery.jobs.list",
                        "bigquery.tables.list")),
                "roles/bigquery.readSessionUser", READ_SESSIONS,
                "roles/bigquery.jobUser", Set.of("bigquery.jobs.create"),
                "roles/bigquery.resourceViewer", Set.of("bigquery.jobs.get", "bigquery.jobs.list"));
    }

    /**
     * The basic roles hold no table data permission on the project: their holders reach tables through the
     * project special groups of each dataset's access entries.
     */
    @Override
    public Map<String, Set<String>> basicRoles() {
        return Map.of(
                "roles/owner", union(READ_SESSIONS, Set.of("bigquery.datasets.create", "bigquery.datasets.delete",
                        "bigquery.datasets.get", "bigquery.datasets.update", "bigquery.jobs.create",
                        "bigquery.jobs.delete", "bigquery.jobs.get", "bigquery.jobs.list", "bigquery.jobs.update",
                        "bigquery.tables.getIamPolicy", "bigquery.tables.setIamPolicy")),
                "roles/editor", union(READ_SESSIONS, Set.of("bigquery.datasets.create", "bigquery.datasets.get",
                        "bigquery.jobs.create", "bigquery.jobs.delete", "bigquery.jobs.get", "bigquery.jobs.list",
                        "bigquery.tables.getIamPolicy")),
                "roles/viewer", union(READ_SESSIONS, Set.of("bigquery.datasets.get", "bigquery.jobs.create",
                        "bigquery.jobs.get", "bigquery.jobs.list", "bigquery.tables.getIamPolicy")));
    }

    /** The entries BigQuery gives a dataset created without any. */
    static List<DatasetAccessEntry> defaultAccess() {
        List<DatasetAccessEntry> entries = new ArrayList<>();
        entries.add(entry("READER", "projectReaders"));
        entries.add(entry("WRITER", "projectWriters"));
        entries.add(entry("OWNER", "projectOwners"));
        return entries;
    }

    private static DatasetAccessEntry entry(String role, String specialGroup) {
        DatasetAccessEntry entry = new DatasetAccessEntry();
        entry.setRole(role);
        entry.setSpecialGroup(specialGroup);
        return entry;
    }

    /**
     * The bindings of access entries. View, routine and dataset entries authorize queries rather than principals
     * and grant nothing here; a project special group grants its role to the members of the project's
     * unconditional binding of the basic role it names.
     */
    private StoredPolicy policy(List<DatasetAccessEntry> access, String project) {
        Map<String, Set<String>> basicMembers = new LinkedHashMap<>();
        List<Map<String, Object>> bindings = new ArrayList<>();
        boolean conditional = false;
        for (DatasetAccessEntry entry : access) {
            if (entry.getRole() == null) {
                continue;
            }
            Set<String> members = new LinkedHashSet<>();
            if (entry.getUserByEmail() != null) {
                members.add("user:" + entry.getUserByEmail());
                members.add("serviceAccount:" + entry.getUserByEmail());
            }
            if (entry.getGroupByEmail() != null) {
                members.add("group:" + entry.getGroupByEmail());
            }
            if (entry.getDomain() != null) {
                members.add("domain:" + entry.getDomain());
            }
            if (entry.getIamMember() != null) {
                members.add(entry.getIamMember());
            }
            if ("allAuthenticatedUsers".equals(entry.getSpecialGroup())) {
                members.add("allAuthenticatedUsers");
            } else if (entry.getSpecialGroup() != null && SPECIAL_GROUPS.containsKey(entry.getSpecialGroup())) {
                members.addAll(basicMembers.computeIfAbsent(entry.getSpecialGroup(),
                        group -> projectMembers(project, SPECIAL_GROUPS.get(group))));
            }
            if (members.isEmpty() || entry.getRole() == null) {
                continue;
            }
            Map<String, Object> binding = new LinkedHashMap<>();
            binding.put("role", LEGACY_ROLES.getOrDefault(entry.getRole(), entry.getRole()));
            binding.put("members", new ArrayList<>(members));
            if (entry.getCondition() != null && entry.getCondition().getExpression() != null) {
                Map<String, Object> condition = new LinkedHashMap<>();
                condition.put("expression", entry.getCondition().getExpression());
                if (entry.getCondition().getTitle() != null) {
                    condition.put("title", entry.getCondition().getTitle());
                }
                binding.put("condition", condition);
                conditional = true;
            }
            bindings.add(binding);
        }
        StoredPolicy policy = new StoredPolicy();
        policy.setVersion(conditional ? 3 : 1);
        policy.setBindings(bindings);
        return policy;
    }

    private Set<String> projectMembers(String project, String role) {
        Set<String> members = new LinkedHashSet<>();
        if (policies == null) {
            return members;
        }
        for (Map<String, Object> binding : policies.get().policyForEvaluation(project).getBindings()) {
            if (role.equals(binding.get("role")) && binding.get("condition") == null
                    && binding.get("members") instanceof List<?> list) {
                list.forEach(member -> members.add(String.valueOf(member)));
            }
        }
        return members;
    }

    private static Set<String> union(Set<String> first, Set<String> second) {
        Set<String> union = new HashSet<>(first);
        union.addAll(second);
        return Set.copyOf(union);
    }
}
