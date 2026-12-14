package io.floci.gcp.services.cloudsql;

import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.core.common.JsonNodes;
import io.floci.gcp.services.iam.IamResource;
import io.floci.gcp.services.iam.authorization.IamAuthorizationAdapter;
import io.floci.gcp.services.iam.authorization.IamOperation;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import jakarta.enterprise.context.ApplicationScoped;
import tools.jackson.databind.JsonNode;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Cloud SQL Admin API instances, databases, users, operations and connect settings over REST (v1, v1beta4 and the
 * legacy discovery path). Each method checks the permissions "IAM permissions in Cloud SQL" lists for it
 * (https://docs.cloud.google.com/sql/docs/mysql/iam-permissions); "All permissions are applied to the project", so
 * every check reads the project's policy. connect.get, which the page does not list, checks
 * {@code cloudsql.instances.get}, as Cloud SQL answers it; users.get checks {@code cloudsql.users.get}; tiers.list
 * needs no permission, as {@code gcloud sql tiers list} does not.
 */
@ApplicationScoped
public class CloudSqlIamAuthorizationAdapter implements IamAuthorizationAdapter {
    private static final String SERVICE = "sqladmin.googleapis.com";

    private static final Set<String> VIEWER = Set.of("cloudsql.instances.get", "cloudsql.instances.list",
            "cloudsql.databases.get", "cloudsql.databases.list", "cloudsql.users.get", "cloudsql.users.list");
    private static final Set<String> EDITOR = union(VIEWER, Set.of("cloudsql.instances.update",
            "cloudsql.databases.create", "cloudsql.databases.update"));
    private static final Set<String> ADMIN = union(EDITOR, Set.of("cloudsql.instances.create",
            "cloudsql.instances.delete", "cloudsql.databases.delete", "cloudsql.users.create",
            "cloudsql.users.update", "cloudsql.users.delete"));

    /** The Admin API method each REST handler serves, and its target: the project or the instance. */
    private static final Map<String, String> METHODS = Map.ofEntries(
            Map.entry("createInstance", "instances.insert"),
            Map.entry("listInstances", "instances.list"),
            Map.entry("getInstance", "instances.get"),
            Map.entry("patchInstance", "instances.patch"),
            Map.entry("updateInstance", "instances.update"),
            Map.entry("deleteInstance", "instances.delete"),
            Map.entry("listTiers", "tiers.list"),
            Map.entry("getConnectSettings", "connect.get"),
            Map.entry("getOperation", "operations.get"),
            Map.entry("listOperations", "operations.list"),
            Map.entry("createDatabase", "databases.insert"),
            Map.entry("listDatabases", "databases.list"),
            Map.entry("getDatabase", "databases.get"),
            Map.entry("updateDatabase", "databases.update"),
            Map.entry("patchDatabase", "databases.patch"),
            Map.entry("deleteDatabase", "databases.delete"),
            Map.entry("createUser", "users.insert"),
            Map.entry("listUsers", "users.list"),
            Map.entry("getUser", "users.get"),
            Map.entry("updateUser", "users.update"),
            Map.entry("deleteUser", "users.delete"));

    @Override
    public String serviceName() {
        return "cloudsql";
    }

    @Override
    public Set<Class<?>> restControllers() {
        return Set.of(CloudSqlController.class, CloudSqlV1Beta4Controller.class, CloudSqlLegacyController.class);
    }

    @Override
    public Set<String> grpcServices() {
        return Set.of();
    }

    @Override
    public IamOperation restOperation(String method, Map<String, String> path, JsonNode body) {
        String operation = METHODS.get(method);
        if (operation == null) {
            throw unsupported("REST handler " + method);
        }
        String project = "projects/" + path.get("project");
        if (operation.equals("instances.insert")) {
            // Cloud SQL names the instance a denied insert would create, as it names the instance of other calls.
            return new IamOperation(operation, project + "/instances/" + JsonNodes.text(body.path("name"), ""));
        }
        String instance = path.get("instance");
        return new IamOperation(operation, instance == null ? project : project + "/instances/" + instance);
    }

    @Override
    public IamOperation grpcOperation(String method, JsonNode request) {
        throw unsupported("gRPC operation " + method);
    }

    @Override
    public List<IamPermissionCheck> checks(IamOperation operation) {
        List<String> permissions = switch (operation.name()) {
            case "instances.insert" -> List.of("cloudsql.instances.create");
            case "instances.list" -> List.of("cloudsql.instances.list");
            case "instances.get", "connect.get", "operations.get" -> List.of("cloudsql.instances.get");
            case "instances.patch" -> List.of("cloudsql.instances.get", "cloudsql.instances.update");
            case "instances.update" -> List.of("cloudsql.instances.update");
            case "instances.delete" -> List.of("cloudsql.instances.delete");
            case "operations.list" -> List.of("cloudsql.instances.get", "cloudsql.instances.list");
            case "databases.insert" -> List.of("cloudsql.databases.create");
            case "databases.list" -> List.of("cloudsql.databases.list");
            case "databases.get" -> List.of("cloudsql.databases.get");
            case "databases.update" -> List.of("cloudsql.databases.update");
            case "databases.patch" -> List.of("cloudsql.databases.update", "cloudsql.databases.get");
            case "databases.delete" -> List.of("cloudsql.databases.delete");
            case "users.insert" -> List.of("cloudsql.users.create");
            case "users.list" -> List.of("cloudsql.users.list");
            case "users.get" -> List.of("cloudsql.users.get");
            case "users.update" -> List.of("cloudsql.users.update");
            case "users.delete" -> List.of("cloudsql.users.delete");
            case "tiers.list" -> List.of();
            default -> throw unsupported("operation " + operation.name());
        };
        IamResource target = target(operation.resource());
        return permissions.stream().map(permission -> new IamPermissionCheck(permission, target)).toList();
    }

    /** Cloud SQL has no resource-level policies: every check reads the project's. */
    @Override
    public Optional<IamResource> resource(String name) {
        return Optional.empty();
    }

    /** The message Cloud SQL answers a denied call with, naming the instance the call named. */
    @Override
    public GcpException permissionDenied(IamPermissionCheck check) {
        String name = check.resource().name();
        int instance = name.indexOf("/instances/");
        return GcpException.permissionDenied("boss::NOT_AUTHORIZED: Not authorized to access resource. "
                + "Possibly missing permission " + check.permission() + " on resource "
                + (instance >= 0 ? name.substring(instance + 1) : name) + ".");
    }

    /** Role metadata of the IAM roles API (roles.get), restricted to the permissions these methods check. */
    @Override
    public Map<String, Set<String>> roles() {
        return Map.of(
                "roles/cloudsql.admin", ADMIN,
                "roles/cloudsql.editor", EDITOR,
                "roles/cloudsql.viewer", VIEWER,
                "roles/cloudsql.client", Set.of("cloudsql.instances.get"),
                "roles/cloudsql.instanceUser", Set.of("cloudsql.instances.get"),
                "roles/cloudsql.studioUser", Set.of("cloudsql.instances.get", "cloudsql.databases.list",
                        "cloudsql.users.list"));
    }

    /** Owner and editor hold every permission above; viewer the viewer role's. */
    @Override
    public Map<String, Set<String>> basicRoles() {
        return Map.of("roles/owner", ADMIN, "roles/editor", ADMIN, "roles/viewer", VIEWER);
    }

    private IamResource target(String name) {
        String project = IamResource.projectName(name);
        if (name.equals(project)) {
            return IamResource.project(project);
        }
        if (!name.matches("projects/[^/:]+/instances/[^/:]+")) {
            throw unsupported("resource " + name);
        }
        return IamResource.projectChild(SERVICE, "Instance", name, project);
    }

    private static Set<String> union(Set<String> first, Set<String> second) {
        Set<String> union = new HashSet<>(first);
        union.addAll(second);
        return Set.copyOf(union);
    }
}
