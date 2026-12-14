package io.floci.gcp.services.cloudsql;

import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.core.common.JacksonConfig;
import io.floci.gcp.services.iam.IamResourceHierarchy;
import io.floci.gcp.services.iam.IamRoleCatalog;
import io.floci.gcp.services.iam.authorization.IamAuthorizationRegistry;
import io.floci.gcp.services.iam.authorization.IamOperation;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import jakarta.ws.rs.Path;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

import java.lang.reflect.Method;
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

class CloudSqlIamAuthorizationAdapterServiceTest {
    private static final String PROJECT = "projects/test";
    private static final String INSTANCE = PROJECT + "/instances/db";

    private final CloudSqlIamAuthorizationAdapter adapter = new CloudSqlIamAuthorizationAdapter();
    private final ObjectMapper mapper = JacksonConfig.jsonMapper();

    /** Each REST handler's permissions, in order, and the resource they are checked on. */
    private static Map<String, List<String>> expected() {
        Map<String, List<String>> expected = new LinkedHashMap<>();
        expected.put("createInstance", List.of("cloudsql.instances.create " + PROJECT + "/instances/new"));
        expected.put("listInstances", List.of("cloudsql.instances.list " + PROJECT));
        expected.put("getInstance", List.of("cloudsql.instances.get " + INSTANCE));
        expected.put("patchInstance", List.of("cloudsql.instances.get " + INSTANCE,
                "cloudsql.instances.update " + INSTANCE));
        expected.put("updateInstance", List.of("cloudsql.instances.update " + INSTANCE));
        expected.put("deleteInstance", List.of("cloudsql.instances.delete " + INSTANCE));
        expected.put("listTiers", List.of());
        expected.put("getConnectSettings", List.of("cloudsql.instances.get " + INSTANCE));
        expected.put("getOperation", List.of("cloudsql.instances.get " + PROJECT));
        expected.put("listOperations", List.of("cloudsql.instances.get " + PROJECT,
                "cloudsql.instances.list " + PROJECT));
        expected.put("createDatabase", List.of("cloudsql.databases.create " + INSTANCE));
        expected.put("listDatabases", List.of("cloudsql.databases.list " + INSTANCE));
        expected.put("getDatabase", List.of("cloudsql.databases.get " + INSTANCE));
        expected.put("updateDatabase", List.of("cloudsql.databases.update " + INSTANCE));
        expected.put("patchDatabase", List.of("cloudsql.databases.update " + INSTANCE,
                "cloudsql.databases.get " + INSTANCE));
        expected.put("deleteDatabase", List.of("cloudsql.databases.delete " + INSTANCE));
        expected.put("createUser", List.of("cloudsql.users.create " + INSTANCE));
        expected.put("listUsers", List.of("cloudsql.users.list " + INSTANCE));
        expected.put("getUser", List.of("cloudsql.users.get " + INSTANCE));
        expected.put("updateUser", List.of("cloudsql.users.update " + INSTANCE));
        expected.put("deleteUser", List.of("cloudsql.users.delete " + INSTANCE));
        return expected;
    }

    private static Map<String, String> path(String handler) {
        Map<String, String> path = new LinkedHashMap<>();
        path.put("project", "test");
        if (handler.equals("getOperation")) {
            path.put("operation", "op");
        } else if (!Set.of("createInstance", "listInstances", "listTiers", "listOperations").contains(handler)) {
            path.put("instance", "db");
        }
        if (handler.endsWith("Database") && !handler.equals("createDatabase")) {
            path.put("database", "app");
        }
        if (handler.equals("getUser")) {
            path.put("name", "u");
        }
        return path;
    }

    @Test
    void everyRestHandlerChecksTheAdminApiMethodsPermissionsOnTheProject() throws Exception {
        Set<String> handlers = Arrays.stream(CloudSqlController.class.getDeclaredMethods())
                .filter(method -> method.isAnnotationPresent(Path.class)).map(Method::getName)
                .collect(Collectors.toSet());
        assertEquals(expected().keySet(), handlers);
        IamResourceHierarchy hierarchy = new IamResourceHierarchy();
        for (Map.Entry<String, List<String>> entry : expected().entrySet()) {
            IamOperation operation = adapter.restOperation(entry.getKey(), path(entry.getKey()),
                    mapper.readTree("{\"name\":\"new\"}"));
            List<IamPermissionCheck> checks = adapter.checks(operation);
            assertEquals(entry.getValue(), checks.stream()
                    .map(check -> check.permission() + " " + check.resource().name()).toList(), entry.getKey());
            for (IamPermissionCheck check : checks) {
                assertEquals(List.of(PROJECT), hierarchy.policyResourcesFor(check.resource()), entry.getKey());
            }
        }
    }

    @Test
    void instancesAreCheckedAsSqlAdminInstancesAndHaveNoPolicyOfTheirOwn() {
        IamPermissionCheck check = adapter.checks(new IamOperation("instances.get", INSTANCE)).getFirst();
        assertEquals("sqladmin.googleapis.com", check.resource().service());
        assertEquals("sqladmin.googleapis.com/Instance", check.resource().type());
        assertTrue(adapter.resource(INSTANCE).isEmpty());
        assertTrue(adapter.resource(PROJECT).isEmpty());
    }

    @Test
    void theDenialNamesThePermissionAndTheInstanceAsCloudSqlDoes() {
        GcpException denied = adapter.permissionDenied(
                adapter.checks(new IamOperation("instances.get", INSTANCE)).getFirst());
        assertEquals(403, denied.getHttpStatus());
        assertEquals("PERMISSION_DENIED", denied.getGcpStatus());
        assertEquals("boss::NOT_AUTHORIZED: Not authorized to access resource. Possibly missing permission "
                + "cloudsql.instances.get on resource instances/db.", denied.getMessage());
    }

    @Test
    void predefinedAndBasicRolesGrantOnlyTheirDeclaredPermissions() {
        IamRoleCatalog catalog = new IamRoleCatalog(new IamAuthorizationRegistry(List.of(adapter)));
        for (String role : List.of("roles/cloudsql.client", "roles/cloudsql.instanceUser", "roles/cloudsql.viewer",
                "roles/cloudsql.editor", "roles/cloudsql.admin", "roles/viewer", "roles/editor", "roles/owner")) {
            assertTrue(catalog.grants(role, "cloudsql.instances.get"), role);
        }
        assertFalse(catalog.grants("roles/cloudsql.client", "cloudsql.instances.list"));
        assertFalse(catalog.grants("roles/cloudsql.viewer", "cloudsql.instances.update"));
        assertTrue(catalog.grants("roles/cloudsql.editor", "cloudsql.instances.update"));
        assertFalse(catalog.grants("roles/cloudsql.editor", "cloudsql.instances.create"));
        assertFalse(catalog.grants("roles/cloudsql.editor", "cloudsql.instances.delete"));
        assertFalse(catalog.grants("roles/cloudsql.editor", "cloudsql.users.create"));
        assertTrue(catalog.grants("roles/cloudsql.admin", "cloudsql.users.delete"));
        assertTrue(catalog.grants("roles/editor", "cloudsql.instances.delete"));
        assertFalse(catalog.grants("roles/viewer", "cloudsql.databases.create"));
    }

    @Test
    void unknownOperationsFailClosed() {
        assertThrows(GcpException.class, () -> adapter.checks(new IamOperation("instances.clone", INSTANCE)));
        assertThrows(GcpException.class, () -> adapter.restOperation("unknown", path("getInstance"),
                mapper.createObjectNode()));
        assertThrows(GcpException.class, () -> adapter.grpcOperation("GetInstance", mapper.createObjectNode()));
    }
}
