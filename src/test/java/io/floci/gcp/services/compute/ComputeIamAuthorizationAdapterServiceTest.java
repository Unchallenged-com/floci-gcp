package io.floci.gcp.services.compute;

import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.core.common.JacksonConfig;
import io.floci.gcp.services.iam.IamRoleCatalog;
import io.floci.gcp.services.iam.authorization.IamAuthorizationRegistry;
import io.floci.gcp.services.iam.authorization.IamOperation;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ComputeIamAuthorizationAdapterServiceTest {
    private static final String PROJECT = "projects/p";
    private static final String INSTANCE = PROJECT + "/zones/us-central1-a/instances/vm";

    private final ComputeIamAuthorizationAdapter adapter = new ComputeIamAuthorizationAdapter();
    private final ObjectMapper mapper = JacksonConfig.jsonMapper();

    private List<String> checks(String handler, String path, String body) throws Exception {
        JsonNode json = mapper.readTree(body == null ? "{}" : body);
        IamOperation operation = adapter.restOperation(handler, Map.of("project", "p", "path", path), json);
        return adapter.checks(operation).stream()
                .map(check -> check.permission() + " " + check.resource().name() + " " + check.resource().policyResource())
                .toList();
    }

    @Test
    void eachMethodChecksItsCollectionsPermissionOnTheResourceItNames() throws Exception {
        assertEquals(List.of("compute.instances.get " + INSTANCE + " " + INSTANCE),
                checks("get", "zones/us-central1-a/instances/vm", null));
        assertEquals(List.of("compute.instances.list " + PROJECT + " " + PROJECT),
                checks("get", "zones/us-central1-a/instances", null));
        assertEquals(List.of("compute.instances.list " + PROJECT + " " + PROJECT),
                checks("get", "aggregated/instances", null));
        assertEquals(List.of("compute.instances.stop " + INSTANCE + " " + INSTANCE),
                checks("post", "zones/us-central1-a/instances/vm/stop", null));
        assertEquals(List.of("compute.instances.delete " + INSTANCE + " " + INSTANCE),
                checks("delete", "zones/us-central1-a/instances/vm", null));
        assertEquals(List.of("compute.instances.getSerialPortOutput " + INSTANCE + " " + INSTANCE),
                checks("get", "zones/us-central1-a/instances/vm/serialPort", null));
        assertEquals(List.of("compute.instances.setIamPolicy " + INSTANCE + " " + INSTANCE),
                checks("post", "zones/us-central1-a/instances/vm/setIamPolicy", null));
        assertEquals(List.of(), checks("post", "zones/us-central1-a/instances/vm/testIamPermissions", null));
        assertEquals(List.of("compute.firewalls.update " + PROJECT + "/global/firewalls/fw " + PROJECT),
                checks("patch", "global/firewalls/fw", null));
        assertEquals(List.of("compute.globalAddresses.get " + PROJECT + "/global/addresses/a " + PROJECT),
                checks("get", "global/addresses/a", null));
        assertEquals(List.of("compute.regionHealthChecks.create " + PROJECT + "/regions/us-central1/healthChecks/hc "
                + PROJECT), checks("post", "regions/us-central1/healthChecks", "{\"name\":\"hc\"}"));
        assertEquals(List.of("compute.zoneOperations.get " + PROJECT + "/zones/us-central1-a/operations/op "
                + PROJECT), checks("post", "zones/us-central1-a/operations/op/wait", null));
        assertEquals(List.of("compute.machineTypes.list " + PROJECT + " " + PROJECT),
                checks("get", "zones/us-central1-a/machineTypes", null));
        assertEquals(List.of("compute.zones.get " + PROJECT + "/zones/us-central1-a " + PROJECT),
                checks("get", "zones/us-central1-a", null));
        assertEquals(List.of("compute.projects.get " + PROJECT + " " + PROJECT),
                adapter.checks(adapter.restOperation("project", Map.of("project", "p"), mapper.createObjectNode()))
                        .stream().map(c -> c.permission() + " " + c.resource().name() + " " + c.resource().policyResource())
                        .toList());
        assertEquals(List.of("compute.images.getFromFamily " + PROJECT + " " + PROJECT),
                checks("get", "global/images/family/debian-12", null));
    }

    @Test
    void insertNamesTheResourceItCreatesAndChecksWhatItsFieldsNeed() throws Exception {
        String body = "{\"name\":\"vm\",\"disks\":[{\"boot\":true,\"initializeParams\":{\"sourceImage\":"
                + "\"projects/debian-cloud/global/images/family/debian-12\"}},{\"source\":\"zones/us-central1-a/disks/d\","
                + "\"mode\":\"READ_ONLY\"}],\"networkInterfaces\":[{\"subnetwork\":\"regions/us-central1/subnetworks/s\","
                + "\"accessConfigs\":[{}]}],\"metadata\":{\"items\":[{\"key\":\"k\",\"value\":\"v\"}]},"
                + "\"serviceAccounts\":[{\"email\":\"sa@p.iam.gserviceaccount.com\"}]}";
        String subnet = PROJECT + "/regions/us-central1/subnetworks/s";
        assertEquals(List.of(
                        "compute.instances.create " + INSTANCE + " " + PROJECT,
                        "compute.disks.create " + PROJECT + " " + PROJECT,
                        "compute.disks.useReadOnly " + PROJECT + "/zones/us-central1-a/disks/d "
                                + PROJECT + "/zones/us-central1-a/disks/d",
                        "compute.subnetworks.use " + subnet + " " + subnet,
                        "compute.subnetworks.useExternalIp " + subnet + " " + subnet,
                        "compute.instances.setMetadata " + PROJECT + " " + PROJECT,
                        "compute.instances.setServiceAccount " + INSTANCE + " " + INSTANCE),
                checks("post", "zones/us-central1-a/instances", body));
        assertEquals(List.of("compute.instances.create " + INSTANCE + " " + PROJECT),
                checks("post", "zones/us-central1-a/instances", "{\"name\":\"vm\"}"));
    }

    @Test
    void theDenialNamesThePermissionAndTheResourceAsComputeDoes() {
        IamPermissionCheck check = adapter.checks(new IamOperation("instances.insert", INSTANCE)).getFirst();
        GcpException denied = adapter.permissionDenied(check);
        assertEquals(403, denied.getHttpStatus());
        assertEquals("Required 'compute.instances.create' permission for '" + INSTANCE + "'", denied.getMessage());
    }

    @Test
    void onlyResourcesWithTheirOwnPoliciesAreRegisteredForTheSharedPolicyMethods() {
        assertTrue(adapter.resource(INSTANCE).isPresent());
        assertTrue(adapter.resource(PROJECT + "/global/images/i").isPresent());
        assertTrue(adapter.resource(PROJECT + "/regions/us-central1/subnetworks/s").isPresent());
        assertFalse(adapter.resource(PROJECT + "/global/networks/n").isPresent());
        assertFalse(adapter.resource(PROJECT + "/global/firewalls/f").isPresent());
        assertEquals("compute.disks.getIamPolicy", adapter.checks(new IamOperation("GetIamPolicy",
                PROJECT + "/zones/us-central1-a/disks/d")).getFirst().permission());
        assertThrows(GcpException.class, () -> adapter.checks(new IamOperation("GetIamPolicy",
                PROJECT + "/global/networks/n")));
    }

    @Test
    void unknownMethodsFailClosed() {
        assertThrows(GcpException.class, () -> checks("post", "zones/us-central1-a/instances/vm/suspend", null));
        assertThrows(GcpException.class, () -> checks("patch", "global/snapshots/s", null));
        assertThrows(GcpException.class, () -> checks("post", "global/networks/n/setLabels", null));
        assertThrows(GcpException.class, () -> checks("get", "elsewhere/instances", null));
        assertThrows(GcpException.class, () -> adapter.grpcOperation("Get", mapper.createObjectNode()));
    }

    @Test
    void predefinedAndBasicRolesFollowTheRoleMetadata() {
        IamRoleCatalog catalog = new IamRoleCatalog(new IamAuthorizationRegistry(List.of(adapter)));
        assertTrue(catalog.grants("roles/compute.instanceAdmin.v1", "compute.instances.stop"));
        assertTrue(catalog.grants("roles/compute.viewer", "compute.instances.get"));
        assertFalse(catalog.grants("roles/compute.viewer", "compute.instances.stop"));
        assertTrue(catalog.grants("roles/compute.viewer", "compute.instances.getSerialPortOutput"));
        assertTrue(catalog.grants("roles/compute.networkAdmin", "compute.firewalls.get"));
        assertFalse(catalog.grants("roles/compute.networkAdmin", "compute.firewalls.create"));
        assertTrue(catalog.grants("roles/compute.securityAdmin", "compute.firewalls.create"));
        assertTrue(catalog.grants("roles/editor", "compute.instances.create"));
        assertFalse(catalog.grants("roles/editor", "compute.instances.setIamPolicy"));
        assertTrue(catalog.grants("roles/owner", "compute.instances.setIamPolicy"));
        assertFalse(catalog.grants("roles/viewer", "compute.instances.create"));
    }
}
