package io.floci.gcp.services.compute;

import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.core.common.JsonNodes;
import io.floci.gcp.core.common.ProjectNumbers;
import io.floci.gcp.services.iam.IamPrincipal;
import io.floci.gcp.services.iam.IamResource;
import io.floci.gcp.services.iam.authorization.IamAuthorizationAdapter;
import io.floci.gcp.services.iam.authorization.IamOperation;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import jakarta.enterprise.context.ApplicationScoped;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Compute Engine v1 REST methods, and the policies of instances, disks, images, snapshots, subnetworks and resource
 * policies over their REST methods and the shared IAM policy gRPC mixin.
 *
 * <p>Each method checks {@code compute.{collection}.{verb}}, the permission its REST reference names
 * (https://docs.cloud.google.com/compute/docs/reference/rest/v1): {@code create} for insert, {@code list} for list
 * and aggregatedList, {@code get} for operation waits and {@code listNetworkEndpoints}, the action's own name for the
 * other custom methods; global and regional variants check the permissions of their own collection, such as
 * {@code compute.globalAddresses.*} or {@code compute.regionHealthChecks.*}. List and insert check the project;
 * insert names the resource it would create, as Compute's denial does. instances.insert also checks what "Create a
 * VM instance" lists for the fields the request sets
 * (https://docs.cloud.google.com/compute/docs/instances/create-start-instance#required-permissions). Resources
 * without a policy of their own are checked against their project's.
 */
@ApplicationScoped
public class ComputeIamAuthorizationAdapter implements IamAuthorizationAdapter {
    private static final String SERVICE = "compute.googleapis.com";
    private static final String IAM_SERVICE = "iam.googleapis.com";
    private static final String DEFAULT_ACCOUNT = "-compute@developer.gserviceaccount.com";
    private static final String ACCOUNT_DOMAIN = ".iam.gserviceaccount.com";
    private static final String SEGMENT = "[^/:]+";
    private static final Set<String> POLICY_COLLECTIONS =
            Set.of("instances", "disks", "images", "snapshots", "subnetworks", "resourcePolicies");
    private static final Pattern POLICY_RESOURCE = Pattern.compile("projects/(" + SEGMENT + ")/(?:(?:zones|regions)/"
            + SEGMENT + "|global)/(" + String.join("|", POLICY_COLLECTIONS) + ")/(" + SEGMENT + ")");
    private static final Set<String> POLICY_METHODS = Set.of("GetIamPolicy", "SetIamPolicy", "TestIamPermissions");
    private static final Set<String> CATALOG = Set.of("zones", "regions", "machineTypes", "diskTypes",
            "acceleratorTypes");
    /** The custom methods each collection serves, by the collection of their permissions. */
    private static final Map<String, Set<String>> ACTIONS = Map.of(
            "instances", Set.of("start", "stop", "reset", "setMachineType", "addResourcePolicies",
                    "removeResourcePolicies", "setMetadata", "setTags", "attachDisk", "detachDisk",
                    "setDiskAutoDelete", "addAccessConfig", "deleteAccessConfig"),
            "disks", Set.of("resize", "addResourcePolicies", "removeResourcePolicies"),
            "forwardingRules", Set.of("setTarget"),
            "globalForwardingRules", Set.of("setTarget"),
            "targetHttpProxies", Set.of("setUrlMap"),
            "regionTargetHttpProxies", Set.of("setUrlMap"),
            "networkEndpointGroups", Set.of("attachNetworkEndpoints", "detachNetworkEndpoints"),
            "regionNetworkEndpointGroups", Set.of("attachNetworkEndpoints", "detachNetworkEndpoints"),
            "globalNetworkEndpointGroups", Set.of("attachNetworkEndpoints", "detachNetworkEndpoints"));
    /** Collections with a setLabels method. */
    private static final Set<String> LABELLED = Set.of("instances", "disks", "images", "snapshots", "addresses",
            "globalAddresses", "forwardingRules", "globalForwardingRules");
    /** Collections without an update (PATCH or PUT) method. */
    private static final Set<String> NOT_UPDATED = Set.of("addresses", "globalAddresses", "snapshots",
            "networkEndpointGroups", "regionNetworkEndpointGroups", "globalNetworkEndpointGroups",
            "regionTargetHttpProxies");

    /**
     * Role metadata of the IAM roles API (roles.get), restricted to the permissions these methods check:
     * {@code collection: verb verb...} lines of {@code compute.{collection}.{verb}}.
     */
    private static final Map<String, Set<String>> ROLES = Map.ofEntries(
            Map.entry("roles/compute.admin", slices(
                    "acceleratorTypes: get list",
                    "addresses: create delete get list setLabels",
                    "backendServices: create delete get list update",
                    "diskTypes: get list",
                    "disks: addResourcePolicies create delete get getIamPolicy list removeResourcePolicies resize setIamPolicy setLabels update use useReadOnly",
                    "firewalls: create delete get list update",
                    "forwardingRules: create delete get list setLabels setTarget update",
                    "globalAddresses: create delete get list setLabels",
                    "globalForwardingRules: create delete get list setLabels setTarget update",
                    "globalNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "globalOperations: delete get list",
                    "healthChecks: create delete get list update",
                    "images: create delete get getFromFamily getIamPolicy list setIamPolicy setLabels update useReadOnly",
                    "instances: addAccessConfig addResourcePolicies attachDisk create delete deleteAccessConfig detachDisk get getIamPolicy getSerialPortOutput list removeResourcePolicies reset setDiskAutoDelete setIamPolicy setLabels setMachineType setMetadata setServiceAccount setTags start stop update",
                    "machineTypes: get list",
                    "networkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "networks: create delete get list update use useExternalIp",
                    "projects: get setCommonInstanceMetadata",
                    "regionBackendServices: create delete get list update",
                    "regionHealthChecks: create delete get list update",
                    "regionNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "regionOperations: delete get list",
                    "regionTargetHttpProxies: create delete get list setUrlMap",
                    "regionUrlMaps: create delete get list update",
                    "regions: get list",
                    "resourcePolicies: create delete get getIamPolicy list setIamPolicy update",
                    "snapshots: create delete get getIamPolicy list setIamPolicy setLabels useReadOnly",
                    "subnetworks: create delete get getIamPolicy list setIamPolicy update use useExternalIp",
                    "targetHttpProxies: create delete get list setUrlMap update",
                    "urlMaps: create delete get list update",
                    "zoneOperations: delete get list",
                    "zones: get list")),
            Map.entry("roles/compute.instanceAdmin.v1", slices(
                    "acceleratorTypes: get list",
                    "addresses: get list",
                    "backendServices: get list",
                    "diskTypes: get list",
                    "disks: addResourcePolicies create delete get getIamPolicy list removeResourcePolicies resize setIamPolicy setLabels update use useReadOnly",
                    "firewalls: get list",
                    "forwardingRules: get list",
                    "globalAddresses: get list",
                    "globalForwardingRules: get list",
                    "globalNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "globalOperations: get list",
                    "healthChecks: get list",
                    "images: create delete get getFromFamily getIamPolicy list setIamPolicy setLabels update useReadOnly",
                    "instances: addAccessConfig addResourcePolicies attachDisk create delete deleteAccessConfig detachDisk get getIamPolicy getSerialPortOutput list removeResourcePolicies reset setDiskAutoDelete setIamPolicy setLabels setMachineType setMetadata setServiceAccount setTags start stop update",
                    "machineTypes: get list",
                    "networkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "networks: get list use useExternalIp",
                    "projects: get setCommonInstanceMetadata",
                    "regionBackendServices: get list",
                    "regionHealthChecks: get list",
                    "regionNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "regionOperations: get list",
                    "regionTargetHttpProxies: get list",
                    "regionUrlMaps: get list",
                    "regions: get list",
                    "resourcePolicies: create delete get getIamPolicy list setIamPolicy update",
                    "snapshots: create delete get getIamPolicy list setIamPolicy setLabels useReadOnly",
                    "subnetworks: get list use useExternalIp",
                    "targetHttpProxies: get list",
                    "urlMaps: get list",
                    "zoneOperations: get list",
                    "zones: get list")),
            Map.entry("roles/compute.instanceAdmin", slices(
                    "acceleratorTypes: get list",
                    "addresses: get list",
                    "diskTypes: get list",
                    "disks: create delete get list resize setLabels update use useReadOnly",
                    "globalAddresses: get list",
                    "globalNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "globalOperations: get list",
                    "images: get getFromFamily list useReadOnly",
                    "instances: addAccessConfig addResourcePolicies attachDisk create delete deleteAccessConfig detachDisk get getIamPolicy getSerialPortOutput list removeResourcePolicies reset setDiskAutoDelete setIamPolicy setLabels setMachineType setMetadata setServiceAccount setTags start stop update",
                    "machineTypes: get list",
                    "networkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "networks: get list use useExternalIp",
                    "projects: get",
                    "regionNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "regionOperations: get list",
                    "regions: get list",
                    "resourcePolicies: list",
                    "subnetworks: get list use useExternalIp",
                    "zoneOperations: get list",
                    "zones: get list")),
            Map.entry("roles/compute.viewer", slices(
                    "acceleratorTypes: get list",
                    "addresses: get list",
                    "backendServices: get list",
                    "diskTypes: get list",
                    "disks: get getIamPolicy list",
                    "firewalls: get list",
                    "forwardingRules: get list",
                    "globalAddresses: get list",
                    "globalForwardingRules: get list",
                    "globalNetworkEndpointGroups: get list",
                    "globalOperations: get list",
                    "healthChecks: get list",
                    "images: get getFromFamily getIamPolicy list",
                    "instances: get getIamPolicy getSerialPortOutput list",
                    "machineTypes: get list",
                    "networkEndpointGroups: get list",
                    "networks: get list",
                    "projects: get",
                    "regionBackendServices: get list",
                    "regionHealthChecks: get list",
                    "regionNetworkEndpointGroups: get list",
                    "regionOperations: get list",
                    "regionTargetHttpProxies: get list",
                    "regionUrlMaps: get list",
                    "regions: get list",
                    "resourcePolicies: get getIamPolicy list",
                    "snapshots: get getIamPolicy list",
                    "subnetworks: get getIamPolicy list",
                    "targetHttpProxies: get list",
                    "urlMaps: get list",
                    "zoneOperations: get list",
                    "zones: get list")),
            Map.entry("roles/compute.networkAdmin", slices(
                    "acceleratorTypes: get list",
                    "addresses: create delete get list setLabels",
                    "backendServices: create delete get list update",
                    "firewalls: get list",
                    "forwardingRules: create delete get list setLabels setTarget update",
                    "globalAddresses: create delete get list setLabels",
                    "globalForwardingRules: create delete get list setLabels setTarget update",
                    "globalNetworkEndpointGroups: get list",
                    "globalOperations: get list",
                    "healthChecks: create delete get list update",
                    "instances: get getSerialPortOutput list",
                    "machineTypes: get list",
                    "networkEndpointGroups: get list",
                    "networks: create delete get list update use useExternalIp",
                    "projects: get",
                    "regionBackendServices: create delete get list update",
                    "regionHealthChecks: create delete get list update",
                    "regionNetworkEndpointGroups: get list",
                    "regionOperations: get list",
                    "regionTargetHttpProxies: create delete get list setUrlMap",
                    "regionUrlMaps: create delete get list update",
                    "regions: get list",
                    "subnetworks: create delete get getIamPolicy list setIamPolicy update use useExternalIp",
                    "targetHttpProxies: create delete get list setUrlMap update",
                    "urlMaps: create delete get list update",
                    "zoneOperations: get list",
                    "zones: get list")),
            Map.entry("roles/compute.networkUser", slices(
                    "addresses: get list",
                    "firewalls: get list",
                    "networks: get list use useExternalIp",
                    "projects: get",
                    "regions: get list",
                    "subnetworks: get list use useExternalIp",
                    "zones: get list")),
            Map.entry("roles/compute.networkViewer", slices(
                    "acceleratorTypes: get list",
                    "addresses: get list",
                    "backendServices: get list",
                    "firewalls: get list",
                    "forwardingRules: get list",
                    "globalAddresses: get list",
                    "globalForwardingRules: get list",
                    "healthChecks: get list",
                    "instances: get getSerialPortOutput list",
                    "machineTypes: get list",
                    "networks: get list",
                    "projects: get",
                    "regionBackendServices: get list",
                    "regionHealthChecks: get list",
                    "regionTargetHttpProxies: get list",
                    "regionUrlMaps: get list",
                    "regions: get list",
                    "subnetworks: get list",
                    "targetHttpProxies: get list",
                    "urlMaps: get list",
                    "zones: get list")),
            Map.entry("roles/compute.securityAdmin", slices(
                    "backendServices: list",
                    "firewalls: create delete get list update",
                    "globalOperations: get list",
                    "instances: list",
                    "networks: get list",
                    "projects: get",
                    "regionBackendServices: list",
                    "regionOperations: get list",
                    "regions: get list",
                    "subnetworks: get list",
                    "zoneOperations: get list",
                    "zones: get list")),
            Map.entry("roles/compute.storageAdmin", slices(
                    "diskTypes: get list",
                    "disks: addResourcePolicies create delete get getIamPolicy list removeResourcePolicies resize setIamPolicy setLabels update use useReadOnly",
                    "globalOperations: get list",
                    "images: create delete get getFromFamily getIamPolicy list setIamPolicy setLabels update useReadOnly",
                    "projects: get",
                    "regionOperations: get list",
                    "regions: get list",
                    "resourcePolicies: create delete get getIamPolicy list setIamPolicy update",
                    "snapshots: create delete get getIamPolicy list setIamPolicy setLabels useReadOnly",
                    "zoneOperations: get list",
                    "zones: get list")),
            Map.entry("roles/compute.loadBalancerAdmin", slices(
                    "addresses: create delete get list setLabels",
                    "backendServices: create delete get list update",
                    "forwardingRules: create delete get list setLabels setTarget update",
                    "globalAddresses: create delete get list setLabels",
                    "globalForwardingRules: create delete get list setLabels setTarget update",
                    "globalNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "globalOperations: get list",
                    "healthChecks: create delete get list update",
                    "instances: get list",
                    "networkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "networks: get list use",
                    "projects: get",
                    "regionBackendServices: create delete get list update",
                    "regionHealthChecks: create delete get list update",
                    "regionNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "regionOperations: get list",
                    "regionTargetHttpProxies: create delete get list setUrlMap",
                    "regionUrlMaps: create delete get list update",
                    "subnetworks: get list use",
                    "targetHttpProxies: create delete get list setUrlMap update",
                    "urlMaps: create delete get list update",
                    "zoneOperations: get list")),
            Map.entry("roles/compute.imageUser", slices(
                    "images: get getFromFamily list useReadOnly")));
    private static final Map<String, Set<String>> BASIC_ROLES = Map.ofEntries(
            Map.entry("roles/owner", slices(
                    "acceleratorTypes: get list",
                    "addresses: create delete get list setLabels",
                    "backendServices: create delete get list update",
                    "diskTypes: get list",
                    "disks: addResourcePolicies create delete get getIamPolicy list removeResourcePolicies resize setIamPolicy setLabels update use useReadOnly",
                    "firewalls: create delete get list update",
                    "forwardingRules: create delete get list setLabels setTarget update",
                    "globalAddresses: create delete get list setLabels",
                    "globalForwardingRules: create delete get list setLabels setTarget update",
                    "globalNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "globalOperations: delete get list",
                    "healthChecks: create delete get list update",
                    "images: create delete get getFromFamily getIamPolicy list setIamPolicy setLabels update useReadOnly",
                    "instances: addAccessConfig addResourcePolicies attachDisk create delete deleteAccessConfig detachDisk get getIamPolicy getSerialPortOutput list removeResourcePolicies reset setDiskAutoDelete setIamPolicy setLabels setMachineType setMetadata setServiceAccount setTags start stop update",
                    "machineTypes: get list",
                    "networkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "networks: create delete get list update use useExternalIp",
                    "projects: get setCommonInstanceMetadata",
                    "regionBackendServices: create delete get list update",
                    "regionHealthChecks: create delete get list update",
                    "regionNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "regionOperations: delete get list",
                    "regionTargetHttpProxies: create delete get list setUrlMap",
                    "regionUrlMaps: create delete get list update",
                    "regions: get list",
                    "resourcePolicies: create delete get getIamPolicy list setIamPolicy update",
                    "snapshots: create delete get getIamPolicy list setIamPolicy setLabels useReadOnly",
                    "subnetworks: create delete get getIamPolicy list setIamPolicy update use useExternalIp",
                    "targetHttpProxies: create delete get list setUrlMap update",
                    "urlMaps: create delete get list update",
                    "zoneOperations: delete get list",
                    "zones: get list")),
            Map.entry("roles/editor", slices(
                    "acceleratorTypes: get list",
                    "addresses: create delete get list setLabels",
                    "backendServices: create delete get list update",
                    "diskTypes: get list",
                    "disks: addResourcePolicies create delete get getIamPolicy list removeResourcePolicies resize setLabels update use useReadOnly",
                    "firewalls: create delete get list update",
                    "forwardingRules: create delete get list setLabels setTarget update",
                    "globalAddresses: create delete get list setLabels",
                    "globalForwardingRules: create delete get list setLabels setTarget update",
                    "globalNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "globalOperations: delete get list",
                    "healthChecks: create delete get list update",
                    "images: create delete get getFromFamily getIamPolicy list setLabels update useReadOnly",
                    "instances: addAccessConfig addResourcePolicies attachDisk create delete deleteAccessConfig detachDisk get getIamPolicy getSerialPortOutput list removeResourcePolicies reset setDiskAutoDelete setLabels setMachineType setMetadata setServiceAccount setTags start stop update",
                    "machineTypes: get list",
                    "networkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "networks: create delete get list update use useExternalIp",
                    "projects: get setCommonInstanceMetadata",
                    "regionBackendServices: create delete get list update",
                    "regionHealthChecks: create delete get list update",
                    "regionNetworkEndpointGroups: attachNetworkEndpoints create delete detachNetworkEndpoints get list",
                    "regionOperations: delete get list",
                    "regionTargetHttpProxies: create delete get list setUrlMap",
                    "regionUrlMaps: create delete get list update",
                    "regions: get list",
                    "resourcePolicies: create delete get getIamPolicy list update",
                    "snapshots: create delete get getIamPolicy list setLabels useReadOnly",
                    "subnetworks: create delete get getIamPolicy list update use useExternalIp",
                    "targetHttpProxies: create delete get list setUrlMap update",
                    "urlMaps: create delete get list update",
                    "zoneOperations: delete get list",
                    "zones: get list")),
            Map.entry("roles/viewer", slices(
                    "acceleratorTypes: get list",
                    "addresses: get list",
                    "backendServices: get list",
                    "diskTypes: get list",
                    "disks: get getIamPolicy list useReadOnly",
                    "firewalls: get list",
                    "forwardingRules: get list",
                    "globalAddresses: get list",
                    "globalForwardingRules: get list",
                    "globalNetworkEndpointGroups: get list",
                    "globalOperations: get list",
                    "healthChecks: get list",
                    "images: get getFromFamily getIamPolicy list useReadOnly",
                    "instances: get getIamPolicy getSerialPortOutput list",
                    "machineTypes: get list",
                    "networkEndpointGroups: get list",
                    "networks: get list",
                    "projects: get",
                    "regionBackendServices: get list",
                    "regionHealthChecks: get list",
                    "regionNetworkEndpointGroups: get list",
                    "regionOperations: get list",
                    "regionTargetHttpProxies: get list",
                    "regionUrlMaps: get list",
                    "regions: get list",
                    "resourcePolicies: get getIamPolicy list",
                    "snapshots: get getIamPolicy list",
                    "subnetworks: get getIamPolicy list",
                    "targetHttpProxies: get list",
                    "urlMaps: get list",
                    "zoneOperations: get list",
                    "zones: get list")));

    @Override
    public String serviceName() {
        return "compute";
    }

    @Override
    public Set<Class<?>> restControllers() {
        return Set.of(ComputeController.class);
    }

    @Override
    public Set<String> grpcServices() {
        return Set.of();
    }

    @Override
    public IamOperation restOperation(String method, Map<String, String> path, JsonNode body) {
        String project = "projects/" + path.get("project");
        if (method.equals("project")) {
            return new IamOperation("projects.get", project);
        }
        if (method.equals("setCommonInstanceMetadata")) {
            return new IamOperation("projects.setCommonInstanceMetadata", project);
        }
        String verb = switch (method) {
            case "get" -> "GET";
            case "post" -> "POST";
            case "patch", "put" -> "UPDATE";
            case "delete" -> "DELETE";
            default -> throw unsupported("REST handler " + method);
        };
        String[] parts = path.getOrDefault("path", "").split("/");
        int index;
        String scope;
        if ((parts[0].equals("regions") || parts[0].equals("zones")) && parts.length <= 2) {
            index = 0;
            scope = "";
        } else if (parts[0].equals("global") || parts[0].equals("aggregated")) {
            index = 1;
            scope = parts[0];
        } else if (parts.length >= 3 && (parts[0].equals("zones") || parts[0].equals("regions"))) {
            index = 2;
            scope = parts[0] + "/" + parts[1];
        } else {
            throw unsupported("resource path " + path.get("path"));
        }
        if (parts.length <= index || parts.length > index + 3) {
            throw unsupported("resource path " + path.get("path"));
        }
        String collection = parts[index];
        String name = parts.length > index + 1 ? parts[index + 1] : null;
        String action = parts.length > index + 2 ? parts[index + 2] : null;
        String scopePath = scope.isEmpty() || scope.equals("aggregated") ? project : project + "/" + scope;
        String permissions = permissionCollection(scope, collection);
        if (ComputePublicImages.isPublicProject(path.get("project")) && verb.equals("GET")) {
            // Public images are readable by every authenticated user (allAuthenticatedUsers on the image projects).
            return new IamOperation("publicImages.read", project);
        }
        if (collection.equals("images") && "family".equals(name) && action != null && verb.equals("GET")) {
            return new IamOperation("images.getFromFamily", project);
        }
        String target = name == null ? scopePath : scopePath + "/" + collection + "/" + name;
        if (verb.equals("GET")) {
            if (name == null) {
                return new IamOperation(permissions + ".list", project);
            }
            if (action == null) {
                return new IamOperation(permissions + ".get", target);
            }
            return switch (action) {
                case "getIamPolicy" -> new IamOperation("GetIamPolicy", target);
                case "serialPort" -> new IamOperation(permissions + ".getSerialPortOutput", target);
                default -> throw unsupported("read action " + action);
            };
        }
        if (name == null) {
            if (!verb.equals("POST") || CATALOG.contains(collection) || permissions.endsWith("Operations")) {
                throw unsupported("method " + method + " " + path.get("path"));
            }
            String created = scopePath + "/" + collection + "/" + JsonNodes.text(body.path("name"), "");
            return new IamOperation(permissions + ".insert", created,
                    permissions.equals("instances") ? String.join("\n", insertChecks(project, created, body)) : "");
        }
        if (permissions.endsWith("Operations")) {
            if (verb.equals("POST") && "wait".equals(action)) {
                return new IamOperation(permissions + ".get", target);
            }
            if (verb.equals("DELETE") && action == null) {
                return new IamOperation(permissions + ".delete", target);
            }
            throw unsupported("operations method " + method);
        }
        if (verb.equals("DELETE") && action == null) {
            return new IamOperation(permissions + ".delete", target);
        }
        if (verb.equals("UPDATE") && action == null) {
            return new IamOperation(permissions + ".update", target);
        }
        if (verb.equals("POST") && action != null) {
            return switch (action) {
                case "setIamPolicy" -> new IamOperation("SetIamPolicy", target);
                case "testIamPermissions" -> new IamOperation("TestIamPermissions", target);
                case "setLabels" -> new IamOperation(permissions + ".setLabels", target);
                case "listNetworkEndpoints" -> new IamOperation(permissions + ".get", target);
                default -> new IamOperation(permissions + "." + action, target);
            };
        }
        throw unsupported("method " + method + " " + path.get("path"));
    }

    @Override
    public IamOperation grpcOperation(String method, JsonNode request) {
        throw unsupported("gRPC operation " + method);
    }

    @Override
    public List<IamPermissionCheck> checks(IamOperation operation) {
        if (operation.name().equals("publicImages.read")) {
            return List.of();
        }
        if (POLICY_METHODS.contains(operation.name())) {
            Matcher policy = POLICY_RESOURCE.matcher(operation.resource());
            if (!policy.matches()) {
                throw unsupported("policy resource " + operation.resource());
            }
            if (operation.name().equals("TestIamPermissions")) {
                return List.of();
            }
            String verb = operation.name().equals("GetIamPolicy") ? "getIamPolicy" : "setIamPolicy";
            return List.of(check("compute." + policy.group(2) + "." + verb, operation.resource()));
        }
        int dot = operation.name().indexOf('.');
        if (dot < 0) {
            throw unsupported("operation " + operation.name());
        }
        String collection = operation.name().substring(0, dot);
        String method = operation.name().substring(dot + 1);
        String verb = switch (method) {
            case "insert" -> "create";
            case "get", "list", "delete", "getFromFamily", "getSerialPortOutput", "setCommonInstanceMetadata" ->
                    method;
            case "update" -> {
                if (NOT_UPDATED.contains(collection) || CATALOG.contains(collection)) {
                    throw unsupported("operation " + operation.name());
                }
                yield method;
            }
            case "setLabels" -> {
                if (!LABELLED.contains(collection)) {
                    throw unsupported("operation " + operation.name());
                }
                yield method;
            }
            default -> {
                if (!ACTIONS.getOrDefault(collection, Set.of()).contains(method)) {
                    throw unsupported("operation " + operation.name());
                }
                yield method;
            }
        };
        String permission = "compute." + collection + "." + verb;
        if (!ROLES.get("roles/compute.admin").contains(permission)) {
            throw unsupported("operation " + operation.name());
        }
        List<IamPermissionCheck> checks = new ArrayList<>();
        checks.add(method.equals("insert") || method.equals("list")
                ? new IamPermissionCheck(permission, projectChild(operation.resource(), resourceType(collection)))
                : check(permission, operation.resource()));
        for (String related : operation.relatedResource().split("\n")) {
            if (!related.isEmpty()) {
                String[] parts = related.split(" ", 2);
                checks.add(check(parts[0], parts[1]));
            }
        }
        return checks;
    }

    @Override
    public Optional<IamResource> resource(String name) {
        Matcher match = name == null ? null : POLICY_RESOURCE.matcher(name);
        if (match == null || !match.matches()) {
            return Optional.empty();
        }
        return Optional.of(IamResource.projectChild(SERVICE, resourceType(match.group(2)), name, name));
    }

    /** "Required '{permission}' permission for '{resource}'", as Compute Engine answers a denied call. */
    @Override
    public GcpException permissionDenied(IamPermissionCheck check) {
        return GcpException.permissionDenied("Required '" + check.permission() + "' permission for '"
                + check.resource().name() + "'");
    }

    @Override
    public Map<String, Set<String>> roles() {
        return ROLES;
    }

    @Override
    public Map<String, Set<String>> basicRoles() {
        return BASIC_ROLES;
    }

    /**
     * The permissions instances.insert checks besides {@code compute.instances.create}, for the fields the request
     * sets, as {@code permission resource} lines.
     */
    private static List<String> insertChecks(String project, String instance, JsonNode body) {
        Set<String> checks = new LinkedHashSet<>();
        for (JsonNode disk : body.path("disks")) {
            JsonNode initialize = disk.path("initializeParams");
            if (initialize.isObject()) {
                checks.add("compute.disks.create " + project);
                String image = JsonNodes.text(initialize.path("sourceImage"), "");
                if (!image.isEmpty() && !ComputePublicImages.isPublicReference(image)) {
                    checks.add("compute.images.useReadOnly " + resourceName(project, image));
                }
                String snapshot = JsonNodes.text(initialize.path("sourceSnapshot"), "");
                if (!snapshot.isEmpty()) {
                    checks.add("compute.snapshots.useReadOnly " + resourceName(project, snapshot));
                }
            }
            String source = JsonNodes.text(disk.path("source"), "");
            if (!source.isEmpty()) {
                boolean readOnly = JsonNodes.text(disk.path("mode"), "READ_WRITE").equals("READ_ONLY");
                checks.add((readOnly ? "compute.disks.useReadOnly " : "compute.disks.use ")
                        + resourceName(project, source));
            }
        }
        for (JsonNode nic : body.path("networkInterfaces")) {
            boolean external = !nic.path("accessConfigs").isEmpty();
            String subnetwork = JsonNodes.text(nic.path("subnetwork"), "");
            if (!subnetwork.isEmpty()) {
                checks.add("compute.subnetworks.use " + resourceName(project, subnetwork));
                if (external) {
                    checks.add("compute.subnetworks.useExternalIp " + resourceName(project, subnetwork));
                }
            } else {
                checks.add("compute.networks.use " + project);
                if (external) {
                    checks.add("compute.networks.useExternalIp " + project);
                }
            }
        }
        if (!body.path("metadata").path("items").isEmpty()) {
            checks.add("compute.instances.setMetadata " + project);
        }
        if (!body.path("tags").path("items").isEmpty()) {
            checks.add("compute.instances.setTags " + instance);
        }
        if (!body.path("labels").isEmpty()) {
            checks.add("compute.instances.setLabels " + instance);
        }
        if (!body.path("serviceAccounts").isEmpty()) {
            checks.add("compute.instances.setServiceAccount " + instance);
        }
        return List.copyOf(checks);
    }

    /**
     * {@code iam.serviceAccounts.actAs} on a service account a VM of {@code project} runs as, checked against the
     * account's own policy, then its project's: what the {@code serviceAccounts[].email} field of instances.insert
     * requires (https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/insert). {@code default}
     * names the project's Compute Engine default service account. An account placed in no project, which is
     * neither that account nor one of {@code *.iam.gserviceaccount.com}, is checked against no policy.
     */
    IamPermissionCheck actAs(String project, String email) {
        String number = ProjectNumbers.of(project);
        String account = email.isEmpty() || email.equals("default") ? number + DEFAULT_ACCOUNT : email;
        String owner;
        if (account.endsWith(DEFAULT_ACCOUNT)) {
            String accountNumber = account.substring(0, account.length() - DEFAULT_ACCOUNT.length());
            owner = accountNumber.equals(number) ? project : accountNumber;
        } else if (account.endsWith(ACCOUNT_DOMAIN) && account.indexOf('@') > 0) {
            owner = account.substring(account.indexOf('@') + 1, account.length() - ACCOUNT_DOMAIN.length());
        } else {
            owner = "-";
        }
        String name = "projects/" + owner + "/serviceAccounts/" + account;
        return new IamPermissionCheck("iam.serviceAccounts.actAs",
                IamResource.projectChild(IAM_SERVICE, "ServiceAccount", name, name));
    }

    /**
     * The message of the {@code SERVICE_ACCOUNT_ACCESS_DENIED} error Compute Engine's operation reports when the
     * caller fails an {@link #actAs} check, with the account and the caller's email.
     */
    static String serviceAccountAccessDenied(IamPermissionCheck check, IamPrincipal caller) {
        String name = check.resource().name();
        String member = caller.member();
        String user = member.startsWith("serviceAccount:") || member.startsWith("user:")
                ? member.substring(member.indexOf(':') + 1) : member;
        return "The user does not have access to service account '" + name.substring(name.lastIndexOf('/') + 1)
                + "'.  User: '" + user + "'.  Ask a project owner to grant you the iam.serviceAccountUser role on"
                + " the service account";
    }

    /** A resource named by a URL, a {@code projects/...} name or a name relative to the project. */
    private static String resourceName(String project, String reference) {
        int api = reference.indexOf("/compute/v1/");
        String name = api >= 0 ? reference.substring(api + "/compute/v1/".length()) : reference;
        return name.startsWith("projects/") ? name : project + "/" + name;
    }

    /** The permission collection of a path collection in its scope. */
    private static String permissionCollection(String scope, String collection) {
        boolean global = scope.equals("global");
        boolean regional = scope.startsWith("regions/");
        return switch (collection) {
            case "operations" -> global ? "globalOperations" : regional ? "regionOperations" : "zoneOperations";
            case "addresses" -> global ? "globalAddresses" : collection;
            case "forwardingRules" -> global ? "globalForwardingRules" : collection;
            case "networkEndpointGroups" -> global ? "globalNetworkEndpointGroups"
                    : regional ? "regionNetworkEndpointGroups" : collection;
            case "healthChecks", "backendServices", "urlMaps", "targetHttpProxies" -> regional
                    ? "region" + Character.toUpperCase(collection.charAt(0)) + collection.substring(1) : collection;
            default -> collection;
        };
    }

    private IamPermissionCheck check(String permission, String name) {
        Matcher policy = POLICY_RESOURCE.matcher(name);
        if (policy.matches()) {
            return new IamPermissionCheck(permission, resource(name).orElseThrow());
        }
        if (!name.matches("projects/" + SEGMENT + "(/.*)?")) {
            throw unsupported("resource " + name);
        }
        String collection = permission.split("\\.")[1];
        return new IamPermissionCheck(permission, projectChild(name, resourceType(collection)));
    }

    /** A resource whose project's policy applies to it, named as the call named it. */
    private static IamResource projectChild(String name, String type) {
        String project = IamResource.projectName(name);
        return name.equals(project) ? IamResource.project(project)
                : IamResource.projectChild(SERVICE, type, name, project);
    }

    private static String resourceType(String collection) {
        String singular = collection.endsWith("ies") ? collection.substring(0, collection.length() - 3) + "y"
                : collection.endsWith("sses") ? collection.substring(0, collection.length() - 2)
                : collection.endsWith("s") ? collection.substring(0, collection.length() - 1) : collection;
        return Character.toUpperCase(singular.charAt(0)) + singular.substring(1);
    }

    /** The permissions of {@code collection: verb verb...} lines. */
    private static Set<String> slices(String... lines) {
        Set<String> permissions = new HashSet<>();
        for (String line : lines) {
            String[] parts = line.split(":\\s*", 2);
            for (String verb : parts[1].split(" ")) {
                permissions.add("compute." + parts[0] + "." + verb);
            }
        }
        return Set.copyOf(permissions);
    }
}
