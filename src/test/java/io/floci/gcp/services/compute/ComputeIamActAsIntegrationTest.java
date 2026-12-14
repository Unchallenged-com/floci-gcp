package io.floci.gcp.services.compute;

import io.floci.gcp.core.common.ProjectNumbers;
import io.floci.gcp.services.credentials.CredentialTokenService;
import io.floci.gcp.testing.IamEnforceProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * {@code iam.serviceAccounts.actAs} on the service account a VM runs as, in IAM enforce mode. Compute Engine accepts
 * the call and fails its operation with {@code SERVICE_ACCOUNT_ACCESS_DENIED}. Setup calls carry no credential, which
 * enforce mode does not evaluate.
 */
@QuarkusTest
@TestProfile(IamEnforceProfile.class)
class ComputeIamActAsIntegrationTest extends ComputeTestSupport {
    private static final String ZONE = "/zones/us-central1-a";
    private static final String REGION = "/regions/us-central1";
    private static final String INSTANCE_ADMIN = "roles/compute.instanceAdmin.v1";
    private static final String SERVICE_ACCOUNT_USER = "roles/iam.serviceAccountUser";

    @Inject
    CredentialTokenService tokens;

    @Test
    void creatingAVmThatRunsAsAServiceAccountNeedsActAsOnTheAccount() throws Exception {
        String project = project();
        String root = network(project);
        String runner = serviceAccount(project, "runner");
        String caller = "deployer@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);
        setProjectPolicy(project, Map.of(INSTANCE_ADMIN, caller));

        JsonPath refused = finished(as(token).contentType("application/json").body(vm("vm", runner))
                .post(root + ZONE + "/instances"));
        assertRefused(refused, runner, caller);
        given().get(root + ZONE + "/instances/vm").then().statusCode(404);
        given().get(root + ZONE + "/disks/vm").then().statusCode(404);

        given().contentType("application/json").body(Map.of("policy", Map.of("bindings", List.of(Map.of(
                        "role", SERVICE_ACCOUNT_USER, "members", List.of("serviceAccount:" + caller))))))
                .post("/v1/projects/" + project + "/serviceAccounts/" + runner + ":setIamPolicy")
                .then().statusCode(200);
        assertNull(finished(as(token).contentType("application/json").body(vm("vm", runner))
                .post(root + ZONE + "/instances")).get("error"));
        assertEquals(runner, given().get(root + ZONE + "/instances/vm").then().statusCode(200).extract()
                .jsonPath().getString("serviceAccounts[0].email"));
    }

    @Test
    void serviceAccountUserOnTheProjectCoversTheDefaultComputeServiceAccount() throws Exception {
        String project = project();
        String root = network(project);
        String defaultAccount = ProjectNumbers.of(project) + "-compute@developer.gserviceaccount.com";
        String caller = "deployer@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);
        setProjectPolicy(project, Map.of(INSTANCE_ADMIN, caller));

        assertNull(finished(as(token).contentType("application/json").body(vm("plain", null))
                .post(root + ZONE + "/instances")).get("error"));
        assertRefused(finished(as(token).contentType("application/json").body(vm("vm", defaultAccount))
                .post(root + ZONE + "/instances")), defaultAccount, caller);

        setProjectPolicy(project, Map.of(INSTANCE_ADMIN, caller, SERVICE_ACCOUNT_USER, caller));
        assertNull(finished(as(token).contentType("application/json").body(vm("vm", defaultAccount))
                .post(root + ZONE + "/instances")).get("error"));
    }

    @Test
    void changingAVmThatRunsAsAServiceAccountNeedsActAsOnTheAccount() throws Exception {
        String project = project();
        String root = network(project);
        String runner = serviceAccount(project, "runner");
        done(root, post(root + ZONE + "/instances", vm("vm", runner)));
        done(root, post(root + ZONE + "/disks", Map.of("name", "data", "sizeGb", "10")));
        String instance = root + ZONE + "/instances/vm";
        String caller = "operator@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);
        setProjectPolicy(project, Map.of(INSTANCE_ADMIN, caller));
        String fingerprint = given().get(instance).jsonPath().getString("metadata.fingerprint");
        Map<String, Object> metadata = Map.of("fingerprint", fingerprint,
                "items", List.of(Map.of("key", "startup-script", "value", "echo hi")));

        assertRefused(finished(as(token).contentType("application/json").body(metadata)
                .post(instance + "/setMetadata")), runner, caller);
        assertRefused(finished(as(token).contentType("application/json")
                .body(Map.of("source", "zones/us-central1-a/disks/data", "deviceName", "data"))
                .post(instance + "/attachDisk")), runner, caller);
        JsonPath unchanged = given().get(instance).jsonPath();
        assertEquals(fingerprint, unchanged.getString("metadata.fingerprint"));
        assertEquals(1, unchanged.getList("disks").size());

        setProjectPolicy(project, Map.of(INSTANCE_ADMIN, caller, SERVICE_ACCOUNT_USER, caller));
        assertNull(finished(as(token).contentType("application/json").body(metadata)
                .post(instance + "/setMetadata")).get("error"));
        assertEquals("echo hi", given().get(instance).jsonPath().getString("metadata.items[0].value"));
    }

    private static void assertRefused(JsonPath operation, String account, String caller) {
        assertEquals("DONE", operation.getString("status"));
        assertEquals(400, operation.getInt("httpErrorStatusCode"));
        assertEquals("BAD REQUEST", operation.getString("httpErrorMessage"));
        assertEquals("SERVICE_ACCOUNT_ACCESS_DENIED", operation.getString("error.errors[0].code"));
        assertEquals("The user does not have access to service account '" + account + "'.  User: '" + caller
                + "'.  Ask a project owner to grant you the iam.serviceAccountUser role on the service account",
                operation.getString("error.errors[0].message"));
    }

    private static String project() {
        return "compute-actas-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private String network(String project) throws Exception {
        String root = "/compute/v1/projects/" + project;
        done(root, post(root + "/global/networks", Map.of("name", "net", "autoCreateSubnetworks", false)));
        done(root, post(root + REGION + "/subnetworks", Map.of("name", "subnet", "network", "global/networks/net",
                "ipCidrRange", "10.10.0.0/24")));
        return root;
    }

    private static String serviceAccount(String project, String id) {
        return given().contentType("application/json").body(Map.of("accountId", id))
                .post("/v1/projects/" + project + "/serviceAccounts").then().statusCode(200)
                .extract().jsonPath().getString("email");
    }

    private static Map<String, Object> vm(String name, String serviceAccount) {
        Map<String, Object> vm = Map.of("name", name, "machineType", "zones/us-central1-a/machineTypes/e2-medium",
                "networkInterfaces", List.of(Map.of("subnetwork", "regions/us-central1/subnetworks/subnet")),
                "disks", List.of(Map.of("boot", true, "autoDelete", true,
                        "initializeParams", Map.of("diskSizeGb", "20"))));
        if (serviceAccount == null) {
            return vm;
        }
        Map<String, Object> withAccount = new LinkedHashMap<>(vm);
        withAccount.put("serviceAccounts", List.of(Map.of("email", serviceAccount,
                "scopes", List.of("https://www.googleapis.com/auth/cloud-platform"))));
        return withAccount;
    }

    /** The operation a call returned, once done. */
    private static JsonPath finished(Response response) throws Exception {
        response.then().statusCode(200);
        String link = response.jsonPath().getString("selfLink");
        String operation = link.substring(link.indexOf("/compute/v1/"));
        for (int i = 0; i < 100; i++) {
            JsonPath result = given().get(operation).then().statusCode(200).extract().jsonPath();
            if ("DONE".equals(result.getString("status"))) {
                return result;
            }
            Thread.sleep(10);
        }
        fail("Compute operation did not finish");
        return null;
    }

    private String token(String email) {
        return "Bearer " + tokens.mintImpersonatedToken(email, Instant.now().plusSeconds(300)).getTokenValue();
    }

    private static RequestSpecification as(String token) {
        return given().header("Authorization", token);
    }

    /** Replaces the project's policy with one binding per role, as a defender's policy edit does. */
    private static void setProjectPolicy(String project, Map<String, String> members) {
        List<Map<String, Object>> bindings = members.entrySet().stream()
                .map(binding -> Map.<String, Object>of("role", binding.getKey(),
                        "members", List.of("serviceAccount:" + binding.getValue())))
                .toList();
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("policy", Map.of("bindings", bindings), "updateMask", "bindings,etag"))
                .when().post("/v1/projects/" + project + ":setIamPolicy").then().statusCode(200);
    }
}
