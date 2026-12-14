package io.floci.gcp.services.compute;

import io.floci.gcp.services.credentials.CredentialTokenService;
import io.floci.gcp.testing.IamEnforceProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

/**
 * Compute Engine in IAM enforce mode with emulator-issued service-account credentials. Setup calls carry no
 * credential, which enforce mode does not evaluate.
 */
@QuarkusTest
@TestProfile(IamEnforceProfile.class)
class ComputeIamEnforceIntegrationTest extends ComputeTestSupport {
    private static final String ZONE = "/zones/us-central1-a";

    @Inject
    CredentialTokenService tokens;

    @Test
    void removingTheBindingCutsTheNextInstanceCall() throws Exception {
        String project = "compute-iam-" + UUID.randomUUID().toString().substring(0, 8);
        String root = "/compute/v1/projects/" + project;
        done(root, post(root + ZONE + "/disks", Map.of("name", "d", "sizeGb", "10")));
        String disk = root + ZONE + "/disks/d";
        String caller = "app@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);

        as(token).get(disk).then().statusCode(403)
                .body("error.status", equalTo("PERMISSION_DENIED"))
                .body("error.message", equalTo("Required 'compute.disks.get' permission for 'projects/" + project
                        + "/zones/us-central1-a/disks/d'"))
                .body("error.errors[0].reason", equalTo("forbidden"));
        as(token).get(root + ZONE + "/disks").then().statusCode(403)
                .body("error.message", equalTo("Required 'compute.disks.list' permission for 'projects/"
                        + project + "'"));

        bindProject(project, "roles/compute.viewer", caller);
        as(token).get(disk).then().statusCode(200);
        as(token).get(root + ZONE + "/disks").then().statusCode(200);
        as(token).contentType("application/json").body(Map.of("name", "d2", "sizeGb", "10"))
                .post(root + ZONE + "/disks").then().statusCode(403)
                .body("error.message", equalTo("Required 'compute.disks.create' permission for 'projects/" + project
                        + "/zones/us-central1-a/disks/d2'"));

        bindProject(project, "roles/compute.imageUser", caller);
        as(token).get(disk).then().statusCode(403);
    }

    @Test
    void aDiskPolicyGrantsOnlyThatDisk() throws Exception {
        String project = "compute-iam-" + UUID.randomUUID().toString().substring(0, 8);
        String root = "/compute/v1/projects/" + project;
        done(root, post(root + ZONE + "/disks", Map.of("name", "d", "sizeGb", "10")));
        done(root, post(root + ZONE + "/disks", Map.of("name", "other", "sizeGb", "10")));
        String caller = "app@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);

        given().contentType("application/json").body(Map.of("policy", Map.of("bindings", List.of(Map.of(
                        "role", "roles/compute.viewer", "members", List.of("serviceAccount:" + caller))))))
                .post(root + ZONE + "/disks/d/setIamPolicy").then().statusCode(200);
        as(token).get(root + ZONE + "/disks/d").then().statusCode(200);
        as(token).get(root + ZONE + "/disks/other").then().statusCode(403);
        as(token).contentType("application/json").body(Map.of("permissions",
                        List.of("compute.disks.get", "compute.disks.delete")))
                .post(root + ZONE + "/disks/d/testIamPermissions").then().statusCode(200)
                .body("permissions", equalTo(List.of("compute.disks.get")));
        as(token).contentType("application/json").body(Map.of("policy", Map.of()))
                .post(root + ZONE + "/disks/d/setIamPolicy").then().statusCode(403);
    }

    private String token(String email) {
        return "Bearer " + tokens.mintImpersonatedToken(email, Instant.now().plusSeconds(300)).getTokenValue();
    }

    private static RequestSpecification as(String token) {
        return given().header("Authorization", token);
    }

    /** Replaces the project's policy with one binding, as a defender's policy edit does. */
    private static void bindProject(String project, String role, String member) {
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("policy", Map.of("bindings", List.of(Map.of("role", role,
                        "members", List.of("serviceAccount:" + member)))), "updateMask", "bindings,etag"))
                .when().post("/v1/projects/" + project + ":setIamPolicy").then().statusCode(200);
    }
}
