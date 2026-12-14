package io.floci.gcp.services.cloudsql;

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
 * Cloud SQL Admin API in IAM enforce mode with emulator-issued service-account credentials. Setup calls carry no
 * credential, which enforce mode does not evaluate.
 */
@QuarkusTest
@TestProfile(IamEnforceProfile.class)
class CloudSqlIamEnforceIntegrationTest {

    @Inject
    CredentialTokenService tokens;

    @Test
    void removingTheBindingCutsTheNextInstanceRead() {
        String project = "sql-iam-" + UUID.randomUUID().toString().substring(0, 8);
        String base = "/v1/projects/" + project;
        createInstance(base, "db");
        String caller = "app@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);

        as(token).get(base + "/instances/db").then().statusCode(403)
                .body("error.code", equalTo(403))
                .body("error.status", equalTo("PERMISSION_DENIED"))
                .body("error.message", equalTo("boss::NOT_AUTHORIZED: Not authorized to access resource. "
                        + "Possibly missing permission cloudsql.instances.get on resource instances/db."))
                .body("error.errors[0].reason", equalTo("forbidden"));
        as(token).get(base + "/instances/db/connectSettings").then().statusCode(403)
                .body("error.message", equalTo("boss::NOT_AUTHORIZED: Not authorized to access resource. "
                        + "Possibly missing permission cloudsql.instances.get on resource instances/db."));

        bindProject(project, "roles/cloudsql.client", caller);
        as(token).get(base + "/instances/db").then().statusCode(200);
        as(token).get(base + "/instances/db/connectSettings").then().statusCode(200);
        as(token).get(base + "/instances/db/databases").then().statusCode(403);

        bindProject(project, "roles/cloudsql.viewer", caller);
        as(token).get(base + "/instances/db/databases").then().statusCode(200);
        as(token).get(base + "/instances/db/users").then().statusCode(200);
        as(token).contentType("application/json").body(Map.of("name", "app"))
                .post(base + "/instances/db/databases").then().statusCode(403)
                .body("error.message", equalTo("boss::NOT_AUTHORIZED: Not authorized to access resource. "
                        + "Possibly missing permission cloudsql.databases.create on resource instances/db."));

        bindProject(project, "roles/pubsub.viewer", caller);
        as(token).get(base + "/instances/db").then().statusCode(403);
    }

    @Test
    void anEditorChangesInstancesButCannotCreateOrDeleteThem() {
        String project = "sql-iam-" + UUID.randomUUID().toString().substring(0, 8);
        String base = "/v1/projects/" + project;
        createInstance(base, "db");
        String caller = "ops@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);
        bindProject(project, "roles/cloudsql.editor", caller);

        as(token).contentType("application/json").body(Map.of("settings", Map.of("userLabels", Map.of("a", "b"))))
                .patch(base + "/instances/db").then().statusCode(200);
        as(token).contentType("application/json").body(Map.of("name", "app"))
                .post(base + "/instances/db/databases").then().statusCode(200);
        as(token).contentType("application/json").body(Map.of("name", "other",
                        "databaseVersion", "POSTGRES_16", "region", "us-central1",
                        "settings", Map.of("tier", "db-custom-1-3840")))
                .post(base + "/instances").then().statusCode(403)
                .body("error.message", equalTo("boss::NOT_AUTHORIZED: Not authorized to access resource. "
                        + "Possibly missing permission cloudsql.instances.create on resource instances/other."));
        as(token).delete(base + "/instances/db").then().statusCode(403);
        as(token).contentType("application/json").body(Map.of("name", "u", "password", "p"))
                .post(base + "/instances/db/users").then().statusCode(403);

        bindProject(project, "roles/cloudsql.admin", caller);
        as(token).delete(base + "/instances/db").then().statusCode(200);
    }

    private String token(String email) {
        return "Bearer " + tokens.mintImpersonatedToken(email, Instant.now().plusSeconds(300)).getTokenValue();
    }

    private static RequestSpecification as(String token) {
        return given().header("Authorization", token);
    }

    private static void createInstance(String base, String name) {
        given().contentType("application/json").body(Map.of("name", name, "databaseVersion", "POSTGRES_16",
                        "region", "us-central1", "settings", Map.of("tier", "db-custom-1-3840")))
                .post(base + "/instances").then().statusCode(200);
    }

    /** Replaces the project's policy with one binding, as a defender's policy edit does. */
    private static void bindProject(String project, String role, String member) {
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("policy", Map.of("bindings", List.of(Map.of("role", role,
                        "members", List.of("serviceAccount:" + member)))), "updateMask", "bindings,etag"))
                .when().post("/v1/projects/" + project + ":setIamPolicy").then().statusCode(200);
    }
}
