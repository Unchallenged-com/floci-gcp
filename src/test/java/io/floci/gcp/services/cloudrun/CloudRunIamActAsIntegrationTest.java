package io.floci.gcp.services.cloudrun;

import io.floci.gcp.core.common.ProjectNumbers;
import io.floci.gcp.services.credentials.CredentialTokenService;
import io.floci.gcp.testing.IamEnforceProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;

/**
 * {@code iam.serviceAccounts.actAs} on a Cloud Run service's identity, in IAM enforce mode. Setup calls carry no
 * credential, which enforce mode does not evaluate.
 */
@QuarkusTest
@TestProfile(IamEnforceProfile.class)
class CloudRunIamActAsIntegrationTest {
    private static final String LOCATION = "/locations/us-central1";
    private static final String DEVELOPER = "roles/run.developer";
    private static final String SERVICE_ACCOUNT_USER = "roles/iam.serviceAccountUser";

    @Inject
    CredentialTokenService tokens;

    @Test
    void deployingAServiceThatRunsAsAServiceAccountNeedsActAsOnTheAccount() {
        String project = project();
        String runner = serviceAccount(project, "runner");
        String caller = "deployer@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);
        setProjectPolicy(project, Map.of(DEVELOPER, caller));
        String services = "/v2/projects/" + project + LOCATION + "/services";

        assertRefused(as(token).queryParam("serviceId", "api").body(service(runner, "v1")).post(services), runner);
        assertRefused(as(token).queryParam("serviceId", "api").queryParam("validateOnly", true)
                .body(service(runner, "v1")).post(services), runner);
        given().get(services + "/api").then().statusCode(404);

        given().contentType("application/json").body(Map.of("policy", Map.of("bindings", List.of(Map.of(
                        "role", SERVICE_ACCOUNT_USER, "members", List.of("serviceAccount:" + caller))))))
                .post("/v1/projects/" + project + "/serviceAccounts/" + runner + ":setIamPolicy")
                .then().statusCode(200);
        as(token).queryParam("serviceId", "api").body(service(runner, "v1")).post(services)
                .then().statusCode(200).body("response.template.serviceAccount", equalTo(runner));
    }

    @Test
    void deployingARevisionNeedsActAsButOtherUpdatesDoNot() {
        String project = project();
        String runner = serviceAccount(project, "runner");
        String caller = "operator@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);
        String services = "/v2/projects/" + project + LOCATION + "/services";
        given().contentType("application/json").queryParam("serviceId", "api").body(service(runner, "v1"))
                .post(services).then().statusCode(200);
        setProjectPolicy(project, Map.of(DEVELOPER, caller));

        assertRefused(as(token).queryParam("updateMask", "template").body(service(runner, "v2"))
                .patch(services + "/api"), runner);
        given().get(services + "/api").then().statusCode(200)
                .body("latestCreatedRevision", endsWith("/revisions/api-00001"))
                .body("template.containers[0].image", equalTo("us-docker.pkg.dev/example/api/api:v1"));
        as(token).queryParam("updateMask", "labels").body(Map.of("labels", Map.of("env", "test")))
                .patch(services + "/api").then().statusCode(200).body("response.labels.env", equalTo("test"));

        setProjectPolicy(project, Map.of(DEVELOPER, caller, SERVICE_ACCOUNT_USER, caller));
        as(token).queryParam("updateMask", "template").body(service(runner, "v2")).patch(services + "/api")
                .then().statusCode(200).body("response.latestCreatedRevision", endsWith("/revisions/api-00002"));
    }

    @Test
    void aServiceWithoutAnIdentityRunsAsTheComputeEngineDefaultServiceAccount() {
        String project = project();
        String defaultAccount = ProjectNumbers.of(project) + "-compute@developer.gserviceaccount.com";
        String caller = "deployer@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);
        setProjectPolicy(project, Map.of(DEVELOPER, caller));
        String services = "/v2/projects/" + project + LOCATION + "/services";

        assertRefused(as(token).queryParam("serviceId", "api").body(service(null, "v1")).post(services),
                defaultAccount);

        setProjectPolicy(project, Map.of(DEVELOPER, caller, SERVICE_ACCOUNT_USER, caller));
        as(token).queryParam("serviceId", "api").body(service(null, "v1")).post(services).then().statusCode(200);
    }

    private static void assertRefused(Response response, String account) {
        response.then().statusCode(403)
                .body("error.code", equalTo(403))
                .body("error.status", equalTo("PERMISSION_DENIED"))
                .body("error.message", equalTo("Permission 'iam.serviceaccounts.actAs' denied on service account "
                        + account + " (or it may not exist)."));
    }

    private static String project() {
        return "run-actas-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static String serviceAccount(String project, String id) {
        return given().contentType("application/json").body(Map.of("accountId", id))
                .post("/v1/projects/" + project + "/serviceAccounts").then().statusCode(200)
                .extract().jsonPath().getString("email");
    }

    private static Map<String, Object> service(String serviceAccount, String tag) {
        Map<String, Object> container = Map.of("image", "us-docker.pkg.dev/example/api/api:" + tag);
        return Map.of("template", serviceAccount == null ? Map.of("containers", List.of(container))
                : Map.of("containers", List.of(container), "serviceAccount", serviceAccount));
    }

    private String token(String email) {
        return "Bearer " + tokens.mintImpersonatedToken(email, Instant.now().plusSeconds(300)).getTokenValue();
    }

    private static RequestSpecification as(String token) {
        return given().header("Authorization", token).contentType("application/json");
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
