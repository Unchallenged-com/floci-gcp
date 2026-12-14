package io.floci.gcp.services.cloudsql;

import io.floci.gcp.services.credentials.CredentialTokenService;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;

import static io.restassured.RestAssured.given;

/** With IAM authorization disabled, the default, a credential without any binding still manages instances. */
@QuarkusTest
class CloudSqlIamDisabledIntegrationTest {

    @Inject
    CredentialTokenService tokens;

    @Test
    void anUnboundServiceAccountManagesInstancesWhenAuthorizationIsDisabled() {
        String base = "/v1/projects/sql-iam-disabled";
        String token = "Bearer " + tokens.mintImpersonatedToken("app@sql-iam-disabled.iam.gserviceaccount.com",
                Instant.now().plusSeconds(300)).getTokenValue();
        given().header("Authorization", token).contentType("application/json")
                .body(Map.of("name", "db", "databaseVersion", "POSTGRES_16", "region", "us-central1",
                        "settings", Map.of("tier", "db-custom-1-3840")))
                .post(base + "/instances").then().statusCode(200);
        given().header("Authorization", token).get(base + "/instances/db").then().statusCode(200);
        given().header("Authorization", token).delete(base + "/instances/db").then().statusCode(200);
    }
}
