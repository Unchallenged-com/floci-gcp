package io.floci.gcp.services.bigquery;

import io.floci.gcp.services.credentials.CredentialTokenService;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;

/**
 * With IAM authorization disabled, the default, a credential without any binding still reads every table, and a
 * dataset keeps the access entries it was given.
 */
@QuarkusTest
class BigQueryIamDisabledIntegrationTest {

    @Inject
    CredentialTokenService tokens;

    @Test
    void anUnboundServiceAccountQueriesWhenAuthorizationIsDisabled() {
        String base = "/bigquery/v2/projects/bq-iam-disabled";
        String token = "Bearer " + tokens.mintImpersonatedToken("app@bq-iam-disabled.iam.gserviceaccount.com",
                Instant.now().plusSeconds(300)).getTokenValue();
        given().header("Authorization", token).contentType("application/json")
                .body(Map.of("datasetReference", Map.of("datasetId", "sales")))
                .post(base + "/datasets").then().statusCode(200).body("access", nullValue());
        given().header("Authorization", token).contentType("application/json")
                .body(Map.of("tableReference", Map.of("tableId", "orders"),
                        "schema", Map.of("fields", List.of(Map.of("name", "name", "type", "STRING")))))
                .post(base + "/datasets/sales/tables").then().statusCode(200);
        given().header("Authorization", token).contentType("application/json")
                .body(Map.of("rows", List.of(Map.of("json", Map.of("name", "alice")))))
                .post(base + "/datasets/sales/tables/orders/insertAll").then().statusCode(200);
        given().header("Authorization", token).contentType("application/json")
                .body(Map.of("query", "SELECT name FROM sales.orders", "useLegacySql", false))
                .post(base + "/queries").then().statusCode(200).body("rows[0].f[0].v", equalTo("alice"));
    }
}
