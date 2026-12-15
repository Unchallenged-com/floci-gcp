package io.floci.gcp.services.bigquery;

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
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;

/**
 * BigQuery in IAM enforce mode with emulator-issued service-account credentials. Setup calls carry no credential,
 * which enforce mode does not evaluate.
 */
@QuarkusTest
@TestProfile(IamEnforceProfile.class)
class BigQueryIamEnforceIntegrationTest {

    @Inject
    CredentialTokenService tokens;

    @Test
    void removingTheBindingCutsTheNextQuery() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        createTable(base, "sales", "orders", null);
        String caller = "app@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);

        String jobsCreate = "Access Denied: Project " + project + ": User does not have bigquery.jobs.create "
                + "permission in project " + project + ".";
        query(token, base, "SELECT name FROM sales.orders").then().statusCode(403)
                .body("error.code", equalTo(403))
                .body("error.status", equalTo("PERMISSION_DENIED"))
                .body("error.message", equalTo(jobsCreate))
                .body("error.errors[0].message", equalTo(jobsCreate))
                .body("error.errors[0].domain", equalTo("global"))
                .body("error.errors[0].reason", equalTo("accessDenied"));

        bindProject(project, Map.of("roles/bigquery.jobUser", caller));
        String table = project + ":sales.orders";
        query(token, base, "SELECT name FROM sales.orders").then().statusCode(403)
                .body("error.message", equalTo("Access Denied: Table " + table + ": User does not have permission "
                        + "to query table " + table + ", or perhaps it does not exist."))
                .body("error.errors[0].reason", equalTo("accessDenied"));

        bindProject(project, Map.of("roles/bigquery.jobUser", caller, "roles/bigquery.dataViewer", caller));
        query(token, base, "SELECT name FROM sales.orders").then().statusCode(200)
                .body("rows[0].f[0].v", equalTo("alice"));

        bindProject(project, Map.of("roles/bigquery.dataViewer", caller));
        query(token, base, "SELECT name FROM sales.orders").then().statusCode(403)
                .body("error.message", equalTo(jobsCreate));
        as(token).get(base + "/datasets/sales/tables/orders/data").then().statusCode(200);
    }

    @Test
    void aDatasetsAccessEntriesGrantOnlyThatDataset() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        String caller = "analyst@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);
        createTable(base, "shared", "orders", List.of(Map.of("role", "READER", "userByEmail", caller)));
        createTable(base, "private", "orders", null);
        bindProject(project, Map.of("roles/bigquery.jobUser", caller));

        as(token).get(base + "/datasets/shared/tables/orders/data").then().statusCode(200);
        String table = project + ":private.orders";
        as(token).get(base + "/datasets/private/tables/orders/data").then().statusCode(403)
                .body("error.message", equalTo("Access Denied: Table " + table + ": Permission "
                        + "bigquery.tables.getData denied on table " + table + " (or it may not exist)."));
        as(token).get(base + "/datasets").then().statusCode(200)
                .body("datasets.datasetReference.datasetId", equalTo(List.of("shared")));
        as(token).contentType("application/json").body(Map.of("rows", List.of(Map.of("json", Map.of("name", "x")))))
                .post(base + "/datasets/shared/tables/orders/insertAll").then().statusCode(403)
                .body("error.message", equalTo("Access Denied: Table " + project + ":shared.orders: Permission "
                        + "bigquery.tables.updateData denied on table " + project + ":shared.orders (or it may not "
                        + "exist)."));

        // A dataset's access entries are its policy: replacing them cuts the next read.
        given().contentType("application/json").body(Map.of("access", List.of(Map.of("role", "OWNER",
                        "specialGroup", "projectOwners"))))
                .patch(base + "/datasets/shared").then().statusCode(200);
        as(token).get(base + "/datasets/shared/tables/orders/data").then().statusCode(403);
        String dataset = project + ":shared";
        as(token).get(base + "/datasets/shared").then().statusCode(403)
                .body("error.message", equalTo("Access Denied: Dataset " + dataset + ": Permission "
                        + "bigquery.datasets.get denied on dataset " + dataset + " (or it may not exist)."));

        given().contentType("application/json").body(Map.of("access", List.of(Map.of("role",
                        "roles/bigquery.dataEditor", "iamMember", "serviceAccount:" + caller))))
                .patch(base + "/datasets/shared").then().statusCode(200);
        as(token).contentType("application/json").body(Map.of("rows", List.of(Map.of("json", Map.of("name", "x")))))
                .post(base + "/datasets/shared/tables/orders/insertAll").then().statusCode(200);
    }

    @Test
    void projectOwnersReachDatasetsThroughTheDefaultAccessEntries() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        createTable(base, "sales", "orders", null);
        String owner = "owner@" + project + ".iam.gserviceaccount.com";
        bindProject(project, Map.of("roles/owner", owner));

        query(token(owner), base, "SELECT name FROM sales.orders").then().statusCode(200);
        as(token(owner)).delete(base + "/datasets/sales/tables/orders").then().statusCode(204);
    }

    @Test
    void aTablePolicyGrantsOnlyThatTable() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        createTable(base, "sales", "orders", null);
        createTable(base, "sales", "refunds", null);
        String caller = "reader@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);

        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("policy", Map.of("bindings", List.of(Map.of(
                        "role", "roles/bigquery.dataViewer", "members", List.of("serviceAccount:" + caller))))))
                .post(base + "/datasets/sales/tables/orders:setIamPolicy").then().statusCode(200);
        given().urlEncodingEnabled(false).contentType("application/json").body("{}")
                .post(base + "/datasets/sales/tables/orders:getIamPolicy").then().statusCode(200)
                .body("bindings[0].role", equalTo("roles/bigquery.dataViewer"));

        as(token).get(base + "/datasets/sales/tables/orders/data").then().statusCode(200);
        as(token).get(base + "/datasets/sales/tables/refunds/data").then().statusCode(403);
        as(token).contentType("application/json")
                .body(Map.of("permissions", List.of("bigquery.tables.getData", "bigquery.tables.delete")))
                .post(base + "/datasets/sales/tables/orders:testIamPermissions").then().statusCode(200)
                .body("permissions", equalTo(List.of("bigquery.tables.getData")));
        as(token).contentType("application/json").body(Map.of("policy", Map.of()))
                .post(base + "/datasets/sales/tables/orders:setIamPolicy").then().statusCode(403);

        // A recreated table starts without the policy of the table it replaces.
        given().delete(base + "/datasets/sales/tables/orders").then().statusCode(204);
        createTable(base, "sales", "orders", null);
        as(token).get(base + "/datasets/sales/tables/orders/data").then().statusCode(403);
    }

    @Test
    void aQueryJobReadingATableItCannotReadEndsWithAnAccessDeniedError() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        createTable(base, "sales", "orders", null);
        String caller = "app@" + project + ".iam.gserviceaccount.com";
        String other = "other@" + project + ".iam.gserviceaccount.com";
        bindProject(project, Map.of("roles/bigquery.jobUser", caller + "," + other));
        String table = project + ":sales.orders";

        String jobId = as(token(caller)).contentType("application/json")
                .body(Map.of("configuration", Map.of("query", Map.of("query", "SELECT name FROM sales.orders",
                        "useLegacySql", false))))
                .post(base + "/jobs").then().statusCode(200)
                .body("status.state", equalTo("DONE"))
                .body("status.errorResult.reason", equalTo("accessDenied"))
                .body("status.errorResult.message", equalTo("Access Denied: Table " + table + ": User does not "
                        + "have permission to query table " + table + ", or perhaps it does not exist."))
                .body("user_email", equalTo(caller))
                .extract().path("jobReference.jobId");

        as(token(caller)).get(base + "/jobs/" + jobId).then().statusCode(200);
        as(token(other)).get(base + "/jobs/" + jobId).then().statusCode(403)
                .body("error.message", equalTo("Access Denied: Project " + project + ": User does not have "
                        + "bigquery.jobs.get permission in project " + project + "."));
        as(token(other)).get(base + "/jobs").then().statusCode(200).body("jobs", nullValue());
    }

    @Test
    void jobsListListsTheCallersJobsUnlessAllUsersIsSet() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        String alice = "alice@" + project + ".iam.gserviceaccount.com";
        String bob = "bob@" + project + ".iam.gserviceaccount.com";
        createTable(base, "sales", "orders", null);
        bindProject(project, Map.of("roles/bigquery.jobUser", alice + "," + bob,
                "roles/bigquery.dataViewer", alice + "," + bob));
        for (String caller : List.of(alice, bob)) {
            as(token(caller)).contentType("application/json").body(Map.of("configuration", Map.of("query",
                            Map.of("query", "SELECT name FROM sales.orders", "useLegacySql", false))))
                    .post(base + "/jobs").then().statusCode(200).body("user_email", equalTo(caller));
        }

        bindProject(project, Map.of("roles/bigquery.resourceViewer", alice, "roles/bigquery.jobUser", bob));
        as(token(alice)).get(base + "/jobs").then().statusCode(200)
                .body("jobs.user_email", equalTo(List.of(alice)));
        as(token(alice)).get(base + "/jobs?allUsers=true").then().statusCode(200)
                .body("jobs.user_email", containsInAnyOrder(alice, bob));
        as(token(bob)).get(base + "/jobs?allUsers=true").then().statusCode(200)
                .body("jobs.user_email", equalTo(List.of(bob)));
        as(token(bob)).get(base + "/jobs").then().statusCode(200)
                .body("jobs.user_email", equalTo(List.of(bob)));
    }

    @Test
    void writingStatementsAndLoadsNeedTheirTablePermissions() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        createTable(base, "sales", "orders", null);
        String caller = "app@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);
        bindProject(project, Map.of("roles/bigquery.jobUser", caller, "roles/bigquery.dataViewer", caller));
        String table = project + ":sales.orders";
        String dataset = project + ":sales";

        query(token, base, "INSERT INTO sales.orders (name) VALUES ('mallory')").then().statusCode(403)
                .body("error.message", equalTo("Access Denied: Table " + table + ": Permission "
                        + "bigquery.tables.updateData denied on table " + table + " (or it may not exist)."));
        query(token, base, "DROP TABLE sales.orders").then().statusCode(403)
                .body("error.message", equalTo("Access Denied: Table " + table + ": Permission "
                        + "bigquery.tables.delete denied on table " + table + " (or it may not exist)."));
        as(token).contentType("application/json").body(Map.of("configuration", Map.of("load", Map.of(
                        "sourceUris", List.of("gs://bucket/orders.csv"), "sourceFormat", "CSV",
                        "destinationTable", Map.of("projectId", project, "datasetId", "sales",
                                "tableId", "orders")))))
                .post(base + "/jobs").then().statusCode(403)
                .body("error.message", equalTo("Access Denied: Dataset " + dataset + ": Permission "
                        + "bigquery.tables.create denied on dataset " + dataset + " (or it may not exist)."));
        as(token).contentType("application/json").body(Map.of("datasetReference", Map.of("datasetId", "new")))
                .post(base + "/datasets").then().statusCode(403)
                .body("error.message", equalTo("Access Denied: Project " + project + ": User does not have "
                        + "bigquery.datasets.create permission in project " + project + "."));
    }

    private static String project() {
        return "bq-iam-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private String token(String email) {
        return "Bearer " + tokens.mintImpersonatedToken(email, Instant.now().plusSeconds(300)).getTokenValue();
    }

    private static RequestSpecification as(String token) {
        return given().urlEncodingEnabled(false).header("Authorization", token);
    }

    private static io.restassured.response.Response query(String token, String base, String sql) {
        return as(token).contentType("application/json").body(Map.of("query", sql, "useLegacySql", false))
                .post(base + "/queries");
    }

    /** A dataset (with these access entries, or BigQuery's defaults) holding a table with one row. */
    private static void createTable(String base, String dataset, String table, List<Map<String, String>> access) {
        Map<String, Object> body = access == null ? Map.of("datasetReference", Map.of("datasetId", dataset))
                : Map.of("datasetReference", Map.of("datasetId", dataset), "access", access);
        given().contentType("application/json").body(body).post(base + "/datasets");
        given().contentType("application/json").body(Map.of("tableReference", Map.of("tableId", table),
                        "schema", Map.of("fields", List.of(Map.of("name", "name", "type", "STRING")))))
                .post(base + "/datasets/" + dataset + "/tables").then().statusCode(200);
        given().contentType("application/json").body(Map.of("rows", List.of(Map.of("json", Map.of("name", "alice")))))
                .post(base + "/datasets/" + dataset + "/tables/" + table + "/insertAll").then().statusCode(200);
    }

    /** Replaces the project's policy with these bindings (role to comma-separated service accounts). */
    private static void bindProject(String project, Map<String, String> bindings) {
        List<Map<String, Object>> list = bindings.entrySet().stream().map(binding -> Map.<String, Object>of(
                "role", binding.getKey(), "members", List.of(binding.getValue().split(",")).stream()
                        .map(member -> "serviceAccount:" + member).toList())).toList();
        given().urlEncodingEnabled(false).contentType("application/json")
                .body(Map.of("policy", Map.of("bindings", list), "updateMask", "bindings,etag"))
                .when().post("/v1/projects/" + project + ":setIamPolicy").then().statusCode(200);
    }
}
