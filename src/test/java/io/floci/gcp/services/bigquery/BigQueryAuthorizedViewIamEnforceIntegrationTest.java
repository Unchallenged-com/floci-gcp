package io.floci.gcp.services.bigquery;

import io.floci.gcp.services.credentials.CredentialTokenService;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

/**
 * Views in IAM enforce mode, on the DuckDB engine, which expands views: a query reading a view needs to read the
 * view, and the tables the view reads, unless the view is authorized on their dataset by a {@code view} access
 * entry, or by a {@code dataset} entry naming the view's dataset. Setup calls carry no credential, which enforce
 * mode does not evaluate.
 */
@QuarkusTest
@TestProfile(BigQueryAuthorizedViewIamEnforceIntegrationTest.DuckEnforceProfile.class)
@EnabledIf("io.floci.gcp.services.bigquery.BigQueryDuckIntegrationTest#dockerAvailable")
class BigQueryAuthorizedViewIamEnforceIntegrationTest {

    public static class DuckEnforceProfile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            // floci-duck calls back into the emulator, so the advertised port must be the one the test listens on.
            return Map.of(
                    "floci-gcp.services.iam.authorization-mode", "enforce",
                    "floci-gcp.services.bigquery.mock", "false",
                    "floci-gcp.services.bigquery.duck.default-image", BigQueryDuckIntegrationTest.duckImage(),
                    "quarkus.http.test-port", "18591",
                    "floci-gcp.port", "18591",
                    "floci-gcp.docker.resource-namespace", "bq-authorized-view-it");
        }
    }

    @Inject
    CredentialTokenService tokens;

    @Test
    void anAuthorizedViewReadsItsSourceTablesForCallersWhoCannot() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        String analyst = "analyst@" + project + ".iam.gserviceaccount.com";
        String outsider = "outsider@" + project + ".iam.gserviceaccount.com";
        seed(base, analyst);
        bindProject(project, Map.of("roles/bigquery.jobUser", analyst + "," + outsider));
        String source = project + ":src.orders";

        // An unauthorized view reads its tables with the caller's own access.
        query(analyst, base, "SELECT name FROM shared.names").then().statusCode(403)
                .body("error.message", equalTo(queryDenied(source)));

        authorize(base, Map.of("view", Map.of("projectId", project, "datasetId", "shared", "tableId", "names")));
        query(analyst, base, "SELECT name FROM shared.names").then().statusCode(200)
                .body("rows[0].f[0].v", equalTo("alice"));
        // The view reads the table, not the caller: the table itself stays closed, also beside the view.
        query(analyst, base, "SELECT name, secret FROM src.orders").then().statusCode(403)
                .body("error.message", equalTo(queryDenied(source)));
        query(analyst, base, "SELECT v.name FROM shared.names v JOIN src.orders o ON v.name = o.name")
                .then().statusCode(403).body("error.message", equalTo(queryDenied(source)));
        // Only the authorized view: another view of the same dataset reads with the caller's access.
        query(analyst, base, "SELECT name FROM shared.secrets").then().statusCode(403)
                .body("error.message", equalTo(queryDenied(source)));
        // A caller who cannot read the view cannot query it.
        query(outsider, base, "SELECT name FROM shared.names").then().statusCode(403)
                .body("error.message", equalTo(queryDenied(project + ":shared.names")));

        // Removing the entry ends the authorization.
        authorize(base, null);
        query(analyst, base, "SELECT name FROM shared.names").then().statusCode(403)
                .body("error.message", equalTo(queryDenied(source)));
    }

    @Test
    void anAuthorizedDatasetAuthorizesEveryViewItHolds() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        String analyst = "analyst@" + project + ".iam.gserviceaccount.com";
        seed(base, analyst);
        bindProject(project, Map.of("roles/bigquery.jobUser", analyst));

        authorize(base, Map.of("dataset", Map.of("dataset", Map.of("projectId", project, "datasetId", "shared"),
                "targetTypes", List.of("VIEWS"))));
        query(analyst, base, "SELECT name FROM shared.names").then().statusCode(200)
                .body("rows[0].f[0].v", equalTo("alice"));
        query(analyst, base, "SELECT secret FROM shared.secrets").then().statusCode(200)
                .body("rows[0].f[0].v", equalTo("s3cr3t"));
        query(analyst, base, "SELECT name FROM src.orders").then().statusCode(403);
    }

    @Test
    void changingAnAuthorizedViewsQueryNeedsDatasetsUpdateOnTheSourceDatasetsThatAuthorizeIt() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        String analyst = "analyst@" + project + ".iam.gserviceaccount.com";
        String editor = "editor@" + project + ".iam.gserviceaccount.com";
        String owner = "owner@" + project + ".iam.gserviceaccount.com";
        seed(base, analyst);
        bindProject(project, Map.of("roles/bigquery.jobUser", analyst + "," + editor + "," + owner,
                "roles/bigquery.dataEditor", editor, "roles/bigquery.dataOwner", owner));
        authorize(base, Map.of("view", Map.of("projectId", project, "datasetId", "shared", "tableId", "names")));
        String wider = "SELECT name, secret FROM src.orders";
        String denied = "Access Denied: Dataset " + project + ":src: Permission bigquery.datasets.update denied on "
                + "dataset " + project + ":src (or it may not exist).";

        // The editor may update the view's table, but not src, which authorizes it.
        patchView(editor, base, "names", Map.of("view", Map.of("query", wider, "useLegacySql", false)))
                .then().statusCode(403).body("error.message", equalTo(denied));
        putView(editor, base, "names", wider).then().statusCode(403).body("error.message", equalTo(denied));
        query(editor, base, "CREATE OR REPLACE VIEW shared.names AS " + wider).then().statusCode(403)
                .body("error.message", equalTo(denied));
        query(analyst, base, "SELECT * FROM shared.names").then().statusCode(200)
                .body("schema.fields.size()", equalTo(1));

        // Options other than the query, and the same query, need nothing on src.
        patchView(editor, base, "names", Map.of("description", "names only")).then().statusCode(200);
        putView(editor, base, "names", "SELECT name FROM src.orders").then().statusCode(200);
        // A query that no longer reads src needs nothing on it.
        putView(editor, base, "names", "SELECT 'x' AS name").then().statusCode(200);

        // The source dataset's owner may, and the view keeps its authorization.
        patchView(owner, base, "names", Map.of("view", Map.of("query", wider, "useLegacySql", false)))
                .then().statusCode(200);
        query(analyst, base, "SELECT secret FROM shared.names").then().statusCode(200)
                .body("rows[0].f[0].v", equalTo("s3cr3t"));
    }

    @Test
    void changingAViewOfAnAuthorizedDatasetNeedsWhatAStandardViewNeeds() {
        String project = project();
        String base = "/bigquery/v2/projects/" + project;
        String analyst = "analyst@" + project + ".iam.gserviceaccount.com";
        String editor = "editor@" + project + ".iam.gserviceaccount.com";
        seed(base, analyst);
        bindProject(project, Map.of("roles/bigquery.jobUser", editor, "roles/bigquery.dataEditor", editor));
        authorize(base, Map.of("dataset", Map.of("dataset", Map.of("projectId", project, "datasetId", "shared"),
                "targetTypes", List.of("VIEWS"))));

        patchView(editor, base, "names", Map.of("view", Map.of("query", "SELECT name, secret FROM src.orders",
                "useLegacySql", false))).then().statusCode(200);
        query(editor, base, "CREATE OR REPLACE VIEW shared.secrets AS SELECT secret FROM src.orders")
                .then().statusCode(200);
    }

    private Response patchView(String caller, String base, String view, Map<String, Object> body) {
        return given().header("Authorization", bearer(caller)).contentType("application/json").body(body)
                .patch(base + "/datasets/shared/tables/" + view);
    }

    private Response putView(String caller, String base, String view, String sql) {
        return given().header("Authorization", bearer(caller)).contentType("application/json")
                .body(Map.of("tableReference", Map.of("tableId", view),
                        "view", Map.of("query", sql, "useLegacySql", false)))
                .put(base + "/datasets/shared/tables/" + view);
    }

    private static String queryDenied(String table) {
        return "Access Denied: Table " + table + ": User does not have permission to query table " + table
                + ", or perhaps it does not exist.";
    }

    /**
     * A source dataset {@code src} with BigQuery's default entries, holding {@code orders}, and a dataset
     * {@code shared} the analyst reads, holding two views of it.
     */
    private static void seed(String base, String analyst) {
        given().contentType("application/json").body(Map.of("datasetReference", Map.of("datasetId", "src")))
                .post(base + "/datasets").then().statusCode(200);
        given().contentType("application/json").body(Map.of("tableReference", Map.of("tableId", "orders"),
                        "schema", Map.of("fields", List.of(Map.of("name", "name", "type", "STRING"),
                                Map.of("name", "secret", "type", "STRING")))))
                .post(base + "/datasets/src/tables").then().statusCode(200);
        given().contentType("application/json").body(Map.of("rows", List.of(Map.of("json",
                        Map.of("name", "alice", "secret", "s3cr3t")))))
                .post(base + "/datasets/src/tables/orders/insertAll").then().statusCode(200);
        given().contentType("application/json").body(Map.of("datasetReference", Map.of("datasetId", "shared"),
                        "access", List.of(Map.of("role", "READER", "userByEmail", analyst))))
                .post(base + "/datasets").then().statusCode(200);
        view(base, "names", "SELECT name FROM src.orders");
        view(base, "secrets", "SELECT name, secret FROM src.orders");
    }

    private static void view(String base, String name, String sql) {
        given().contentType("application/json").body(Map.of("tableReference", Map.of("tableId", name),
                        "view", Map.of("query", sql, "useLegacySql", false)))
                .post(base + "/datasets/shared/tables").then().statusCode(200);
    }

    /** Sets {@code src}'s entries to BigQuery's defaults plus {@code entry}, when given. */
    private static void authorize(String base, Map<String, Object> entry) {
        List<Map<String, Object>> access = new ArrayList<>(List.of(
                Map.of("role", "READER", "specialGroup", "projectReaders"),
                Map.of("role", "WRITER", "specialGroup", "projectWriters"),
                Map.of("role", "OWNER", "specialGroup", "projectOwners")));
        if (entry != null) {
            access.add(entry);
        }
        given().contentType("application/json").body(Map.of("access", access))
                .patch(base + "/datasets/src").then().statusCode(200);
    }

    private Response query(String caller, String base, String sql) {
        return given().header("Authorization", bearer(caller)).contentType("application/json")
                .body(Map.of("query", sql, "useLegacySql", false)).post(base + "/queries");
    }

    private String bearer(String caller) {
        return "Bearer " + tokens.mintImpersonatedToken(caller, Instant.now().plusSeconds(300)).getTokenValue();
    }

    private static String project() {
        return "bq-av-" + UUID.randomUUID().toString().substring(0, 8);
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
