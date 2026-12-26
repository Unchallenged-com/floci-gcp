package io.floci.gcp.services.iam;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.json.JsonPath;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;

@QuarkusTest
class IamServiceAccountRestIntegrationTest {

    private static final String PROJECT = "iam-sa-it";
    private static final String ACCOUNTS = "/v1/projects/" + PROJECT + "/serviceAccounts";

    private static String create(String accountId, Map<String, Object> serviceAccount) {
        given().contentType("application/json")
                .body(Map.of("accountId", accountId, "serviceAccount", serviceAccount))
                .when().post(ACCOUNTS)
                .then().statusCode(200);
        return ACCOUNTS + "/" + accountId + "@" + PROJECT + ".iam.gserviceaccount.com";
    }

    @Test
    void createWithoutDisplayNameReturnsNoDisplayName() {
        String sa = create("no-name", Map.of());

        given().when().get(sa)
                .then().statusCode(200)
                .body("$", not(hasKey("displayName")));
    }

    // hashicorp/google 8.6.0 clears display_name with a PatchServiceAccountRequest whose
    // serviceAccount omits displayName and whose updateMask names it in snake_case.
    @Test
    void patchWithSnakeCaseMaskClearsDisplayName() {
        String sa = create("clear-snake", Map.of("displayName", "Named", "description", "Kept"));

        given().contentType("application/json")
                .body(Map.of("serviceAccount", Map.of("description", "Unmasked"), "updateMask", "display_name"))
                .when().patch(sa)
                .then().statusCode(200)
                .body("$", not(hasKey("displayName")))
                .body("description", equalTo("Kept"));

        given().when().get(sa)
                .then().statusCode(200)
                .body("$", not(hasKey("displayName")))
                .body("description", equalTo("Kept"));
    }

    @Test
    void patchWithCamelCaseMaskAtTopLevelClearsDisplayName() {
        String sa = create("clear-camel", Map.of("displayName", "Named"));

        given().contentType("application/json")
                .body(Map.of("displayName", "", "updateMask", "displayName"))
                .when().patch(sa)
                .then().statusCode(200)
                .body("$", not(hasKey("displayName")));
    }

    @Test
    void recreatedAccountHasANewUniqueIdAndNoKeysOfTheDeletedAccount() {
        String sa = create("recreated", Map.of());
        String oldUniqueId = given().when().get(sa).then().statusCode(200).extract().path("uniqueId");
        String oldKeyName = given().contentType("application/json").body(Map.of())
                .when().post(sa + "/keys")
                .then().statusCode(200)
                .extract().path("name");

        given().when().delete(sa).then().statusCode(200);
        create("recreated", Map.of());

        given().when().get(sa)
                .then().statusCode(200)
                .body("uniqueId", not(equalTo(oldUniqueId)));
        given().when().get(sa + "/keys")
                .then().statusCode(200)
                .body("keys", anyOf(nullValue(), empty()));
        given().when().get("/v1/" + oldKeyName)
                .then().statusCode(404)
                .body("error.status", equalTo("NOT_FOUND"));
    }

    @Test
    void patchWithoutMaskLeavesOmittedFieldsAlone() {
        String sa = create("no-mask", Map.of("displayName", "Named", "description", "Kept"));

        given().contentType("application/json")
                .body(Map.of("serviceAccount", Map.of("description", "Changed")))
                .when().patch(sa)
                .then().statusCode(200)
                .body("displayName", equalTo("Named"))
                .body("description", equalTo("Changed"));
    }

    // https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/disable and /enable:
    // empty response bodies, and the ServiceAccount "disabled" field ("Output only. Whether the service
    // account is disabled."), which proto3 JSON omits while false.
    @Test
    void disableAndEnableToggleTheDisabledField() {
        String sa = create("toggled", Map.of());

        given().contentType("application/json").body(Map.of())
                .when().post(sa + ":disable")
                .then().statusCode(200)
                .body("$", equalTo(Map.of()));
        given().when().get(sa)
                .then().statusCode(200)
                .body("disabled", equalTo(true));

        given().contentType("application/json").body(Map.of())
                .when().post(sa + ":enable")
                .then().statusCode(200)
                .body("$", equalTo(Map.of()));
        given().when().get(sa)
                .then().statusCode(200)
                .body("$", not(hasKey("disabled")));
    }

    // "If you attempt to disable an already disabled service account, it will have no effect", and the
    // same for enable (https://docs.cloud.google.com/iam/docs/service-accounts-disable-enable).
    @Test
    void disablingOrEnablingTwiceHasNoEffect() {
        String sa = create("twice", Map.of());

        for (String method : new String[] {"disable", "disable", "enable", "enable"}) {
            given().contentType("application/json").body(Map.of())
                    .when().post(sa + ":" + method)
                    .then().statusCode(200);
        }
        given().when().get(sa)
                .then().statusCode(200)
                .body("$", not(hasKey("disabled")));
    }

    @Test
    void disableAcceptsTheWildcardProjectAndReportsAMissingAccount() {
        create("wildcard", Map.of());

        given().contentType("application/json").body(Map.of())
                .when().post("/v1/projects/-/serviceAccounts/wildcard@" + PROJECT + ".iam.gserviceaccount.com:disable")
                .then().statusCode(200);
        given().when().get(ACCOUNTS + "/wildcard@" + PROJECT + ".iam.gserviceaccount.com")
                .then().statusCode(200)
                .body("disabled", equalTo(true));
        given().contentType("application/json").body(Map.of())
                .when().post(ACCOUNTS + "/missing@" + PROJECT + ".iam.gserviceaccount.com:disable")
                .then().statusCode(404)
                .body("error.status", equalTo("NOT_FOUND"));
    }

    // https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts: "oauth2ClientId":
    // "Output only. The OAuth 2.0 client ID for the service account." Google answers it with the account's
    // unique ID, as listed service accounts show (both "103893335499797883978" in a 2024 listing).
    @Test
    void serviceAccountCarriesItsUniqueIdAsItsOAuthClientId() {
        String uniqueId = given().contentType("application/json")
                .body(Map.of("accountId", "client-id", "serviceAccount", Map.of()))
                .when().post(ACCOUNTS)
                .then().statusCode(200)
                .body("oauth2ClientId", matchesPattern("\\d{21}"))
                .extract().path("uniqueId");
        String sa = ACCOUNTS + "/client-id@" + PROJECT + ".iam.gserviceaccount.com";

        given().when().get(sa)
                .then().statusCode(200)
                .body("oauth2ClientId", equalTo(uniqueId));
        given().when().get(ACCOUNTS)
                .then().statusCode(200)
                .body("accounts.find { it.uniqueId == '" + uniqueId + "' }.oauth2ClientId", equalTo(uniqueId));
    }

    // https://docs.cloud.google.com/iam/docs/keys-create-delete: "By default, service account keys never
    // expire." Google then answers validBeforeTime 9999-12-31T23:59:59Z (253402300799 seconds in a captured
    // CreateServiceAccountKey audit entry, whose validAfterTime has whole seconds). The key file's client_id
    // is the account's client ID.
    @Test
    void createdKeyNeverExpiresAndItsKeyFileNamesTheAccountsClientId() {
        String sa = create("lasting-key", Map.of());
        String uniqueId = given().when().get(sa).then().statusCode(200).extract().path("uniqueId");

        String privateKeyData = given().contentType("application/json").body(Map.of())
                .when().post(sa + "/keys")
                .then().statusCode(200)
                .body("validBeforeTime", equalTo("9999-12-31T23:59:59Z"))
                .body("validAfterTime", matchesPattern("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z"))
                .body("privateKeyType", equalTo("TYPE_GOOGLE_CREDENTIALS_FILE"))
                .extract().path("privateKeyData");

        String keyFile = new String(Base64.getDecoder().decode(privateKeyData), StandardCharsets.UTF_8);
        assertThat(JsonPath.from(keyFile).getString("client_id"), equalTo(uniqueId));
    }

    // https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts.keys: privateKeyData
    // is "Only provided in keys.create responses", privateKeyType is "Only provided in keys.create responses,
    // not in keys.get or ListServiceAccountKey responses", and Google "never retains user-managed private keys".
    @Test
    void getAndListNeverReturnTheKeysPrivatePart() {
        String sa = create("kept-private", Map.of());
        String keyName = given().contentType("application/json").body(Map.of())
                .when().post(sa + "/keys")
                .then().statusCode(200)
                .body("$", hasKey("privateKeyData"))
                .extract().path("name");

        given().when().get("/v1/" + keyName)
                .then().statusCode(200)
                .body("$", not(hasKey("privateKeyData")))
                .body("$", not(hasKey("privateKeyType")))
                .body("validBeforeTime", equalTo("9999-12-31T23:59:59Z"));
        given().when().get(sa + "/keys")
                .then().statusCode(200)
                .body("keys", not(empty()))
                .body("keys", everyItem(not(hasKey("privateKeyData"))))
                .body("keys", everyItem(not(hasKey("privateKeyType"))));
    }
}
