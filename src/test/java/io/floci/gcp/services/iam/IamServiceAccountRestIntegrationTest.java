package io.floci.gcp.services.iam;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.json.JsonPath;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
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
import static org.hamcrest.Matchers.startsWith;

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

    // Google's key IDs are 40 hexadecimal characters, as in every example of
    // https://docs.cloud.google.com/iam/docs/keys-list-get ("c97cc34494c07c9b483701f28368f20145b9ef97").
    // https://docs.cloud.google.com/iam/docs/keys-create-delete shows the key file with
    // "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs" and "client_x509_cert_url":
    // "https://www.googleapis.com/robot/v1/metadata/x509/SERVICE_ACCOUNT_EMAIL", the email URL-encoded in real files.
    @Test
    void createdKeyHasAFortyHexIdAndAKeyFileWithGooglesCertificateUrls() {
        String sa = create("key-file-urls", Map.of());

        JsonPath created = given().contentType("application/json").body(Map.of())
                .when().post(sa + "/keys")
                .then().statusCode(200)
                .body("name", matchesPattern(".*/keys/[0-9a-f]{40}"))
                .extract().jsonPath();

        String name = created.getString("name");
        JsonPath keyFile = JsonPath.from(decode(created.getString("privateKeyData")));
        assertThat(keyFile.getString("private_key_id"), equalTo(name.substring(name.lastIndexOf('/') + 1)));
        assertThat(keyFile.getString("auth_provider_x509_cert_url"),
                equalTo("https://www.googleapis.com/oauth2/v1/certs"));
        assertThat(keyFile.getString("client_x509_cert_url"), equalTo(
                "https://www.googleapis.com/robot/v1/metadata/x509/key-file-urls%40" + PROJECT + ".iam.gserviceaccount.com"));
    }

    // https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts.keys: publicKeyData is "Only
    // provided in keys.get responses", and keys.get's publicKeyType defaults to "TYPE_NONE, which means that the
    // public key is not returned".
    @Test
    void publicKeyDataComesOnlyFromGetWithAPublicKeyType() {
        String sa = create("no-public-data", Map.of());
        String keyName = given().contentType("application/json").body(Map.of())
                .when().post(sa + "/keys")
                .then().statusCode(200)
                .body("$", not(hasKey("publicKeyData")))
                .extract().path("name");

        given().when().get(sa + "/keys")
                .then().statusCode(200)
                .body("keys", not(empty()))
                .body("keys", everyItem(not(hasKey("publicKeyData"))));
        given().when().get("/v1/" + keyName)
                .then().statusCode(200)
                .body("$", not(hasKey("publicKeyData")));
        given().queryParam("publicKeyType", "TYPE_NONE").when().get("/v1/" + keyName)
                .then().statusCode(200)
                .body("$", not(hasKey("publicKeyData")));
    }

    // https://docs.cloud.google.com/iam/docs/keys-list-get: "Use TYPE_X509_PEM_FILE for X.509 PEM format or
    // TYPE_RAW_PUBLIC_KEY for the raw public key"; its example answers a certificate ("LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0t")
    // with validBeforeTime "9999-12-31T23:59:59Z", the notAfter RFC 5280 (4.1.2.5) gives a certificate that does not
    // expire.
    @Test
    void getReturnsThePublicKeyAsAnX509CertificateOrARawKey() throws Exception {
        String sa = create("public-data", Map.of());
        JsonPath created = given().contentType("application/json").body(Map.of())
                .when().post(sa + "/keys")
                .then().statusCode(200)
                .extract().jsonPath();
        String keyName = created.getString("name");
        String privatePem = JsonPath.from(decode(created.getString("privateKeyData"))).getString("private_key");
        PrivateKey privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pemBody(privatePem)));

        String certificatePem = decode(given().queryParam("publicKeyType", "TYPE_X509_PEM_FILE")
                .when().get("/v1/" + keyName)
                .then().statusCode(200)
                .extract().path("publicKeyData"));
        assertThat(certificatePem, startsWith("-----BEGIN CERTIFICATE-----\n"));
        X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certificatePem.getBytes(StandardCharsets.US_ASCII)));
        assertThat(certificate.getNotBefore().toInstant(), equalTo(Instant.parse(created.getString("validAfterTime"))));
        assertThat(certificate.getNotAfter().toInstant(), equalTo(Instant.parse("9999-12-31T23:59:59Z")));
        assertThat(pairs(privateKey, certificate.getPublicKey()), equalTo(true));

        String rawPem = decode(given().queryParam("publicKeyType", "TYPE_RAW_PUBLIC_KEY")
                .when().get("/v1/" + keyName)
                .then().statusCode(200)
                .extract().path("publicKeyData"));
        assertThat(rawPem, startsWith("-----BEGIN PUBLIC KEY-----\n"));
        PublicKey raw = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(pemBody(rawPem)));
        assertThat(raw, equalTo(certificate.getPublicKey()));
    }

    @Test
    void getRefusesAnUnknownPublicKeyType() {
        String sa = create("bad-public-type", Map.of());
        String keyName = given().contentType("application/json").body(Map.of())
                .when().post(sa + "/keys")
                .then().statusCode(200)
                .extract().path("name");

        given().queryParam("publicKeyType", "TYPE_PEM").when().get("/v1/" + keyName)
                .then().statusCode(400)
                .body("error.status", equalTo("INVALID_ARGUMENT"));
    }

    private static String decode(String base64) {
        return new String(Base64.getDecoder().decode(base64), StandardCharsets.UTF_8);
    }

    private static byte[] pemBody(String pem) {
        return Base64.getMimeDecoder().decode(pem.replaceAll("-----[A-Z ]+-----", ""));
    }

    private static boolean pairs(PrivateKey privateKey, PublicKey publicKey) throws Exception {
        byte[] data = "payload".getBytes(StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(privateKey);
        signer.update(data);
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(publicKey);
        verifier.update(data);
        return verifier.verify(signer.sign());
    }
}
