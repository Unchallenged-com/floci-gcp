package io.floci.gcp.services.cloudkms;

import io.floci.gcp.services.credentials.CredentialTokenService;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;

import static io.restassured.RestAssured.given;

/** With IAM authorization disabled, the default, a credential without any binding still uses every key. */
@QuarkusTest
class CloudKmsIamDisabledIntegrationTest {

    @Inject
    CredentialTokenService tokens;

    @Test
    void anUnboundServiceAccountEncryptsWhenAuthorizationIsDisabled() {
        String location = "/v1/projects/kms-iam-disabled/locations/global";
        String token = "Bearer " + tokens.mintImpersonatedToken("app@kms-iam-disabled.iam.gserviceaccount.com",
                Instant.now().plusSeconds(300)).getTokenValue();
        given().urlEncodingEnabled(false).contentType("application/json").header("Authorization", token)
                .queryParam("keyRingId", "ring").body("{}").when().post(location + "/keyRings")
                .then().statusCode(200);
        given().urlEncodingEnabled(false).contentType("application/json").header("Authorization", token)
                .queryParam("cryptoKeyId", "key").body(Map.of("purpose", "ENCRYPT_DECRYPT"))
                .when().post(location + "/keyRings/ring/cryptoKeys").then().statusCode(200);
        given().urlEncodingEnabled(false).contentType("application/json").header("Authorization", token)
                .body(Map.of("plaintext", "c2VjcmV0")).when().post(location + "/keyRings/ring/cryptoKeys/key:encrypt")
                .then().statusCode(200);
    }
}
