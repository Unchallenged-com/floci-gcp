package io.floci.gcp.services.cloudkms;

import com.google.cloud.kms.v1.EncryptRequest;
import com.google.cloud.kms.v1.GetCryptoKeyRequest;
import com.google.cloud.kms.v1.KeyManagementServiceGrpc;
import com.google.iam.v1.Binding;
import com.google.iam.v1.GetIamPolicyRequest;
import com.google.iam.v1.IAMPolicyGrpc;
import com.google.iam.v1.Policy;
import com.google.iam.v1.SetIamPolicyRequest;
import com.google.iam.v1.TestIamPermissionsRequest;
import com.google.protobuf.ByteString;
import io.floci.gcp.services.credentials.CredentialTokenService;
import io.floci.gcp.testing.IamEnforceProfile;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.AbstractStub;
import io.grpc.stub.MetadataUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Cloud KMS in IAM enforce mode, over REST and gRPC, with emulator-issued service-account credentials. Setup
 * calls carry no credential, which enforce mode does not evaluate.
 */
@QuarkusTest
@TestProfile(IamEnforceProfile.class)
class CloudKmsIamEnforceIntegrationTest {

    @Inject
    CredentialTokenService tokens;
    @TestHTTPResource
    URI endpoint;

    private ManagedChannel channel;

    @BeforeEach
    void connect() {
        channel = ManagedChannelBuilder.forAddress(endpoint.getHost(), endpoint.getPort()).usePlaintext().build();
    }

    @AfterEach
    void close() throws InterruptedException {
        channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
    }

    @Test
    void removingTheBindingCutsTheNextEncryptOverRestAndGrpc() {
        String project = "kms-iam-" + UUID.randomUUID().toString().substring(0, 8);
        String key = createKey(project, "ring", "key");
        String caller = "app@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);

        rest(token).body(Map.of("plaintext", b64("secret"))).when().post("/v1/" + key + ":encrypt")
                .then().statusCode(403)
                .body("error.code", equalTo(403))
                .body("error.status", equalTo("PERMISSION_DENIED"))
                .body("error.message", equalTo("Permission 'cloudkms.cryptoKeyVersions.useToEncrypt' denied on "
                        + "resource '" + key + "' (or it may not exist)."));
        StatusRuntimeException denied = assertThrows(StatusRuntimeException.class, () -> grpcEncrypt(token, key));
        assertEquals(Status.Code.PERMISSION_DENIED, denied.getStatus().getCode());
        assertEquals("Permission 'cloudkms.cryptoKeyVersions.useToEncrypt' denied on resource '" + key
                + "' (or it may not exist).", denied.getStatus().getDescription());

        bindProject(project, "roles/cloudkms.cryptoKeyEncrypterDecrypter", caller);
        rest(token).body(Map.of("plaintext", b64("secret"))).when().post("/v1/" + key + ":encrypt")
                .then().statusCode(200);
        grpcEncrypt(token, key);

        bindProject(project, "roles/cloudkms.viewer", caller);
        rest(token).body(Map.of("plaintext", b64("secret"))).when().post("/v1/" + key + ":encrypt")
                .then().statusCode(403);
        assertEquals(Status.Code.PERMISSION_DENIED, assertThrows(StatusRuntimeException.class,
                () -> grpcEncrypt(token, key)).getStatus().getCode());
        rest(token).when().get("/v1/" + key).then().statusCode(200);
    }

    @Test
    void keyAndKeyRingPoliciesGrantOnlyTheKeysUnderThem() {
        String project = "kms-iam-" + UUID.randomUUID().toString().substring(0, 8);
        String key = createKey(project, "ring", "key");
        String sibling = createKey(project, "ring", "sibling");
        String elsewhere = createKey(project, "other-ring", "key");
        String caller = "app@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);

        setPolicy(key, "roles/cloudkms.cryptoKeyEncrypter", caller);
        rest(token).body(Map.of("plaintext", b64("secret"))).when().post("/v1/" + key + ":encrypt")
                .then().statusCode(200);
        rest(token).body(Map.of("plaintext", b64("secret"))).when().post("/v1/" + sibling + ":encrypt")
                .then().statusCode(403);

        String ring = key.substring(0, key.indexOf("/cryptoKeys/"));
        setPolicy(ring, "roles/cloudkms.cryptoKeyEncrypter", caller);
        grpcEncrypt(token, sibling);
        assertEquals(Status.Code.PERMISSION_DENIED, assertThrows(StatusRuntimeException.class,
                () -> grpcEncrypt(token, elsewhere)).getStatus().getCode());

        setPolicy(ring, "roles/cloudkms.viewer", caller);
        assertEquals(Status.Code.PERMISSION_DENIED, assertThrows(StatusRuntimeException.class,
                () -> grpcEncrypt(token, sibling)).getStatus().getCode());
        assertEquals(sibling, kms(token).getCryptoKey(GetCryptoKeyRequest.newBuilder().setName(sibling).build())
                .getName());
    }

    @Test
    void keyPolicyMethodsNeedTheirOwnPermissions() {
        String project = "kms-iam-" + UUID.randomUUID().toString().substring(0, 8);
        String key = createKey(project, "ring", "key");
        String caller = "app@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);

        assertEquals(Status.Code.PERMISSION_DENIED, assertThrows(StatusRuntimeException.class,
                () -> policy(token).getIamPolicy(GetIamPolicyRequest.newBuilder().setResource(key).build()))
                .getStatus().getCode());
        bindProject(project, "roles/cloudkms.viewer", caller);
        policy(token).getIamPolicy(GetIamPolicyRequest.newBuilder().setResource(key).build());
        assertEquals(Status.Code.PERMISSION_DENIED, assertThrows(StatusRuntimeException.class,
                () -> policy(token).setIamPolicy(SetIamPolicyRequest.newBuilder().setResource(key)
                        .setPolicy(Policy.newBuilder().addBindings(Binding.newBuilder()
                                .setRole("roles/cloudkms.cryptoKeyEncrypterDecrypter")
                                .addMembers("serviceAccount:" + caller))).build()))
                .getStatus().getCode());
        rest(token).body(Map.of("plaintext", b64("secret"))).when().post("/v1/" + key + ":encrypt")
                .then().statusCode(403);
        assertEquals(List.of("cloudkms.cryptoKeys.get"), policy(token).testIamPermissions(
                TestIamPermissionsRequest.newBuilder().setResource(key).addPermissions("cloudkms.cryptoKeys.get")
                        .addPermissions("cloudkms.cryptoKeyVersions.useToDecrypt").build()).getPermissionsList());
    }

    @Test
    void creatingAKeyRingNeedsThePermissionOnTheProject() {
        String project = "kms-iam-" + UUID.randomUUID().toString().substring(0, 8);
        String caller = "admin@" + project + ".iam.gserviceaccount.com";
        String token = token(caller);
        String location = "/v1/projects/" + project + "/locations/global";

        rest(token).queryParam("keyRingId", "ring").body("{}").when().post(location + "/keyRings")
                .then().statusCode(403)
                .body("error.message", equalTo("Permission 'cloudkms.keyRings.create' denied on resource 'projects/"
                        + project + "/locations/global' (or it may not exist)."));
        rest(null).when().get(location + "/keyRings/ring").then().statusCode(404);

        bindProject(project, "roles/cloudkms.admin", caller);
        rest(token).queryParam("keyRingId", "ring").body("{}").when().post(location + "/keyRings")
                .then().statusCode(200);
    }

    private String token(String email) {
        return "Bearer " + tokens.mintImpersonatedToken(email, Instant.now().plusSeconds(300)).getTokenValue();
    }

    private static RequestSpecification rest(String token) {
        RequestSpecification request = given().urlEncodingEnabled(false).contentType("application/json");
        return token == null ? request : request.header("Authorization", token);
    }

    private static String b64(String text) {
        return Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String createKey(String project, String ring, String key) {
        String location = "/v1/projects/" + project + "/locations/global";
        rest(null).queryParam("keyRingId", ring).body("{}").when().post(location + "/keyRings");
        return rest(null).queryParam("cryptoKeyId", key).body(Map.of("purpose", "ENCRYPT_DECRYPT"))
                .when().post(location + "/keyRings/" + ring + "/cryptoKeys")
                .then().statusCode(200).extract().path("name");
    }

    /** Replaces the project's policy with one binding, as a defender's policy edit does. */
    private static void bindProject(String project, String role, String member) {
        rest(null).body(Map.of("policy", Map.of("bindings", List.of(Map.of("role", role,
                        "members", List.of("serviceAccount:" + member)))), "updateMask", "bindings,etag"))
                .when().post("/v1/projects/" + project + ":setIamPolicy").then().statusCode(200);
    }

    private void setPolicy(String resource, String role, String member) {
        IAMPolicyGrpc.newBlockingStub(channel).withDeadlineAfter(10, TimeUnit.SECONDS)
                .setIamPolicy(SetIamPolicyRequest.newBuilder().setResource(resource)
                        .setPolicy(Policy.newBuilder().addBindings(Binding.newBuilder().setRole(role)
                                .addMembers("serviceAccount:" + member))).build());
    }

    private void grpcEncrypt(String token, String key) {
        kms(token).encrypt(EncryptRequest.newBuilder().setName(key)
                .setPlaintext(ByteString.copyFromUtf8("secret")).build());
    }

    private KeyManagementServiceGrpc.KeyManagementServiceBlockingStub kms(String token) {
        return authorized(KeyManagementServiceGrpc.newBlockingStub(channel), token);
    }

    private IAMPolicyGrpc.IAMPolicyBlockingStub policy(String token) {
        return authorized(IAMPolicyGrpc.newBlockingStub(channel), token);
    }

    private static <S extends AbstractStub<S>> S authorized(S stub, String token) {
        Metadata headers = new Metadata();
        headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), token);
        return stub.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(headers))
                .withDeadlineAfter(10, TimeUnit.SECONDS);
    }
}
