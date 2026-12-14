package io.floci.gcp.services.cloudkms;

import com.google.cloud.kms.v1.AsymmetricDecryptRequest;
import com.google.cloud.kms.v1.AsymmetricSignRequest;
import com.google.cloud.kms.v1.CreateCryptoKeyRequest;
import com.google.cloud.kms.v1.CreateCryptoKeyVersionRequest;
import com.google.cloud.kms.v1.CreateImportJobRequest;
import com.google.cloud.kms.v1.CreateKeyRingRequest;
import com.google.cloud.kms.v1.CryptoKey;
import com.google.cloud.kms.v1.CryptoKeyVersion;
import com.google.cloud.kms.v1.DecryptRequest;
import com.google.cloud.kms.v1.DestroyCryptoKeyVersionRequest;
import com.google.cloud.kms.v1.EncryptRequest;
import com.google.cloud.kms.v1.GenerateRandomBytesRequest;
import com.google.cloud.kms.v1.GetCryptoKeyRequest;
import com.google.cloud.kms.v1.GetCryptoKeyVersionRequest;
import com.google.cloud.kms.v1.GetImportJobRequest;
import com.google.cloud.kms.v1.GetKeyRingRequest;
import com.google.cloud.kms.v1.GetPublicKeyRequest;
import com.google.cloud.kms.v1.ImportCryptoKeyVersionRequest;
import com.google.cloud.kms.v1.KeyManagementServiceGrpc;
import com.google.cloud.kms.v1.ListCryptoKeyVersionsRequest;
import com.google.cloud.kms.v1.ListCryptoKeysRequest;
import com.google.cloud.kms.v1.ListImportJobsRequest;
import com.google.cloud.kms.v1.ListKeyRingsRequest;
import com.google.cloud.kms.v1.MacSignRequest;
import com.google.cloud.kms.v1.MacVerifyRequest;
import com.google.cloud.kms.v1.RawEncryptRequest;
import com.google.cloud.kms.v1.RestoreCryptoKeyVersionRequest;
import com.google.cloud.kms.v1.UpdateCryptoKeyPrimaryVersionRequest;
import com.google.cloud.kms.v1.UpdateCryptoKeyRequest;
import com.google.cloud.kms.v1.UpdateCryptoKeyVersionRequest;
import com.google.protobuf.Message;
import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.core.common.JacksonConfig;
import io.floci.gcp.core.common.ProtoJson;
import io.floci.gcp.services.iam.IamResourceHierarchy;
import io.floci.gcp.services.iam.IamRoleCatalog;
import io.floci.gcp.services.iam.authorization.IamAuthorizationRegistry;
import io.floci.gcp.services.iam.authorization.IamOperation;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import jakarta.ws.rs.Path;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class CloudKmsIamAuthorizationAdapterServiceTest {
    private static final String PROJECT = "projects/test";
    private static final String LOCATION = PROJECT + "/locations/global";
    private static final String RING = LOCATION + "/keyRings/ring";
    private static final String KEY = RING + "/cryptoKeys/key";
    private static final String VERSION = KEY + "/cryptoKeyVersions/1";
    private static final String JOB = RING + "/importJobs/job";

    private final CloudKmsIamAuthorizationAdapter adapter = new CloudKmsIamAuthorizationAdapter();
    private final ObjectMapper mapper = JacksonConfig.jsonMapper();

    /** The gRPC request of each served method, the REST handler serving it, its permission and its target. */
    private record Served(Message request, String handler, String permission, String target) {
    }

    private static Map<String, Served> served() {
        Map<String, Served> served = new LinkedHashMap<>();
        served.put("CreateKeyRing", new Served(CreateKeyRingRequest.newBuilder().setParent(LOCATION)
                .setKeyRingId("ring").build(), "createKeyRing", "cloudkms.keyRings.create", LOCATION));
        served.put("ListKeyRings", new Served(ListKeyRingsRequest.newBuilder().setParent(LOCATION).build(),
                "listKeyRings", "cloudkms.keyRings.list", LOCATION));
        served.put("GetKeyRing", new Served(GetKeyRingRequest.newBuilder().setName(RING).build(),
                "getKeyRing", "cloudkms.keyRings.get", RING));
        served.put("CreateCryptoKey", new Served(CreateCryptoKeyRequest.newBuilder().setParent(RING)
                .setCryptoKeyId("key").build(), "createCryptoKey", "cloudkms.cryptoKeys.create", RING));
        served.put("ListCryptoKeys", new Served(ListCryptoKeysRequest.newBuilder().setParent(RING).build(),
                "listCryptoKeys", "cloudkms.cryptoKeys.list", RING));
        served.put("GetCryptoKey", new Served(GetCryptoKeyRequest.newBuilder().setName(KEY).build(),
                "getCryptoKey", "cloudkms.cryptoKeys.get", KEY));
        served.put("UpdateCryptoKey", new Served(UpdateCryptoKeyRequest.newBuilder()
                .setCryptoKey(CryptoKey.newBuilder().setName(KEY)).build(),
                "updateCryptoKey", "cloudkms.cryptoKeys.update", KEY));
        served.put("UpdateCryptoKeyPrimaryVersion", new Served(UpdateCryptoKeyPrimaryVersionRequest.newBuilder()
                .setName(KEY).setCryptoKeyVersionId("1").build(),
                "updatePrimaryVersion", "cloudkms.cryptoKeys.update", KEY));
        served.put("CreateCryptoKeyVersion", new Served(CreateCryptoKeyVersionRequest.newBuilder().setParent(KEY)
                .build(), "createCryptoKeyVersion", "cloudkms.cryptoKeyVersions.create", KEY));
        served.put("ListCryptoKeyVersions", new Served(ListCryptoKeyVersionsRequest.newBuilder().setParent(KEY)
                .build(), "listCryptoKeyVersions", "cloudkms.cryptoKeyVersions.list", KEY));
        served.put("GetCryptoKeyVersion", new Served(GetCryptoKeyVersionRequest.newBuilder().setName(VERSION)
                .build(), "getCryptoKeyVersion", "cloudkms.cryptoKeyVersions.get", VERSION));
        served.put("UpdateCryptoKeyVersion", new Served(UpdateCryptoKeyVersionRequest.newBuilder()
                .setCryptoKeyVersion(CryptoKeyVersion.newBuilder().setName(VERSION)).build(),
                "updateCryptoKeyVersion", "cloudkms.cryptoKeyVersions.update", VERSION));
        served.put("DestroyCryptoKeyVersion", new Served(DestroyCryptoKeyVersionRequest.newBuilder()
                .setName(VERSION).build(), "destroyCryptoKeyVersion", "cloudkms.cryptoKeyVersions.destroy", VERSION));
        served.put("RestoreCryptoKeyVersion", new Served(RestoreCryptoKeyVersionRequest.newBuilder()
                .setName(VERSION).build(), "restoreCryptoKeyVersion", "cloudkms.cryptoKeyVersions.restore", VERSION));
        served.put("GetPublicKey", new Served(GetPublicKeyRequest.newBuilder().setName(VERSION).build(),
                "getPublicKey", "cloudkms.cryptoKeyVersions.viewPublicKey", VERSION));
        served.put("CreateImportJob", new Served(CreateImportJobRequest.newBuilder().setParent(RING)
                .setImportJobId("job").build(), "createImportJob", "cloudkms.importJobs.create", RING));
        served.put("ListImportJobs", new Served(ListImportJobsRequest.newBuilder().setParent(RING).build(),
                "listImportJobs", "cloudkms.importJobs.list", RING));
        served.put("GetImportJob", new Served(GetImportJobRequest.newBuilder().setName(JOB).build(),
                "getImportJob", "cloudkms.importJobs.get", JOB));
        served.put("Encrypt", new Served(EncryptRequest.newBuilder().setName(KEY).build(),
                "encrypt", "cloudkms.cryptoKeyVersions.useToEncrypt", KEY));
        served.put("Decrypt", new Served(DecryptRequest.newBuilder().setName(KEY).build(),
                "decrypt", "cloudkms.cryptoKeyVersions.useToDecrypt", KEY));
        served.put("AsymmetricSign", new Served(AsymmetricSignRequest.newBuilder().setName(VERSION).build(),
                "asymmetricSign", "cloudkms.cryptoKeyVersions.useToSign", VERSION));
        served.put("AsymmetricDecrypt", new Served(AsymmetricDecryptRequest.newBuilder().setName(VERSION).build(),
                "asymmetricDecrypt", "cloudkms.cryptoKeyVersions.useToDecrypt", VERSION));
        served.put("MacSign", new Served(MacSignRequest.newBuilder().setName(VERSION).build(),
                "macSign", "cloudkms.cryptoKeyVersions.useToSign", VERSION));
        served.put("MacVerify", new Served(MacVerifyRequest.newBuilder().setName(VERSION).build(),
                "macVerify", "cloudkms.cryptoKeyVersions.useToVerify", VERSION));
        served.put("GenerateRandomBytes", new Served(GenerateRandomBytesRequest.newBuilder().setLocation(LOCATION)
                .build(), "generateRandomBytes", "cloudkms.locations.generateRandomBytes", LOCATION));
        return served;
    }

    private static Map<String, String> path(String target) {
        String[] parts = target.split("/");
        Map<String, String> path = new LinkedHashMap<>();
        path.put("project", parts[1]);
        path.put("location", parts[3]);
        if (parts.length > 5) {
            path.put("keyRing", parts[5]);
        }
        if (parts.length > 7) {
            path.put(parts[6].equals("importJobs") ? "importJob" : "cryptoKey", parts[7]);
        }
        if (parts.length > 9) {
            path.put("version", parts[9]);
        }
        return path;
    }

    @Test
    void everyRestHandlerAndServedGrpcMethodHasTheSamePermissionAndTarget() {
        Map<String, Served> served = served();
        Set<String> restMethods = Arrays.stream(CloudKmsHttpController.class.getDeclaredMethods())
                .filter(method -> method.isAnnotationPresent(Path.class)).map(Method::getName)
                .collect(Collectors.toSet());
        Set<String> grpcMethods = Arrays.stream(CloudKmsController.class.getDeclaredMethods())
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .map(method -> Character.toUpperCase(method.getName().charAt(0)) + method.getName().substring(1))
                .collect(Collectors.toSet());
        grpcMethods.retainAll(KeyManagementServiceGrpc.getServiceDescriptor().getMethods()
                .stream().map(method -> method.getBareMethodName()).collect(Collectors.toSet()));
        // ImportCryptoKeyVersion checks more than one resource: importNeedsCreateOnTheKeyAndUseToImportOnTheImportJob.
        Set<String> grpcExpected = new HashSet<>(served.keySet());
        grpcExpected.add("ImportCryptoKeyVersion");
        Set<String> restExpected = served.values().stream().map(Served::handler).collect(Collectors.toSet());
        restExpected.add("importCryptoKeyVersion");
        assertEquals(grpcExpected, grpcMethods);
        assertEquals(restExpected, restMethods);
        served.forEach((method, expected) -> {
            IamOperation grpc = adapter.grpcOperation(method, expected.request());
            try {
                assertEquals(grpc, adapter.grpcOperation(method, mapper.readTree(ProtoJson.print(expected.request()))));
            } catch (Exception failure) {
                fail("Failed to normalize " + method, failure);
            }
            assertEquals(grpc, adapter.restOperation(expected.handler(), path(expected.target()),
                    mapper.createObjectNode()), method);
            List<IamPermissionCheck> checks = adapter.checks(grpc);
            assertEquals(1, checks.size(), method);
            assertEquals(expected.permission(), checks.getFirst().permission(), method);
            assertEquals(expected.target(), checks.getFirst().resource().name(), method);
            assertEquals(PROJECT, checks.getFirst().resource().projectResource(), method);
        });
    }

    @Test
    void importNeedsCreateOnTheKeyAndUseToImportOnTheImportJob() throws Exception {
        ImportCryptoKeyVersionRequest request = ImportCryptoKeyVersionRequest.newBuilder()
                .setParent(KEY).setImportJob(JOB).build();
        IamOperation grpc = adapter.grpcOperation("ImportCryptoKeyVersion", request);
        assertEquals(grpc, adapter.restOperation("importCryptoKeyVersion", path(KEY),
                mapper.readTree("{\"importJob\":\"" + JOB + "\"}")));
        assertEquals(List.of("cloudkms.cryptoKeyVersions.create " + KEY, "cloudkms.importJobs.useToImport " + JOB),
                adapter.checks(grpc).stream().map(check -> check.permission() + " " + check.resource().name()).toList());

        IamOperation reimport = adapter.grpcOperation("ImportCryptoKeyVersion",
                request.toBuilder().setCryptoKeyVersion(VERSION).build());
        assertEquals(reimport, adapter.restOperation("importCryptoKeyVersion", path(KEY), mapper.readTree(
                "{\"importJob\":\"" + JOB + "\",\"cryptoKeyVersion\":\"" + VERSION + "\"}")));
        assertEquals(List.of("cloudkms.cryptoKeyVersions.create " + KEY, "cloudkms.importJobs.useToImport " + JOB,
                        "cloudkms.cryptoKeyVersions.update " + VERSION),
                adapter.checks(reimport).stream().map(check -> check.permission() + " " + check.resource().name())
                        .toList());
    }

    @Test
    void encryptAndDecryptCheckTheVersionWhenTheyNameOne() {
        assertEquals(VERSION, adapter.checks(adapter.grpcOperation("Encrypt",
                EncryptRequest.newBuilder().setName(VERSION).build())).getFirst().resource().name());
        assertEquals(VERSION, adapter.checks(adapter.restOperation("encrypt", path(VERSION),
                mapper.createObjectNode())).getFirst().resource().name());
    }

    @Test
    void keysAndImportJobsInheritTheirKeyRingsPolicyAndVersionsTheirKeys() {
        IamResourceHierarchy hierarchy = new IamResourceHierarchy();
        assertEquals(List.of(RING, PROJECT), hierarchy.policyResourcesFor(adapter.requireResource(RING)));
        assertEquals(List.of(KEY, RING, PROJECT), hierarchy.policyResourcesFor(adapter.requireResource(KEY)));
        assertEquals(List.of(KEY, RING, PROJECT), hierarchy.policyResourcesFor(adapter.requireResource(VERSION)));
        assertEquals(List.of(JOB, RING, PROJECT), hierarchy.policyResourcesFor(adapter.requireResource(JOB)));
        assertEquals(List.of(PROJECT), hierarchy.policyResourcesFor(
                adapter.checks(new IamOperation("ListKeyRings", LOCATION)).getFirst().resource()));
        assertEquals("cloudkms.googleapis.com/CryptoKeyVersion", adapter.requireResource(VERSION).type());
        assertEquals("cloudkms.googleapis.com/CryptoKey", adapter.requireResource(KEY).type());
        assertEquals("cloudkms.googleapis.com/KeyRing", adapter.requireResource(RING).type());
        assertEquals("cloudkms.googleapis.com/ImportJob", adapter.requireResource(JOB).type());
    }

    @Test
    void policyMethodsCheckTheResourcesOwnPolicyPermissionsAndNeverAVersion() {
        assertEquals("cloudkms.keyRings.getIamPolicy",
                adapter.checks(new IamOperation("GetIamPolicy", RING)).getFirst().permission());
        assertEquals("cloudkms.cryptoKeys.setIamPolicy",
                adapter.checks(new IamOperation("SetIamPolicy", KEY)).getFirst().permission());
        assertEquals("cloudkms.importJobs.getIamPolicy",
                adapter.checks(new IamOperation("GetIamPolicy", JOB)).getFirst().permission());
        assertEquals(List.of(), adapter.checks(new IamOperation("TestIamPermissions", KEY)));
        assertTrue(adapter.supportsIamPolicyMethod("SetIamPolicy", KEY));
        assertFalse(adapter.supportsIamPolicyMethod("SetIamPolicy", VERSION));
        assertThrows(GcpException.class, () -> adapter.checks(new IamOperation("GetIamPolicy", VERSION)));
    }

    @Test
    void theDenialNamesThePermissionAndTheResourceAsCloudKmsDoes() {
        IamPermissionCheck check = adapter.checks(new IamOperation("Encrypt", KEY)).getFirst();
        GcpException denied = adapter.permissionDenied(check);
        assertEquals(403, denied.getHttpStatus());
        assertEquals("Permission 'cloudkms.cryptoKeyVersions.useToEncrypt' denied on resource '" + KEY
                + "' (or it may not exist).", denied.getMessage());
    }

    @Test
    void predefinedAndBasicRolesGrantOnlyTheirDeclaredPermissions() {
        IamRoleCatalog catalog = new IamRoleCatalog(new IamAuthorizationRegistry(List.of(adapter)));
        for (String role : List.of("roles/cloudkms.cryptoKeyEncrypterDecrypter", "roles/cloudkms.cryptoOperator",
                "roles/owner")) {
            assertTrue(catalog.grants(role, "cloudkms.cryptoKeyVersions.useToEncrypt"), role);
            assertTrue(catalog.grants(role, "cloudkms.cryptoKeyVersions.useToDecrypt"), role);
        }
        for (String role : List.of("roles/cloudkms.admin", "roles/cloudkms.viewer", "roles/editor", "roles/viewer")) {
            assertFalse(catalog.grants(role, "cloudkms.cryptoKeyVersions.useToEncrypt"), role);
            assertFalse(catalog.grants(role, "cloudkms.cryptoKeyVersions.useToDecrypt"), role);
            assertTrue(catalog.grants(role, "cloudkms.cryptoKeys.get"), role);
        }
        assertTrue(catalog.grants("roles/cloudkms.cryptoKeyEncrypter", "cloudkms.cryptoKeyVersions.useToEncrypt"));
        assertFalse(catalog.grants("roles/cloudkms.cryptoKeyEncrypter", "cloudkms.cryptoKeyVersions.useToDecrypt"));
        assertTrue(catalog.grants("roles/cloudkms.admin", "cloudkms.cryptoKeys.setIamPolicy"));
        assertFalse(catalog.grants("roles/editor", "cloudkms.cryptoKeys.setIamPolicy"));
        assertFalse(catalog.grants("roles/editor", "cloudkms.cryptoKeyVersions.destroy"));
        assertTrue(catalog.grants("roles/owner", "cloudkms.cryptoKeyVersions.destroy"));
        assertTrue(catalog.grants("roles/cloudkms.importer", "cloudkms.importJobs.useToImport"));
        assertFalse(catalog.grants("roles/cloudkms.importer", "cloudkms.cryptoKeyVersions.create"));
        assertTrue(catalog.grants("roles/cloudkms.verifier", "cloudkms.cryptoKeyVersions.viewPublicKey"));
        assertFalse(catalog.grants("roles/cloudkms.verifier", "cloudkms.cryptoKeyVersions.useToSign"));
    }

    @Test
    void unknownOperationsAndResourcesFailClosed() {
        assertThrows(GcpException.class, () -> adapter.checks(new IamOperation("Unknown", KEY)));
        assertThrows(GcpException.class, () -> adapter.grpcOperation("RawEncrypt",
                RawEncryptRequest.newBuilder().setName(VERSION).build()));
        for (String resource : List.of(PROJECT, LOCATION, KEY + "/extra", RING + "/other/x")) {
            assertTrue(adapter.resource(resource).isEmpty(), resource);
        }
        assertThrows(GcpException.class, () -> adapter.checks(new IamOperation("Encrypt", RING)));
        assertThrows(GcpException.class, () -> adapter.checks(new IamOperation("ListKeyRings", RING)));
    }
}
