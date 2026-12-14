package io.floci.gcp.services.cloudkms;

import com.google.cloud.kms.v1.AsymmetricDecryptRequest;
import com.google.cloud.kms.v1.AsymmetricSignRequest;
import com.google.cloud.kms.v1.CreateCryptoKeyRequest;
import com.google.cloud.kms.v1.CreateCryptoKeyVersionRequest;
import com.google.cloud.kms.v1.CreateImportJobRequest;
import com.google.cloud.kms.v1.CreateKeyRingRequest;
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
import com.google.cloud.kms.v1.RestoreCryptoKeyVersionRequest;
import com.google.cloud.kms.v1.UpdateCryptoKeyPrimaryVersionRequest;
import com.google.cloud.kms.v1.UpdateCryptoKeyRequest;
import com.google.cloud.kms.v1.UpdateCryptoKeyVersionRequest;
import com.google.protobuf.Message;
import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.core.common.JsonNodes;
import io.floci.gcp.core.common.ProtoJson;
import io.floci.gcp.services.iam.IamResource;
import io.floci.gcp.services.iam.authorization.IamAuthorizationAdapter;
import io.floci.gcp.services.iam.authorization.IamOperation;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import io.grpc.MethodDescriptor;
import jakarta.enterprise.context.ApplicationScoped;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Cloud KMS key rings, keys, key versions and import jobs, over REST, gRPC and the shared IAM policy gRPC mixin.
 * Each method checks the permission its REST reference names on the resource it names
 * (https://docs.cloud.google.com/kms/docs/reference/rest), the permissions the Cloud KMS audit logging page lists
 * where the reference names none (https://docs.cloud.google.com/kms/docs/audit-logging), and
 * {@code cloudkms.locations.generateRandomBytes} on the location
 * (https://docs.cloud.google.com/kms/docs/generate-random). A key and an import job inherit their key ring's
 * policy; a key version has no policy of its own and inherits its key's
 * (https://docs.cloud.google.com/kms/docs/reference/permissions-and-roles).
 */
@ApplicationScoped
public class CloudKmsIamAuthorizationAdapter implements IamAuthorizationAdapter {
    private static final String SERVICE = "cloudkms.googleapis.com";
    private static final String GRPC_SERVICE = "google.cloud.kms.v1.KeyManagementService";
    private static final String SEGMENT = "[^/:]+";
    private static final Pattern LOCATION = Pattern.compile("projects/" + SEGMENT + "/locations/" + SEGMENT);
    private static final Pattern NAME = Pattern.compile("(" + LOCATION.pattern() + "/keyRings/" + SEGMENT + ")"
            + "(?:/(cryptoKeys|importJobs)/(" + SEGMENT + ")(?:/cryptoKeyVersions/(" + SEGMENT + "))?)?");
    private static final Set<String> POLICY_METHODS = Set.of("GetIamPolicy", "SetIamPolicy", "TestIamPermissions");

    private static final Set<String> VIEWER = Set.of(
            "cloudkms.keyRings.get", "cloudkms.keyRings.list", "cloudkms.keyRings.getIamPolicy",
            "cloudkms.cryptoKeys.get", "cloudkms.cryptoKeys.list", "cloudkms.cryptoKeys.getIamPolicy",
            "cloudkms.cryptoKeyVersions.get", "cloudkms.cryptoKeyVersions.list",
            "cloudkms.importJobs.get", "cloudkms.importJobs.list", "cloudkms.importJobs.getIamPolicy",
            "cloudkms.locations.generateRandomBytes");
    private static final Set<String> EDITOR = union(VIEWER, Set.of(
            "cloudkms.keyRings.create", "cloudkms.cryptoKeys.create", "cloudkms.cryptoKeys.update",
            "cloudkms.cryptoKeyVersions.create", "cloudkms.cryptoKeyVersions.update",
            "cloudkms.importJobs.create", "cloudkms.importJobs.useToImport"));
    private static final Set<String> ADMIN = union(EDITOR, Set.of(
            "cloudkms.keyRings.setIamPolicy", "cloudkms.cryptoKeys.setIamPolicy", "cloudkms.importJobs.setIamPolicy",
            "cloudkms.cryptoKeyVersions.destroy", "cloudkms.cryptoKeyVersions.restore"));
    private static final Set<String> CRYPTO_OPERATOR = Set.of(
            "cloudkms.cryptoKeyVersions.useToEncrypt", "cloudkms.cryptoKeyVersions.useToDecrypt",
            "cloudkms.cryptoKeyVersions.useToSign", "cloudkms.cryptoKeyVersions.useToVerify",
            "cloudkms.cryptoKeyVersions.viewPublicKey", "cloudkms.locations.generateRandomBytes");
    private static final Set<String> OWNER = union(ADMIN, CRYPTO_OPERATOR);

    @Override
    public String serviceName() {
        return "cloudkms";
    }

    @Override
    public Set<Class<?>> restControllers() {
        return Set.of(CloudKmsHttpController.class);
    }

    @Override
    public Set<String> grpcServices() {
        return Set.of(GRPC_SERVICE);
    }

    @Override
    public IamOperation restOperation(String method, Map<String, String> path, JsonNode body) {
        String target = "projects/" + path.get("project") + "/locations/" + path.get("location");
        if (path.containsKey("keyRing")) {
            target += "/keyRings/" + path.get("keyRing");
        }
        if (path.containsKey("importJob")) {
            target += "/importJobs/" + path.get("importJob");
        }
        if (path.containsKey("cryptoKey")) {
            target += "/cryptoKeys/" + path.get("cryptoKey");
        }
        if (path.containsKey("version")) {
            target += "/cryptoKeyVersions/" + path.get("version");
        }
        String operation = method.equals("updatePrimaryVersion") ? "UpdateCryptoKeyPrimaryVersion"
                : Character.toUpperCase(method.charAt(0)) + method.substring(1);
        if (operation.equals("ImportCryptoKeyVersion")) {
            return importOperation(target, JsonNodes.text(body.path("importJob"), ""),
                    JsonNodes.text(body.path("cryptoKeyVersion"), ""));
        }
        return new IamOperation(operation, target);
    }

    @Override
    public IamOperation grpcOperation(String method, JsonNode request) {
        MethodDescriptor<?, ?> descriptor = KeyManagementServiceGrpc.getServiceDescriptor().getMethods().stream()
                .filter(candidate -> candidate.getBareMethodName().equals(method)).findFirst()
                .orElseThrow(() -> unsupported("operation " + method));
        if (!(descriptor.getRequestMarshaller() instanceof MethodDescriptor.PrototypeMarshaller<?> marshaller)
                || !(marshaller.getMessagePrototype() instanceof Message prototype)) {
            throw unsupported("operation " + method);
        }
        return grpcOperation(method, ProtoJson.merge(request.toString(), prototype.newBuilderForType()).build());
    }

    @Override
    public IamOperation grpcOperation(String method, Message request) {
        if (request instanceof ImportCryptoKeyVersionRequest value) {
            return importOperation(value.getParent(), value.getImportJob(), value.getCryptoKeyVersion());
        }
        String target = switch (request) {
            case CreateKeyRingRequest value -> value.getParent();
            case ListKeyRingsRequest value -> value.getParent();
            case GetKeyRingRequest value -> value.getName();
            case CreateCryptoKeyRequest value -> value.getParent();
            case ListCryptoKeysRequest value -> value.getParent();
            case GetCryptoKeyRequest value -> value.getName();
            case UpdateCryptoKeyRequest value -> value.getCryptoKey().getName();
            case UpdateCryptoKeyPrimaryVersionRequest value -> value.getName();
            case CreateCryptoKeyVersionRequest value -> value.getParent();
            case ListCryptoKeyVersionsRequest value -> value.getParent();
            case GetCryptoKeyVersionRequest value -> value.getName();
            case UpdateCryptoKeyVersionRequest value -> value.getCryptoKeyVersion().getName();
            case DestroyCryptoKeyVersionRequest value -> value.getName();
            case RestoreCryptoKeyVersionRequest value -> value.getName();
            case GetPublicKeyRequest value -> value.getName();
            case CreateImportJobRequest value -> value.getParent();
            case ListImportJobsRequest value -> value.getParent();
            case GetImportJobRequest value -> value.getName();
            case EncryptRequest value -> value.getName();
            case DecryptRequest value -> value.getName();
            case AsymmetricSignRequest value -> value.getName();
            case AsymmetricDecryptRequest value -> value.getName();
            case MacSignRequest value -> value.getName();
            case MacVerifyRequest value -> value.getName();
            case GenerateRandomBytesRequest value -> value.getLocation();
            default -> throw unsupported("operation " + method);
        };
        return new IamOperation(method, target);
    }

    @Override
    public List<IamPermissionCheck> checks(IamOperation operation) {
        if (POLICY_METHODS.contains(operation.name())) {
            return policyChecks(operation);
        }
        String permission = switch (operation.name()) {
            case "CreateKeyRing" -> "cloudkms.keyRings.create";
            case "ListKeyRings" -> "cloudkms.keyRings.list";
            case "GetKeyRing" -> "cloudkms.keyRings.get";
            case "CreateCryptoKey" -> "cloudkms.cryptoKeys.create";
            case "ListCryptoKeys" -> "cloudkms.cryptoKeys.list";
            case "GetCryptoKey" -> "cloudkms.cryptoKeys.get";
            case "UpdateCryptoKey", "UpdateCryptoKeyPrimaryVersion" -> "cloudkms.cryptoKeys.update";
            case "CreateCryptoKeyVersion", "ImportCryptoKeyVersion" -> "cloudkms.cryptoKeyVersions.create";
            case "ListCryptoKeyVersions" -> "cloudkms.cryptoKeyVersions.list";
            case "GetCryptoKeyVersion" -> "cloudkms.cryptoKeyVersions.get";
            case "UpdateCryptoKeyVersion" -> "cloudkms.cryptoKeyVersions.update";
            case "DestroyCryptoKeyVersion" -> "cloudkms.cryptoKeyVersions.destroy";
            case "RestoreCryptoKeyVersion" -> "cloudkms.cryptoKeyVersions.restore";
            case "GetPublicKey" -> "cloudkms.cryptoKeyVersions.viewPublicKey";
            case "CreateImportJob" -> "cloudkms.importJobs.create";
            case "ListImportJobs" -> "cloudkms.importJobs.list";
            case "GetImportJob" -> "cloudkms.importJobs.get";
            case "Encrypt" -> "cloudkms.cryptoKeyVersions.useToEncrypt";
            case "Decrypt", "AsymmetricDecrypt" -> "cloudkms.cryptoKeyVersions.useToDecrypt";
            case "AsymmetricSign", "MacSign" -> "cloudkms.cryptoKeyVersions.useToSign";
            case "MacVerify" -> "cloudkms.cryptoKeyVersions.useToVerify";
            case "GenerateRandomBytes" -> "cloudkms.locations.generateRandomBytes";
            default -> throw unsupported("operation " + operation.name());
        };
        String kind = switch (operation.name()) {
            case "CreateKeyRing", "ListKeyRings", "GenerateRandomBytes" -> "location";
            case "GetKeyRing", "CreateCryptoKey", "ListCryptoKeys", "CreateImportJob", "ListImportJobs" -> "keyRing";
            case "GetImportJob" -> "importJob";
            case "GetCryptoKey", "UpdateCryptoKey", "UpdateCryptoKeyPrimaryVersion", "CreateCryptoKeyVersion",
                    "ImportCryptoKeyVersion", "ListCryptoKeyVersions" -> "cryptoKey";
            case "Encrypt", "Decrypt" -> "cryptoKeyOrVersion";
            default -> "cryptoKeyVersion";
        };
        List<IamPermissionCheck> checks = new ArrayList<>();
        checks.add(new IamPermissionCheck(permission, target(operation.name(), operation.resource(), kind)));
        if (operation.name().equals("ImportCryptoKeyVersion")) {
            // ImportCryptoKeyVersion also checks the import job and, when it names one, the version it re-imports.
            String[] related = operation.relatedResource().split("\n", -1);
            if (!related[0].isEmpty()) {
                checks.add(new IamPermissionCheck("cloudkms.importJobs.useToImport",
                        target(operation.name(), related[0], "importJob")));
            }
            if (related.length > 1 && !related[1].isEmpty()) {
                checks.add(new IamPermissionCheck("cloudkms.cryptoKeyVersions.update",
                        target(operation.name(), related[1], "cryptoKeyVersion")));
            }
        }
        return checks;
    }

    @Override
    public Optional<IamResource> resource(String name) {
        Matcher match = name == null ? null : NAME.matcher(name);
        if (match == null || !match.matches()) {
            return Optional.empty();
        }
        String ring = match.group(1);
        if (match.group(2) == null) {
            return Optional.of(IamResource.projectChild(SERVICE, "KeyRing", name, name));
        }
        if (match.group(2).equals("importJobs")) {
            return match.group(4) != null ? Optional.empty()
                    : Optional.of(IamResource.projectChild(SERVICE, "ImportJob", name, name, List.of(ring)));
        }
        if (match.group(4) == null) {
            return Optional.of(IamResource.projectChild(SERVICE, "CryptoKey", name, name, List.of(ring)));
        }
        String key = name.substring(0, name.indexOf("/cryptoKeyVersions/"));
        return Optional.of(IamResource.projectChild(SERVICE, "CryptoKeyVersion", name, key, List.of(ring)));
    }

    /** "You cannot set IAM permissions on a key version" (Cloud KMS permissions and roles). */
    @Override
    public boolean supportsIamPolicyMethod(String method, String resource) {
        return resource(resource).filter(target -> target.name().equals(target.policyResource())).isPresent();
    }

    /** The message Cloud KMS answers a denied call with, naming the resource the call named. */
    @Override
    public GcpException permissionDenied(IamPermissionCheck check) {
        return GcpException.permissionDenied("Permission '" + check.permission() + "' denied on resource '"
                + check.resource().name() + "' (or it may not exist).");
    }

    /** Role metadata of the IAM roles API (roles.get), restricted to the permissions these methods check. */
    @Override
    public Map<String, Set<String>> roles() {
        return Map.ofEntries(
                Map.entry("roles/cloudkms.admin", ADMIN),
                Map.entry("roles/cloudkms.viewer", VIEWER),
                Map.entry("roles/cloudkms.cryptoOperator", CRYPTO_OPERATOR),
                Map.entry("roles/cloudkms.cryptoKeyEncrypterDecrypter", Set.of(
                        "cloudkms.cryptoKeyVersions.useToEncrypt", "cloudkms.cryptoKeyVersions.useToDecrypt")),
                Map.entry("roles/cloudkms.cryptoKeyEncrypter", Set.of("cloudkms.cryptoKeyVersions.useToEncrypt")),
                Map.entry("roles/cloudkms.cryptoKeyDecrypter", Set.of("cloudkms.cryptoKeyVersions.useToDecrypt")),
                Map.entry("roles/cloudkms.signerVerifier", Set.of("cloudkms.cryptoKeyVersions.useToSign",
                        "cloudkms.cryptoKeyVersions.useToVerify", "cloudkms.cryptoKeyVersions.viewPublicKey")),
                Map.entry("roles/cloudkms.signer", Set.of("cloudkms.cryptoKeyVersions.useToSign")),
                Map.entry("roles/cloudkms.verifier", Set.of("cloudkms.cryptoKeyVersions.useToVerify",
                        "cloudkms.cryptoKeyVersions.viewPublicKey")),
                Map.entry("roles/cloudkms.publicKeyViewer", Set.of("cloudkms.cryptoKeyVersions.viewPublicKey")),
                Map.entry("roles/cloudkms.importer", Set.of("cloudkms.importJobs.create", "cloudkms.importJobs.get",
                        "cloudkms.importJobs.list", "cloudkms.importJobs.useToImport")));
    }

    /** Editor has neither the cryptographic permissions nor setIamPolicy, destroy and restore; owner has all. */
    @Override
    public Map<String, Set<String>> basicRoles() {
        return Map.of("roles/owner", OWNER, "roles/editor", EDITOR, "roles/viewer", VIEWER);
    }

    private List<IamPermissionCheck> policyChecks(IamOperation operation) {
        IamResource target = requireResource(operation.resource());
        if (!target.name().equals(target.policyResource())) {
            throw unsupported("policy resource " + operation.resource());
        }
        if (operation.name().equals("TestIamPermissions")) {
            return List.of();
        }
        String collection = switch (target.type()) {
            case SERVICE + "/KeyRing" -> "keyRings";
            case SERVICE + "/CryptoKey" -> "cryptoKeys";
            default -> "importJobs";
        };
        String verb = operation.name().equals("GetIamPolicy") ? "getIamPolicy" : "setIamPolicy";
        return List.of(new IamPermissionCheck("cloudkms." + collection + "." + verb, target));
    }

    private IamResource target(String operation, String name, String kind) {
        if (kind.equals("location")) {
            if (name == null || !LOCATION.matcher(name).matches()) {
                throw unsupported(operation + " on " + name);
            }
            return IamResource.projectChild(SERVICE, "Location", name, IamResource.projectName(name));
        }
        IamResource resource = requireResource(name);
        String type = resource.type().substring(SERVICE.length() + 1);
        boolean matches = switch (kind) {
            case "keyRing" -> type.equals("KeyRing");
            case "importJob" -> type.equals("ImportJob");
            case "cryptoKey" -> type.equals("CryptoKey");
            case "cryptoKeyOrVersion" -> type.equals("CryptoKey") || type.equals("CryptoKeyVersion");
            default -> type.equals("CryptoKeyVersion");
        };
        if (!matches) {
            throw unsupported(operation + " on " + name);
        }
        return resource;
    }

    private static IamOperation importOperation(String key, String importJob, String version) {
        String related = importJob.isEmpty() && version.isEmpty() ? "" : importJob + "\n" + version;
        return new IamOperation("ImportCryptoKeyVersion", key, related);
    }

    private static Set<String> union(Set<String> first, Set<String> second) {
        Set<String> union = new HashSet<>(first);
        union.addAll(second);
        return Set.copyOf(union);
    }
}
