package io.floci.gcp.services.compute;

import io.floci.gcp.core.tls.ProxyPeerAddresses;
import io.floci.gcp.core.tls.TlsProxyClients;
import io.floci.gcp.services.compute.ComputeInstanceRuntime.InstanceRef;
import io.floci.gcp.services.compute.ComputeInstanceRuntime.Phase;
import io.quarkus.test.InjectMock;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.vertx.core.Vertx;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

/**
 * The instance the metadata server answers for is the one at the address of the connection's client: the client
 * floci-gcp's TLS proxy accepted when the request came through it, never an address a forwarding header names, even
 * from a proxy Quarkus trusts. On GCE, a metadata request never leaves the VM's host, and the server rejects proxied
 * requests.
 */
@QuarkusTest
@TestProfile(ComputeMetadataClientAddressIntegrationTest.TrustedProxyBehindTls.class)
class ComputeMetadataClientAddressIntegrationTest extends ComputeTestSupport {

    private static final String NAME = "/computeMetadata/v1/instance/name";
    /** The address of the instance's container. */
    private static final String INSTANCE = "127.0.0.3";
    /** A reverse proxy the trusted-proxies setting names. */
    private static final String TRUSTED = "127.0.0.2";

    @InjectMock
    ComputeInstanceRuntime runtime;

    @TestHTTPResource
    URI endpoint;

    @Inject
    Vertx vertx;

    @Inject
    ProxyPeerAddresses peers;

    private TlsProxyClients.Proxy proxy;

    @BeforeEach
    void instance() throws Exception {
        assumeTrue(TlsProxyClients.canBind(INSTANCE) && TlsProxyClients.canBind(TRUSTED),
                "loopback has no 127.0.0.2 and 127.0.0.3 here");
        when(runtime.enabled()).thenReturn(false);
        when(runtime.phase(anyString())).thenReturn(Phase.DONE);
        String root = root();
        String project = root.substring(root.lastIndexOf('/') + 1);
        done(root, post(root + "/global/networks", Map.of("name", "net", "autoCreateSubnetworks", false)));
        done(root, post(root + "/regions/us-central1/subnetworks", Map.of("name", "subnet",
                "network", "global/networks/net", "ipCidrRange", "10.10.0.0/24")));
        done(root, post(root + "/zones/us-central1-a/instances", Map.of("name", "vm",
                "machineType", "zones/us-central1-a/machineTypes/e2-standard-2",
                "networkInterfaces", List.of(Map.of("subnetwork", "regions/us-central1/subnetworks/subnet")),
                "disks", List.of(Map.of("boot", true, "initializeParams", Map.of("diskSizeGb", "10"))))));
        when(runtime.instanceAt(anyString())).thenReturn(Optional.empty());
        when(runtime.instanceAt(INSTANCE)).thenReturn(Optional.of(new InstanceRef(project, "us-central1-a", "vm")));
        proxy = TlsProxyClients.proxy(vertx, peers, endpoint.getPort());
    }

    @AfterEach
    void stopProxy() {
        if (proxy != null) {
            proxy.close();
        }
    }

    @Test
    void anInstanceReachingTheServerThroughTheTlsProxyGetsItsOwnMetadata() throws Exception {
        try (TlsProxyClients.Relay relay = TlsProxyClients.relay(vertx, INSTANCE, proxy.port())) {
            given().port(relay.port()).header("Metadata-Flavor", "Google").get(NAME)
                    .then().statusCode(200).body(equalTo("vm"));
        }
    }

    @Test
    void aTrustedProxyBehindTheTlsProxyCannotNameTheInstance() throws Exception {
        try (TlsProxyClients.Relay relay = TlsProxyClients.relay(vertx, TRUSTED, proxy.port())) {
            given().port(relay.port()).header("Metadata-Flavor", "Google").header("Forwarded", "for=" + INSTANCE)
                    .get(NAME).then().statusCode(404);
        }
    }

    @Test
    void aTrustedProxyCannotNameTheInstance() {
        given().header("Metadata-Flavor", "Google").header("Forwarded", "for=" + INSTANCE)
                .get(NAME).then().statusCode(404);
    }

    public static class TrustedProxyBehindTls implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "quarkus.http.proxy.proxy-address-forwarding", "true",
                    "quarkus.http.proxy.allow-forwarded", "true",
                    "quarkus.http.proxy.trusted-proxies", "127.0.0.1,[0:0:0:0:0:0:0:1]," + TRUSTED);
        }
    }
}
