package io.floci.gcp.services.cloudlogging;

import io.floci.gcp.core.tls.ProxyPeerAddresses;
import io.floci.gcp.core.tls.TlsProxyClients;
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

import static io.floci.gcp.services.cloudlogging.AuditForwardedCallerIpIntegrationTest.CLIENT;
import static io.floci.gcp.services.cloudlogging.AuditForwardedCallerIpIntegrationTest.callerIps;
import static io.floci.gcp.services.cloudlogging.AuditForwardedCallerIpIntegrationTest.createServiceAccount;
import static io.floci.gcp.services.cloudlogging.AuditForwardedCallerIpIntegrationTest.createSink;
import static io.floci.gcp.services.cloudlogging.AuditLogIntegrationTest.project;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * {@code callerIp} of calls that reach floci-gcp through its TLS proxy, which relays every connection from loopback:
 * the address of the client the proxy accepted, over REST and gRPC; the address a trusted proxy forwards when that
 * client is one; never what an untrusted client claims. Quarkus trusts the TLS proxy's loopback end, so it reads the
 * forwarding headers of every connection; the proxy's client decides whether they count.
 */
@QuarkusTest
@TestProfile(AuditTlsProxyCallerIpIntegrationTest.TrustedProxyBehindTls.class)
class AuditTlsProxyCallerIpIntegrationTest {

    /** A client the trusted-proxies setting does not name. */
    private static final String UNTRUSTED = "127.0.0.3";
    /** A reverse proxy the trusted-proxies setting names. */
    private static final String TRUSTED = "127.0.0.2";

    @TestHTTPResource
    URI endpoint;

    @Inject
    Vertx vertx;

    @Inject
    ProxyPeerAddresses peers;

    private TlsProxyClients.Proxy proxy;

    @BeforeEach
    void startProxy() throws Exception {
        assumeTrue(TlsProxyClients.canBind(UNTRUSTED) && TlsProxyClients.canBind(TRUSTED),
                "loopback has no 127.0.0.2 and 127.0.0.3 here");
        proxy = TlsProxyClients.proxy(vertx, peers, endpoint.getPort());
    }

    @AfterEach
    void stopProxy() {
        if (proxy != null) {
            proxy.close();
        }
    }

    @Test
    void callsThroughTheTlsProxyRecordItsClientOverRestAndGrpc() throws Exception {
        String project = project();
        try (TlsProxyClients.Relay relay = TlsProxyClients.relay(vertx, UNTRUSTED, proxy.port())) {
            createServiceAccount(project, given().port(relay.port()));
            createSink(URI.create("http://127.0.0.1:" + relay.port()), project, null);
        }

        assertEquals(List.of(UNTRUSTED, UNTRUSTED), callerIps(project));
    }

    @Test
    void anUntrustedClientOfTheTlsProxyCannotForwardAnAddress() throws Exception {
        String project = project();
        try (TlsProxyClients.Relay relay = TlsProxyClients.relay(vertx, UNTRUSTED, proxy.port())) {
            createServiceAccount(project, given().port(relay.port()).header("X-Forwarded-For", CLIENT));
            createSink(URI.create("http://127.0.0.1:" + relay.port()), project, CLIENT);
        }

        assertEquals(List.of(UNTRUSTED, UNTRUSTED), callerIps(project));
    }

    @Test
    void aTrustedProxyBehindTheTlsProxyForwardsItsClient() throws Exception {
        String project = project();
        try (TlsProxyClients.Relay relay = TlsProxyClients.relay(vertx, TRUSTED, proxy.port())) {
            createServiceAccount(project, given().port(relay.port()).header("X-Forwarded-For", CLIENT));
            createSink(URI.create("http://127.0.0.1:" + relay.port()), project, CLIENT);
        }

        assertEquals(List.of(CLIENT, CLIENT), callerIps(project));
    }

    public static class TrustedProxyBehindTls implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "quarkus.http.proxy.proxy-address-forwarding", "true",
                    "quarkus.http.proxy.allow-x-forwarded", "true",
                    "quarkus.http.proxy.trusted-proxies", "127.0.0.1,[0:0:0:0:0:0:0:1]," + TRUSTED);
        }
    }
}
