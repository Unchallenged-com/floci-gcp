package io.floci.gcp.core.common;

import io.floci.gcp.core.tls.ProxyPeerAddresses;
import io.floci.gcp.core.tls.TlsProxyClients;
import io.vertx.core.http.HttpConnection;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.net.SocketAddress;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ClientAddressTest {

    // Documentation addresses (RFC 5737).
    private static final SocketAddress PROXY_END = SocketAddress.inetSocketAddress(50123, "127.0.0.1");
    private static final SocketAddress BACKEND = SocketAddress.inetSocketAddress(4580, "127.0.0.1");
    private static final SocketAddress CLIENT = SocketAddress.inetSocketAddress(40000, "198.51.100.7");
    private static final SocketAddress FORWARDED = SocketAddress.inetSocketAddress(50123, "203.0.113.9");
    private static final TrustedProxies TRUSTS_CLIENT = TrustedProxies.of(Optional.of(List.of("198.51.100.7")));
    private static final TrustedProxies TRUSTS_OTHER = TrustedProxies.of(Optional.of(List.of("192.0.2.1")));

    private final ProxyPeerAddresses peers = new ProxyPeerAddresses();

    @Test
    void aRequestOnAConnectionTheTlsProxyDidNotMakeHasItsRemoteAddress() {
        assertEquals("203.0.113.9", ClientAddress.of(request(FORWARDED), peers, TRUSTS_OTHER));
        assertEquals("127.0.0.1", ClientAddress.of(request(PROXY_END), null, null));
        assertNull(ClientAddress.of(null, peers, TRUSTS_OTHER));
    }

    @Test
    void aRequestThroughTheTlsProxyHasItsClientsAddress() {
        Runnable unregister = TlsProxyClients.register(peers, PROXY_END, BACKEND, CLIENT);
        try {
            assertEquals("198.51.100.7", ClientAddress.of(request(PROXY_END), peers, TRUSTS_OTHER));
        } finally {
            unregister.run();
        }
        assertEquals("127.0.0.1", ClientAddress.of(request(PROXY_END), peers, TRUSTS_OTHER));
    }

    @Test
    void aForwardedAddressCountsOnlyWhenTheTlsProxysClientIsTrusted() {
        Runnable unregister = TlsProxyClients.register(peers, PROXY_END, BACKEND, CLIENT);
        try {
            assertEquals("198.51.100.7", ClientAddress.of(request(FORWARDED), peers, TRUSTS_OTHER));
            assertEquals("203.0.113.9", ClientAddress.of(request(FORWARDED), peers, TRUSTS_CLIENT));
        } finally {
            unregister.run();
        }
    }

    @Test
    void thePeerIsTheConnectionsClientWhateverAddressQuarkusForwarded() {
        assertEquals("127.0.0.1", ClientAddress.peer(request(FORWARDED), null));
        Runnable unregister = TlsProxyClients.register(peers, PROXY_END, BACKEND, CLIENT);
        try {
            assertEquals("198.51.100.7", ClientAddress.peer(request(FORWARDED), peers));
        } finally {
            unregister.run();
        }
        assertEquals("127.0.0.1", ClientAddress.peer(request(FORWARDED), peers));
        assertNull(ClientAddress.peer(null, peers));
    }

    /** A request on the connection from PROXY_END to BACKEND, with {@code remote} the address Quarkus gave it. */
    private static HttpServerRequest request(SocketAddress remote) {
        HttpConnection connection = mock(HttpConnection.class);
        when(connection.remoteAddress()).thenReturn(PROXY_END);
        when(connection.localAddress()).thenReturn(BACKEND);
        HttpServerRequest request = mock(HttpServerRequest.class);
        when(request.connection()).thenReturn(connection);
        when(request.remoteAddress()).thenReturn(remote);
        return request;
    }
}
