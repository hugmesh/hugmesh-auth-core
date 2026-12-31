package net.hugmesh.authcore.provision;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;
import reactor.test.StepVerifier;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/** The service sign-in of {@link GatewayRevocationClient}, against real listening servers. */
class GatewayRevocationClientAuthTest {

    private HttpServer server;
    private String url;
    private final List<String> gatewayCalls = new CopyOnWriteArrayList<>();
    private final List<String> tokenForms = new CopyOnWriteArrayList<>();
    private final AtomicInteger tokenStatus = new AtomicInteger(200);
    private final AtomicInteger gatewayStatus = new AtomicInteger(204);

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/gateway/revocations", ex -> {
            ex.getRequestBody().readAllBytes();
            gatewayCalls.add(ex.getRequestMethod() + " " + ex.getRequestHeaders().getFirst("Authorization"));
            ex.sendResponseHeaders(gatewayStatus.get(), -1);
            ex.close();
        });
        server.createContext("/api/login/oauth/access_token", ex -> {
            tokenForms.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] b = "{\"access_token\":\"svc-token\",\"expires_in\":3600}".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(tokenStatus.get(), b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        server.start();
        url = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private GatewayRevocationClient client(boolean enabled, String id, String secret) {
        return new GatewayRevocationClient(enabled, url, url, id, secret);
    }

    @Test
    void writeAndClearCarryTheServiceBearer_andTheTokenIsReused() {
        GatewayRevocationClient c = client(true, "app-revocation", "s3cret");
        StepVerifier.create(c.revokeSubject("alice", "ban", 60)).verifyComplete();
        StepVerifier.create(c.clearCoarse("matrix", "alice")).verifyComplete();
        assertThat(gatewayCalls).containsExactly("POST Bearer svc-token", "DELETE Bearer svc-token");
        assertThat(tokenForms).hasSize(1);
        assertThat(tokenForms.get(0)).contains("grant_type=client_credentials")
                .contains("client_id=app-revocation").contains("client_secret=s3cret");
    }

    @Test
    void failedSignIn_isSwallowed_andNothingReachesTheGateway() {
        tokenStatus.set(401);
        StepVerifier.create(client(true, "app-revocation", "wrong").revokeSubject("alice", "ban", 60))
                .verifyComplete();
        assertThat(gatewayCalls).isEmpty();
    }

    @Test
    void refusalByTheGateway_isSwallowed() {
        gatewayStatus.set(401);
        StepVerifier.create(client(true, "app-revocation", "s3cret").revokeCoarse("matrix", "alice", "ban", 60))
                .verifyComplete();
        assertThat(gatewayCalls).hasSize(1);
    }

    @Test
    void disabled_neverSignsIn() {
        StepVerifier.create(client(false, "app-revocation", "s3cret").revokeSubject("alice", "ban", 60))
                .verifyComplete();
        assertThat(tokenForms).isEmpty();
        assertThat(gatewayCalls).isEmpty();
    }

    @Test
    void incompleteCredential_callsWithoutAToken() {
        StepVerifier.create(client(true, "app-revocation", " ").revokeSubject("alice", "ban", 60))
                .verifyComplete();
        assertThat(tokenForms).isEmpty();
        assertThat(gatewayCalls).containsExactly("POST null");
    }

    @Test
    void springBindsTheCredentialSettings() {
        try (var ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("t", Map.of(
                    "broker.gateway-revocation.enabled", "true",
                    "broker.gateway-url", url,
                    "broker.gateway-revocation.casdoor-base-url", url,
                    "broker.gateway-revocation.client-id", "app-revocation",
                    "broker.gateway-revocation.client-secret", "s3cret")));
            ctx.register(GatewayRevocationClient.class);
            ctx.refresh();
            StepVerifier.create(ctx.getBean(GatewayRevocationClient.class).revokeSubject("alice", "ban", 60))
                    .verifyComplete();
        }
        assertThat(gatewayCalls).containsExactly("POST Bearer svc-token");
    }
}
