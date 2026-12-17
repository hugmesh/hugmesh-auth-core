package net.hugmesh.authcore.casdoor;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link CasdoorAdminClient#lookupEmail}: the read-only profile-email getter. Pins the
 * contract its caller (the admin-bff email channel) relies on: an address on file is
 * returned, a missing user or a missing address is EMPTY, and a lookup that fails is an
 * ERROR rather than empty, so an outage is retried and never turned into a silent skip.
 */
class CasdoorAdminClientLookupEmailTest {

    private final List<String> queries = new ArrayList<>();

    private CasdoorAdminClient clientReplying(HttpStatus status, String body) {
        WebClient web = WebClient.builder().exchangeFunction(request -> {
            assertThat(request.url().getPath()).endsWith("/api/get-user");
            queries.add(request.url().getQuery());
            return Mono.just(ClientResponse.create(status)
                    .header("Content-Type", "application/json").body(body).build());
        }).build();
        return new CasdoorAdminClient(web, "hugmesh", "app-admin-bff");
    }

    @Test
    void returnsTheProfileEmailOnFile() {
        CasdoorAdminClient client = clientReplying(HttpStatus.OK,
                "{\"status\":\"ok\",\"data\":{\"name\":\"alice\",\"email\":\" alice@example.org \"}}");

        StepVerifier.create(client.lookupEmail("alice")).expectNext("alice@example.org").verifyComplete();
        assertThat(queries).containsExactly("id=hugmesh/alice");
    }

    @Test
    void foldsTheUsernameTheSameWayTheWritersDo() {
        CasdoorAdminClient client = clientReplying(HttpStatus.OK,
                "{\"status\":\"ok\",\"data\":{\"email\":\"alice@example.org\"}}");

        StepVerifier.create(client.lookupEmail("  Alice ")).expectNext("alice@example.org").verifyComplete();
        assertThat(queries).containsExactly("id=hugmesh/alice");
    }

    @Test
    void absentUserIsEmpty() {
        CasdoorAdminClient client = clientReplying(HttpStatus.OK, "{\"status\":\"error\",\"data\":null}");

        StepVerifier.create(client.lookupEmail("ghost")).verifyComplete();
    }

    @Test
    void notFoundIsEmpty() {
        CasdoorAdminClient client = clientReplying(HttpStatus.NOT_FOUND, "{}");

        StepVerifier.create(client.lookupEmail("ghost")).verifyComplete();
    }

    @Test
    void userWithoutAnEmailIsEmpty() {
        CasdoorAdminClient blank = clientReplying(HttpStatus.OK,
                "{\"status\":\"ok\",\"data\":{\"name\":\"bob\",\"email\":\"  \"}}");
        CasdoorAdminClient missing = clientReplying(HttpStatus.OK,
                "{\"status\":\"ok\",\"data\":{\"name\":\"bob\"}}");

        StepVerifier.create(blank.lookupEmail("bob")).verifyComplete();
        StepVerifier.create(missing.lookupEmail("bob")).verifyComplete();
    }

    @Test
    void blankUsernameIsEmptyWithoutACall() {
        CasdoorAdminClient client = clientReplying(HttpStatus.OK, "{}");

        StepVerifier.create(client.lookupEmail(" ")).verifyComplete();
        StepVerifier.create(client.lookupEmail(null)).verifyComplete();
        assertThat(queries).isEmpty();
    }

    @Test
    void serverErrorIsAnErrorNotEmpty() {
        CasdoorAdminClient client = clientReplying(HttpStatus.INTERNAL_SERVER_ERROR, "{}");

        StepVerifier.create(client.lookupEmail("alice")).expectError().verify();
    }

    @Test
    void transportFailureIsAnErrorNotEmpty() {
        WebClient web = WebClient.builder()
                .exchangeFunction(request -> Mono.error(new IOException("connection refused")))
                .build();
        CasdoorAdminClient client = new CasdoorAdminClient(web, "hugmesh", "app-admin-bff");

        StepVerifier.create(client.lookupEmail("alice")).expectError().verify();
    }
}
