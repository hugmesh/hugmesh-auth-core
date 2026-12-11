package net.hugmesh.authcore.casdoor;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.reactive.function.client.WebClient;

import java.util.List;
import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * hugmesh-auth-core#15: the Casdoor client's handle, username and role folds use
 * {@link Locale#ROOT}, like {@code AccountStore.idFor}. Under a tr/az default locale the
 * bare folds minted {@code ROLE_ADMİN} (dotted İ) for an {@code admin} role and a handle
 * that no longer matched the account id. One test per fold site, so reverting any single
 * site turns exactly one test red.
 */
class CasdoorAdminClientLocaleTest {

    private static final Locale TURKISH = Locale.forLanguageTag("tr-TR");

    private final Locale originalDefault = Locale.getDefault();

    @BeforeEach
    void pinTurkishDefaultLocale() {
        Locale.setDefault(TURKISH);
        // Guard against a vacuous pass: under this default the bare folds MUST produce the
        // dotless/dotted I, otherwise nothing below tells Locale.ROOT from the default.
        assertThat("I".toLowerCase()).isEqualTo("ı");
        assertThat("i".toUpperCase()).isEqualTo("İ");
    }

    @AfterEach
    void restoreLocale() {
        Locale.setDefault(originalDefault);
    }

    private static CasdoorAdminClient clientFor(CasdoorAdminClientTest.Recorder rec) {
        WebClient web = WebClient.builder().exchangeFunction(rec).build();
        return new CasdoorAdminClient(web, "hugmesh", "app-admin-bff");
    }

    @Test
    void usernameOf_foldsWithLocaleRoot() {
        assertThat(CasdoorAdminClient.usernameOf("discord", "IRIS")).isEqualTo("iris");
        assertThat(CasdoorAdminClient.usernameOf("google", "ISTANBUL@EXAMPLE.TEST")).isEqualTo("istanbul");
    }

    @Test
    void ensureLiteralUser_foldsTheUsernameWithLocaleRoot() {
        var rec = new CasdoorAdminClientTest.Recorder();
        rec.userExists = true;

        clientFor(rec).ensureLiteralUser("SYSTEMI", "systemi@brandx", List.of()).block();

        assertThat(rec.requests.stream()
                .filter(r -> r.url().getPath().endsWith("/api/get-user"))
                .map(r -> r.url().getQuery()))
                .containsExactly("id=hugmesh/systemi");
    }

    @Test
    void ensureRoles_mintsRoleNamesWithLocaleRoot() {
        var rec = new CasdoorAdminClientTest.Recorder();

        clientFor(rec).ensureRoles("alice", List.of("admin", "wiki")).block();

        assertThat(rec.requests.stream()
                .filter(r -> r.url().getPath().endsWith("/api/update-role"))
                .map(r -> r.url().getQuery()))
                .containsExactly("id=hugmesh/ROLE_ADMIN", "id=hugmesh/ROLE_WIKI");
    }
}
