package net.hugmesh.authcore.config;

import net.hugmesh.authcore.account.Account;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * hugmesh-auth-core#15: the request-path role mapping upper-cases with {@link Locale#ROOT}.
 * Under a tr/az default locale an {@code admin} role became {@code ROLE_ADMİN} (dotted İ),
 * and {@code hasRole("ADMIN")} never matched it.
 */
class BffCookieAuthenticationLocaleTest {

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

    @Test
    void buildAuthorities_upperCasesRolesWithLocaleRoot() {
        Account account = new Account("google:admin", "google", "admin", true, List.of("admin", "wiki"));

        var authorities = BffCookieAuthenticationWebFilter.buildAuthorities(account, false).stream()
                .map(a -> a.getAuthority()).toList();

        assertThat(authorities).containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN", "ROLE_WIKI");
    }
}
