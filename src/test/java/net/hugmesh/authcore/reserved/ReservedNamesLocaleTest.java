package net.hugmesh.authcore.reserved;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * hugmesh-auth-core#15: the reserved-name guard must fold with {@link Locale#ROOT}. Under a
 * Turkish/Azeri default locale the bare {@code toLowerCase()} turned {@code ADMIN} into
 * {@code admın}, which slugged to {@code adm-n}, so every reserved label spelled with an
 * upper-case {@code I} passed the guard: the one site of this bug class that failed OPEN.
 */
class ReservedNamesLocaleTest {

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
    void normalize_foldsWithLocaleRoot() {
        assertThat(ReservedNames.normalize("ADMIN")).isEqualTo("admin");
        assertThat(ReservedNames.normalize("_MATRIX")).isEqualTo("matrix");
    }

    @Test
    void isReserved_upperCaseLabelWithAnI_isStillReserved() {
        assertThat(ReservedNames.isReserved("ADMIN")).isTrue();
        assertThat(ReservedNames.isReserved("API")).isTrue();
        assertThat(ReservedNames.isReserved("_MATRIX")).isTrue();
        assertThat(ReservedNames.isReserved("SYSTEM")).isTrue();
    }
}
