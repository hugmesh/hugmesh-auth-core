package net.hugmesh.authcore.mfa;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * hugmesh-auth-core#15: secrets and codes typed in lower case are upper-cased with
 * {@link Locale#ROOT}. Under a tr/az default locale a lower-case {@code i} became the
 * dotted {@code İ}, which is not base32, so a TOTP secret or a recovery code typed in lower
 * case was refused (fail-closed, but a real lock-out).
 */
class MfaCodeLocaleTest {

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
    void base32Decode_acceptsALowerCaseSecretWithAnI() {
        String upper = "JBSWY3DPEHPK3PXPIIIIIIII";
        assertThat(TotpService.base32Decode(upper.toLowerCase(Locale.ROOT)))
                .isEqualTo(TotpService.base32Decode(upper));
    }

    @Test
    void recoveryCodeNormalise_upperCasesWithLocaleRoot() {
        assertThat(RecoveryCodeService.normalise("abci-dief-ghij-klmn")).isEqualTo("ABCIDIEFGHIJKLMN");
    }
}
