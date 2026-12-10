package net.hugmesh.authcore;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * hugmesh-auth-core#15: no production code folds case with the JVM's default locale. A bare
 * {@code toLowerCase()} / {@code toUpperCase()} maps {@code I} and {@code i} to the dotless
 * {@code ı} and dotted {@code İ} under a tr/az default, which made the reserved-name guard
 * fail open and minted {@code ROLE_ADMİN}. The per-site locale tests cover the folds whose
 * inputs can contain an I; this guard also covers the ones that cannot today (factor-type and
 * client-auth parsing) and any fold added later. Use {@code Locale.ROOT}.
 */
class NoDefaultLocaleFoldsTest {

    private static final Pattern BARE_FOLD = Pattern.compile("\\.to(Lower|Upper)Case\\(\\s*\\)");

    @Test
    void productionCodeHasNoDefaultLocaleCaseFolds() throws IOException {
        Path root = Path.of("src", "main", "java");
        assertThat(root).isDirectory();
        List<String> hits = new ArrayList<>();
        int scanned = 0;
        try (Stream<Path> files = Files.walk(root)) {
            for (Path f : files.filter(p -> p.toString().endsWith(".java")).toList()) {
                scanned++;
                List<String> lines = Files.readAllLines(f);
                for (int i = 0; i < lines.size(); i++) {
                    if (BARE_FOLD.matcher(lines.get(i)).find()) {
                        hits.add(root.relativize(f) + ":" + (i + 1) + ": " + lines.get(i).trim());
                    }
                }
            }
        }
        assertThat(scanned).as("java files scanned").isGreaterThan(10);
        assertThat(hits).as("bare default-locale case folds (use Locale.ROOT)").isEmpty();
    }
}
