package io.confluent.csta.certguard.observability;

import io.confluent.csta.certguard.observability.common.Json;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Structural guarantees of the example, checked on the compiled classes. */
class StructureTest {
    /** Nothing in this jar can reach the enforcement extension: no reference to its packages or classes exists. */
    @Test
    void noReferenceToTheEnforcementExtension() throws Exception {
        Path classes = Path.of(CertificateObservabilityPrincipalBuilder.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        List<String> forbidden = List.of("io/confluent/csta/certguard/common/", "io/confluent/csta/certguard/ssl/", "io/confluent/csta/certguard/CertGuard",
                "PolicyEngine", "PolicyStore", "RevocationSnapshot", "SessionRegistry", "java/sql/");
        List<Path> files;
        try (Stream<Path> s = Files.walk(classes)) { files = s.filter(p -> p.toString().endsWith(".class")).collect(Collectors.toList()); }
        assertTrue(files.size() > 10, "compiled classes found in " + classes);
        for (Path f : files) {
            String bytes = new String(Files.readAllBytes(f), StandardCharsets.ISO_8859_1);
            for (String x : forbidden) assertFalse(bytes.contains(x), f.getFileName() + " references " + x);
        }
    }

    /** The trust manager decorator offers no way to accept a certificate the native trust manager refused. */
    @Test
    void trustManagerDecoratorOnlyRethrowsTheNativeException() throws Exception {
        String src = Files.readString(Path.of("src/main/java/io/confluent/csta/certguard/observability/ssl/ObservingTrustManager.java"));
        assertFalse(src.contains("new CertificateException"), "the decorator never creates its own trust failure");
        assertEquals(3, src.split("throw e;", -1).length - 1, "each client check rethrows the native exception unchanged");
    }

    @Test
    void jsonWriterEscapes() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("s", "a\"b\\c\nd\u0001");
        m.put("n", 3);
        m.put("l", List.of(true, "x"));
        m.put("z", null);
        assertEquals("{\"s\":\"a\\\"b\\\\c\\nd\\u0001\",\"n\":3,\"l\":[true,\"x\"],\"z\":null}", Json.write(m));
    }
}
