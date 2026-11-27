package io.confluent.csta.certguard.democlient;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Client tool used by the demonstration scripts (demo/bin). It runs inside the demo containers and prints one JSON
 * object on stdout. Passwords are read from a file and never printed.
 *
 * <pre>
 *   tls-probe   --host H --port P --keystore KS --truststore TS --password-file F [--force-client-cert] [--api-versions]
 *   produce     --props FILE --bootstrap HOST:PORT --topic T [--count N] [--max-block-ms MS]
 *   tls-bench   --host H --port P --keystore KS --truststore TS --password-file F [--count N] [--threads T]
 *               [--protocol TLSv1.2|TLSv1.3] [--resume] [--keep-open] [--force-client-cert] [--api-versions]
 *   jmx         --host H [--port 9999] [--gc]   heap of a broker JVM (and the observability counters) over JMX
 *   yaml-to-json FILE
 * </pre>
 */
public final class DemoClient {
    static final ObjectMapper JSON = new ObjectMapper();

    public static void main(String[] argv) throws Exception {
        if (argv.length == 0) { usage(); System.exit(2); }
        if (argv[0].equals("yaml-to-json") && argv.length == 2) {
            Object tree = new ObjectMapper(new YAMLFactory()).readValue(Files.readString(Path.of(argv[1])), Object.class);
            System.out.println(JSON.writeValueAsString(tree));
            return;
        }
        Map<String, String> args = parse(argv);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("command", argv[0]);
        int exit;
        try {
            switch (argv[0]) {
                case "tls-probe": exit = TlsProbe.run(args, result); break;
                case "produce": exit = Produce.run(args, result); break;
                case "tls-bench": exit = TlsBench.run(args, result); break;
                case "jmx": exit = JmxHeap.run(args, result); break;
                default: usage(); exit = 2;
            }
        } catch (Exception e) {
            result.put("fatal", e.toString());
            exit = 3;
        }
        System.out.println(JSON.writeValueAsString(result));
        System.exit(exit);
    }

    /** {@code --key value} and {@code --flag} arguments after the command name. */
    static Map<String, String> parse(String[] argv) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 1; i < argv.length; i++) {
            if (!argv[i].startsWith("--")) continue;
            String k = argv[i].substring(2);
            if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) m.put(k, argv[++i]); else m.put(k, "");
        }
        return m;
    }

    static String required(Map<String, String> a, String k) {
        String v = a.get(k);
        if (v == null || v.isEmpty()) throw new IllegalArgumentException("--" + k + " is required");
        return v;
    }

    /** Innermost cause, as "class: message". */
    static String rootCause(Throwable t) {
        Throwable c = t;
        while (c.getCause() != null && c.getCause() != c) c = c.getCause();
        return c.getClass().getName() + ": " + c.getMessage();
    }

    private static void usage() {
        System.err.println("usage: demo-client tls-probe --host H --port P --keystore KS --truststore TS --password-file F [--force-client-cert] [--api-versions]\n"
                + "       demo-client produce --props FILE --bootstrap HOST:PORT --topic T [--count N] [--max-block-ms MS]\n"
                + "       demo-client tls-bench --host H --port P --keystore KS --truststore TS --password-file F [--count N] [--threads T] [--protocol P] [--resume] [--keep-open] [--force-client-cert] [--api-versions]\n"
                + "       demo-client yaml-to-json FILE");
    }
}
