package io.confluent.csta.certguard.democlient;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Opens {@code --count} TLS connections (over {@code --threads} threads) and reports how long each took, from TCP
 * connect to the end of the handshake (and the ApiVersions answer with {@code --api-versions}, which makes the broker
 * resolve the principal). Without {@code --resume} every connection is a full handshake (the client session is
 * invalidated after use); with it, the client may resume its TLS session ({@code --keep-open} keeps every connection
 * open until the end, so the first session is still valid when the next connections start). Used for latency measurements and for
 * authentication failure storms ({@code --force-client-cert} with a certificate the listener does not trust).
 */
final class TlsBench {

    static int run(Map<String, String> a, Map<String, Object> out) throws Exception {
        String host = DemoClient.required(a, "host");
        int port = Integer.parseInt(DemoClient.required(a, "port"));
        int count = Integer.parseInt(a.getOrDefault("count", "100"));
        int threads = Integer.parseInt(a.getOrDefault("threads", "1"));
        boolean resume = a.containsKey("resume");
        boolean apiVersions = a.containsKey("api-versions");
        boolean keepOpen = a.containsKey("keep-open");          // close all connections at the end (TLS sessions stay valid meanwhile)
        List<SSLSocket> open = Collections.synchronizedList(new ArrayList<>());
        String protocol = a.get("protocol");
        char[] pw = Files.readString(Path.of(DemoClient.required(a, "password-file"))).trim().toCharArray();
        SSLContext ctx = TlsProbe.context(Path.of(DemoClient.required(a, "keystore")), Path.of(DemoClient.required(a, "truststore")), pw,
                a.containsKey("force-client-cert"));

        List<Long> micros = Collections.synchronizedList(new ArrayList<>(count));
        Map<String, Integer> failures = Collections.synchronizedMap(new TreeMap<>());
        AtomicInteger resumed = new AtomicInteger();
        AtomicInteger next = new AtomicInteger();
        long t0 = System.nanoTime();
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        for (int t = 0; t < threads; t++) pool.submit(() -> {
            while (next.getAndIncrement() < count) {
                long start = System.nanoTime();
                long startMs = System.currentTimeMillis();
                SSLSocket s = null;
                try {
                    s = (SSLSocket) ctx.getSocketFactory().createSocket();
                    s.connect(new InetSocketAddress(host, port), 5000);
                    s.setSoTimeout(8000);
                    SSLParameters p = s.getSSLParameters();
                    p.setEndpointIdentificationAlgorithm("HTTPS");
                    p.setServerNames(List.of(new SNIHostName(host)));
                    if (protocol != null) p.setProtocols(new String[]{protocol});
                    s.setSSLParameters(p);
                    s.startHandshake();
                    if (apiVersions) {
                        Map<String, Object> av = TlsProbe.apiVersions(s);
                        if (!"RESPONSE".equals(av.get("result"))) throw new IllegalStateException("ApiVersions: " + av.get("result") + " " + av.getOrDefault("error", ""));
                    }
                    micros.add((System.nanoTime() - start) / 1000);
                    if (s.getSession().getCreationTime() < startMs) resumed.incrementAndGet();
                    if (!resume) s.getSession().invalidate();
                } catch (Exception e) {
                    String k = DemoClient.rootCause(e);
                    failures.merge(k.length() > 120 ? k.substring(0, 120) : k, 1, Integer::sum);
                } finally {
                    if (s != null) { if (keepOpen) open.add(s); else closeQuietly(s); }
                }
            }
        });
        pool.shutdown();
        pool.awaitTermination(1, TimeUnit.HOURS);
        double seconds = (System.nanoTime() - t0) / 1e9;
        for (SSLSocket s : open) closeQuietly(s);

        List<Long> sorted = new ArrayList<>(micros);
        Collections.sort(sorted);
        out.put("count", count);
        out.put("threads", threads);
        out.put("protocol", protocol);
        out.put("ok", sorted.size());
        out.put("failed", count - sorted.size());
        out.put("failures", failures);
        out.put("resumed", resumed.get());
        out.put("seconds", Math.round(seconds * 1000) / 1000.0);
        out.put("connectionsPerSecond", Math.round(count / seconds * 10) / 10.0);
        if (!sorted.isEmpty()) {
            out.put("p50Ms", pct(sorted, 50));
            out.put("p95Ms", pct(sorted, 95));
            out.put("p99Ms", pct(sorted, 99));
            out.put("maxMs", sorted.get(sorted.size() - 1) / 1000.0);
            out.put("meanMs", Math.round(sorted.stream().mapToLong(Long::longValue).average().orElse(0) / 10.0) / 100.0);
        }
        return 0;
    }

    private static void closeQuietly(SSLSocket s) {
        try { s.close(); } catch (Exception ignored) { }
    }

    private static double pct(List<Long> sorted, int p) {
        int i = (int) Math.ceil(p / 100.0 * sorted.size()) - 1;
        return sorted.get(Math.max(0, Math.min(i, sorted.size() - 1))) / 1000.0;
    }
}
