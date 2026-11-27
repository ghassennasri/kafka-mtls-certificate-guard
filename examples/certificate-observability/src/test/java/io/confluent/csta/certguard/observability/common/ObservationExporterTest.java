package io.confluent.csta.certguard.observability.common;

import com.sun.net.httpserver.HttpServer;
import io.confluent.csta.certguard.observability.testkit.CapturingSink;
import io.confluent.csta.certguard.observability.testkit.Lab;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The pipeline never blocks its callers, bounds memory, bounds retries and keeps exact counts. */
class ObservationExporterTest {
    static Lab lab;
    final List<ObservationExporter> started = new ArrayList<>();

    @BeforeAll
    static void createPki() throws Exception { lab = new Lab(); }

    @AfterEach
    void stop() { started.forEach(e -> e.shutdown(100)); ObservationRuntime.resetForTests(); }

    static ObservabilityConfig cfg(Object... kv) {
        Map<String, Object> m = new HashMap<>();
        m.put("certguard.observability.health.interval.ms", "0");
        m.put("certguard.observability.batch.linger.ms", "0");
        for (int i = 0; i < kv.length; i += 2) m.put("certguard.observability." + kv[i], String.valueOf(kv[i + 1]));
        return new ObservabilityConfig(m);
    }

    ObservationExporter exporter(ObservabilityConfig c, ObservationExporter.Sink sink) {
        ObservationExporter e = new ObservationExporter(c, List.of(sink), Map::of);
        started.add(e);
        return e;
    }

    static Observation principalEvent() {
        Observation o = new Observation(Observation.Type.PRINCIPAL_RESOLVED);
        o.chain = new java.security.cert.X509Certificate[]{lab.finance.cert};
        o.principal = "User:finance-app";
        o.sourceIp = "10.1.2.3";
        return o;
    }

    static Observation failure(String ip) {
        Observation o = new Observation(Observation.Type.CERTIFICATE_VALIDATION_FAILED);
        o.chain = new java.security.cert.X509Certificate[]{lab.expired.cert};
        o.sourceIp = ip;
        o.listener = "CLIENT";
        o.outcome = "REJECTED";
        o.reason = "CertificateException: validity check failed";
        return o;
    }

    @Test
    void collectorDownNeverBlocksTheCallerAndEveryLossIsCounted() throws Exception {
        int closedPort;
        try (ServerSocket s = new ServerSocket(0)) { closedPort = s.getLocalPort(); }
        ObservationExporter e = exporter(cfg("queue.capacity", 100, "batch.size", 50, "export.timeout.ms", 200, "export.max.retries", 1, "export.retry.backoff.ms", 20),
                new ObservationExporter.HttpSink("http://127.0.0.1:" + closedPort + "/api/v1/events", 200));
        Observation o = principalEvent();
        long t0 = System.nanoTime();
        for (int i = 0; i < 10_000; i++) e.offer(o);
        long micros = (System.nanoTime() - t0) / 1000;
        assertTrue(micros < 500_000, "10 000 offers took " + micros + " us");
        assertEquals(10_000, e.offered.get() + e.dropped.get());
        long deadline = System.currentTimeMillis() + 10_000;
        while (e.exportDropped.get() == 0 && System.currentTimeMillis() < deadline) Thread.sleep(50);
        assertTrue(e.exportDropped.get() > 0, "failed batches are dropped after bounded retries");
        assertTrue(e.exportFailures.get() >= 2, "one attempt + one retry per batch");
        assertTrue(e.queueSize() <= 100);
    }

    @Test
    void fullQueueDropsAndCountsInsteadOfWaiting() throws Exception {
        CapturingSink slow = new CapturingSink();
        slow.delayMs = 300;
        ObservationExporter e = exporter(cfg("queue.capacity", 10, "batch.size", 5), slow);
        for (int i = 0; i < 1000; i++) e.offer(principalEvent());
        assertTrue(e.dropped.get() >= 1000 - 10 - 5, "dropped=" + e.dropped.get());
        assertEquals(1000, e.offered.get() + e.dropped.get());
    }

    @Test
    void concurrentCallersAreAccountedForExactly() throws Exception {
        CapturingSink sink = new CapturingSink();
        sink.delayMs = 1;
        ObservationExporter e = exporter(cfg("queue.capacity", 1000, "batch.size", 200), sink);
        int threads = 16, each = 5000;
        CountDownLatch go = new CountDownLatch(1), done = new CountDownLatch(threads);
        AtomicReference<Throwable> error = new AtomicReference<>();
        Observation o = principalEvent();
        for (int t = 0; t < threads; t++) new Thread(() -> {
            try { go.await(); for (int i = 0; i < each; i++) e.offer(o); } catch (Throwable x) { error.set(x); } finally { done.countDown(); }
        }).start();
        go.countDown();
        done.await();
        e.shutdown(30_000);
        assertEquals(null, error.get());
        assertEquals((long) threads * each, e.offered.get() + e.dropped.get());
        assertEquals(e.offered.get(), e.exported.get() + e.exportDropped.get() + e.observationErrors.get(), "every accepted observation is exported or counted");
        assertEquals(e.exported.get(), sink.events(null).size());
    }

    @Test
    void failureStormIsBoundedAtTheSourceAndMergedWithExactTotals() throws Exception {
        CapturingSink sink = new CapturingSink();
        ObservationRuntime rt = ObservationRuntime.installForTests(cfg("failures.max.per.second", 50, "failures.aggregation.window.ms", 60_000), List.of(sink));
        int attempts = 5000;
        AtomicInteger admitted = new AtomicInteger();
        Thread[] ts = new Thread[8];
        for (int t = 0; t < ts.length; t++) {
            ts[t] = new Thread(() -> { for (int i = 0; i < attempts / 8; i++) if (rt.admitFailure()) { admitted.incrementAndGet(); rt.submit(failure("10.9.9.9")); } });
            ts[t].start();
        }
        for (Thread t : ts) t.join();
        assertTrue(admitted.get() <= 100, "at most 50 per second (two seconds at most here): " + admitted.get());
        assertEquals(attempts - admitted.get(), rt.failuresRateLimited.get());
        rt.exporter.shutdown(5000);                         // closes the window: the merged rejections are reported
        List<Map<String, Object>> events = sink.events("CERTIFICATE_VALIDATION_FAILED");
        assertTrue(events.size() <= 2, "first rejection + one summary, got " + events.size());
        long total = events.stream().mapToLong(m -> ((Number) m.get("count")).longValue()).sum();
        assertEquals(admitted.get(), total, "merged events keep the exact number of rejections");
    }

    @Test
    void differentSourcesAreNotMergedTogether() throws Exception {
        CapturingSink sink = new CapturingSink();
        ObservationExporter e = exporter(cfg("failures.aggregation.window.ms", 60_000), sink);
        e.offer(failure("10.0.0.1"));
        e.offer(failure("10.0.0.2"));
        e.offer(failure("10.0.0.1"));
        e.shutdown(5000);
        List<Map<String, Object>> events = sink.events("CERTIFICATE_VALIDATION_FAILED");
        assertEquals(3, events.size(), "10.0.0.1 first, 10.0.0.2 first, then the 10.0.0.1 summary");
        assertEquals(3L, events.stream().mapToLong(m -> ((Number) m.get("count")).longValue()).sum());
    }

    @Test
    void retriesAreBoundedAndRefusalsAreNotRetried() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        AtomicInteger status = new AtomicInteger(503);
        AtomicReference<String> body = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/events", x -> {
            calls.incrementAndGet();
            body.set(new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            x.sendResponseHeaders(status.get(), -1);
            x.close();
        });
        server.start();
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/api/v1/events";
            ObservationExporter e = exporter(cfg("export.max.retries", 2, "export.retry.backoff.ms", 10), new ObservationExporter.HttpSink(url, 1000));
            e.offer(principalEvent());
            waitFor(() -> e.exportDropped.get() == 1);
            assertEquals(3, calls.get(), "1 attempt + 2 retries on 503");

            calls.set(0);
            status.set(400);
            e.offer(principalEvent());
            waitFor(() -> e.exportDropped.get() == 2);
            assertEquals(1, calls.get(), "a 400 is a definitive refusal");

            status.set(202);
            e.offer(principalEvent());
            waitFor(() -> e.exported.get() == 1);
            assertTrue(body.get().startsWith("[{\"eventId\":"), body.get());
            assertTrue(body.get().contains("\"eventType\":\"PRINCIPAL_RESOLVED\""));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void shutdownExportsWhatIsQueued() throws Exception {
        CapturingSink sink = new CapturingSink();
        ObservationExporter e = exporter(cfg("batch.linger.ms", 2000), sink);
        for (int i = 0; i < 5; i++) e.offer(principalEvent());
        e.shutdown(5000);
        assertEquals(5, sink.events("PRINCIPAL_RESOLVED").size());
        assertTrue(!e.offer(principalEvent()), "a stopped exporter refuses (and counts) new observations");
    }

    @Test
    void healthEventsUseTheMetricNamesOfTheHealthDashboard() throws Exception {
        CapturingSink sink = new CapturingSink();
        ObservationRuntime rt = ObservationRuntime.installForTests(cfg("health.interval.ms", 100), List.of(sink));
        rt.sslEngineFactoryConfigured = true;
        Map<String, Object> h = sink.await("EXTENSION_HEALTH", 1, 10_000).get(0);
        @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) h.get("metrics");
        for (String k : List.of("mode", "queueSize", "queueCapacity", "emitted", "dropped", "sent", "sendFailures", "buildCalls", "dedupHits", "tlsRejections"))
            assertTrue(m.containsKey(k), k);
        assertEquals("OBSERVATION_ONLY", m.get("mode"));
        assertEquals(List.of("ssl-engine-factory"), m.get("components"));
    }

    private static void waitFor(java.util.function.BooleanSupplier c) throws InterruptedException {
        long end = System.currentTimeMillis() + 10_000;
        while (!c.getAsBoolean() && System.currentTimeMillis() < end) Thread.sleep(20);
        assertTrue(c.getAsBoolean(), "condition not reached in time");
    }
}
