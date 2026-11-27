package io.confluent.csta.certguard.observability.common;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * Bounded, asynchronous export of observations.
 * <ul>
 *   <li>Kafka network threads only call {@link #offer}: a non-blocking insert into a bounded queue. When the queue is
 *       full the observation is dropped and counted; the caller never waits.</li>
 *   <li>One daemon thread turns observations into events (certificate parsing, hashing, JSON), merges identical
 *       rejections, and exports batches through the configured sinks (HTTP and/or a log line per event).</li>
 *   <li>A failed batch is retried a bounded number of times with growing backoff (default about 90 s in all) while
 *       new observations wait in the queue; then it is dropped and counted. The thread never touches a database or a
 *       local file.</li>
 * </ul>
 */
public final class ObservationExporter {
    private static final Logger log = LoggerFactory.getLogger(ObservationExporter.class);
    /** Dedicated logger of the "log" exporter: one JSON event per line, for an existing log collection pipeline. */
    public static final Logger EVENTS = LoggerFactory.getLogger("io.confluent.csta.certguard.observability.events");

    /** Destination of a batch of events. Throws {@link Rejected} for a definitive refusal (no retry). */
    public interface Sink {
        void send(List<Map<String, Object>> events) throws Exception;
    }

    public static final class Rejected extends Exception {
        public Rejected(String message) { super(message); }
    }

    private final ObservabilityConfig cfg;
    private final List<Sink> sinks;
    private final ArrayBlockingQueue<Observation> queue;
    private final Supplier<Map<String, Object>> healthMetrics;
    private final RateLimitedLog rlog = new RateLimitedLog(log, 60_000);
    private final Map<String, long[]> failureWindows = new LinkedHashMap<>();   // key -> {windowStartMs, suppressedCount}; exporter thread only
    private final Map<String, Observation> failureFirst = new LinkedHashMap<>();
    private final Thread worker;
    private volatile boolean running = true;
    private long nextHealthMs;

    public final AtomicLong offered = new AtomicLong();
    public final AtomicLong dropped = new AtomicLong();
    public final AtomicLong exported = new AtomicLong();
    public final AtomicLong exportFailures = new AtomicLong();
    public final AtomicLong exportDropped = new AtomicLong();
    public final AtomicLong observationErrors = new AtomicLong();
    public final AtomicLong failuresAggregated = new AtomicLong();
    private volatile long lastExportMs;

    public ObservationExporter(ObservabilityConfig cfg, List<Sink> sinks, Supplier<Map<String, Object>> healthMetrics) {
        this.cfg = cfg;
        this.sinks = sinks;
        this.healthMetrics = healthMetrics;
        this.queue = new ArrayBlockingQueue<>(cfg.queueCapacity);
        this.nextHealthMs = cfg.healthIntervalMs > 0 ? System.currentTimeMillis() + Math.min(5000, cfg.healthIntervalMs) : Long.MAX_VALUE;
        this.worker = new Thread(this::run, "certguard-observability-exporter");
        this.worker.setDaemon(true);
        this.worker.start();
    }

    /** Non-blocking. Returns false, and counts a drop, when the queue is full or the exporter is stopping. */
    public boolean offer(Observation o) {
        if (running && queue.offer(o)) { offered.incrementAndGet(); return true; }
        dropped.incrementAndGet();
        return false;
    }

    public int queueSize() { return queue.size(); }
    public int queueCapacity() { return cfg.queueCapacity; }
    public long lastExportMs() { return lastExportMs; }
    public long suppressedLogLines() { return rlog.suppressedTotal(); }

    /** Stops accepting observations, exports what is queued within the timeout, then stops the thread. */
    public void shutdown(long timeoutMs) {
        running = false;
        try {
            worker.join(Math.max(1, timeoutMs));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (worker.isAlive()) worker.interrupt();
    }

    private void run() {
        List<Observation> taken = new ArrayList<>(cfg.batchSize);
        List<Map<String, Object>> batch = new ArrayList<>(cfg.batchSize);
        while (running || !queue.isEmpty()) {
            try {
                taken.clear();
                batch.clear();
                Observation first = queue.poll(1000, TimeUnit.MILLISECONDS);
                if (first != null) fill(first, taken);
                long now = System.currentTimeMillis();
                flushExpiredFailures(now, !running, batch);      // before converting, so a closed window is reported first
                for (Observation o : taken) convert(o, now, batch);
                if (!running) flushExpiredFailures(now, true, batch);
                if (now >= nextHealthMs) { batch.add(health()); nextHealthMs = now + cfg.healthIntervalMs; }
                if (!batch.isEmpty()) export(batch);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Throwable t) {
                observationErrors.incrementAndGet();
                rlog.warn("loop", "observation exporter iteration failed: {}", t.toString());
            }
        }
    }

    /** Collects up to batch.size observations, waiting at most batch.linger.ms after the first one. */
    private void fill(Observation first, List<Observation> taken) throws InterruptedException {
        taken.add(first);
        long deadline = System.currentTimeMillis() + cfg.lingerMs;
        while (taken.size() < cfg.batchSize) {
            queue.drainTo(taken, cfg.batchSize - taken.size());
            long left = deadline - System.currentTimeMillis();
            if (taken.size() >= cfg.batchSize || left <= 0 || !running) return;
            Observation next = queue.poll(left, TimeUnit.MILLISECONDS);
            if (next == null) return;
            taken.add(next);
        }
    }

    /** Observation -> event. A rejection already reported in the current window only increments that window's count. */
    private void convert(Observation o, long now, List<Map<String, Object>> batch) {
        try {
            if (o.type == Observation.Type.CERTIFICATE_VALIDATION_FAILED && cfg.failureWindowMs > 0) {
                String key = o.failureKey();
                long[] w = failureWindows.get(key);
                if (w != null && now - w[0] < cfg.failureWindowMs) {
                    w[1] += o.count;
                    failuresAggregated.addAndGet(o.count);
                    return;
                }
                if (failureWindows.size() >= 10_000) flushExpiredFailures(Long.MAX_VALUE, true, batch); // bounded memory
                failureWindows.put(key, new long[]{now, 0});
                failureFirst.put(key, o);
            }
            batch.add(o.toEvent(cfg));
        } catch (Throwable t) {
            observationErrors.incrementAndGet();
            rlog.warn("convert", "could not convert an observation ({}): {}", o.type, t.toString());
        }
    }

    /** Emits one summary event per closed window that merged rejections, so totals stay exact (count = merged rejections). */
    private void flushExpiredFailures(long now, boolean all, List<Map<String, Object>> batch) {
        for (Iterator<Map.Entry<String, long[]>> it = failureWindows.entrySet().iterator(); it.hasNext(); ) {
            Map.Entry<String, long[]> e = it.next();
            long[] w = e.getValue();
            if (!all && now - w[0] < cfg.failureWindowMs) continue;
            Observation firstSeen = failureFirst.remove(e.getKey());
            it.remove();
            if (w[1] == 0 || firstSeen == null) continue;
            Observation summary = copyFailure(firstSeen, w[1]);
            try { batch.add(summary.toEvent(cfg)); } catch (Throwable t) { observationErrors.incrementAndGet(); }
        }
    }

    private static Observation copyFailure(Observation f, long count) {
        Observation s = new Observation(Observation.Type.CERTIFICATE_VALIDATION_FAILED);
        s.component = f.component; s.chain = f.chain; s.mapper = f.mapper; s.sourceIp = f.sourceIp; s.listener = f.listener;
        s.tlsProtocol = f.tlsProtocol; s.tlsCipher = f.tlsCipher; s.handshakeObserved = f.handshakeObserved; s.outcome = f.outcome;
        s.reason = f.reason + " [" + count + " identical rejections merged since the first one was reported]";
        s.count = count;
        return s;
    }

    private Map<String, Object> health() {
        Observation h = new Observation(Observation.Type.EXTENSION_HEALTH);
        h.metrics = healthMetrics.get();
        return h.toEvent(cfg);
    }

    private void export(List<Map<String, Object>> batch) throws InterruptedException {
        for (Sink sink : sinks) {
            long backoff = cfg.retryBackoffMs;
            for (int attempt = 0; ; attempt++) {
                try {
                    sink.send(batch);
                    exported.addAndGet(batch.size());
                    lastExportMs = System.currentTimeMillis();
                    break;
                } catch (Rejected r) {
                    exportFailures.incrementAndGet();
                    exportDropped.addAndGet(batch.size());
                    rlog.warn("rejected", "observation batch of {} events refused by {}: {} (dropped)", batch.size(), sink, r.getMessage());
                    break;
                } catch (Exception e) {
                    exportFailures.incrementAndGet();
                    if (attempt >= cfg.maxRetries || !running) {
                        exportDropped.addAndGet(batch.size());
                        rlog.warn("unreachable", "observation batch of {} events not exported after {} attempts to {}: {} (dropped)",
                                batch.size(), attempt + 1, sink, e.toString());
                        break;
                    }
                    rlog.warn("retrying", "observation export to {} failed ({}); retrying a batch of {} events, new observations wait in the queue",
                            sink, e.toString(), batch.size());
                    Thread.sleep(backoff);
                    backoff = Math.min(backoff * 2, 30_000);
                }
            }
        }
    }

    /** POSTs the batch as a JSON array. 2xx = delivered, 4xx = refused (not retried), anything else = retried. */
    public static final class HttpSink implements Sink {
        private final URI uri;
        private final Duration timeout;
        private final HttpClient http;

        public HttpSink(String url, long timeoutMs) {
            this.uri = URI.create(url);
            this.timeout = Duration.ofMillis(timeoutMs);
            this.http = HttpClient.newBuilder().connectTimeout(timeout).version(HttpClient.Version.HTTP_1_1).build();
        }

        @Override
        public void send(List<Map<String, Object>> events) throws Exception {
            HttpRequest req = HttpRequest.newBuilder(uri).timeout(timeout).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(Json.write(events), StandardCharsets.UTF_8)).build();
            int status = http.send(req, HttpResponse.BodyHandlers.discarding()).statusCode();
            if (status / 100 == 2) return;
            if (status / 100 == 4) throw new Rejected("HTTP " + status);
            throw new java.io.IOException("HTTP " + status);
        }

        @Override public String toString() { return uri.toString(); }
    }

    /** Writes each event as one JSON line through the {@link #EVENTS} logger (from the exporter thread). */
    public static final class LogSink implements Sink {
        @Override
        public void send(List<Map<String, Object>> events) {
            for (Map<String, Object> e : events) EVENTS.info(Json.write(e));
        }

        @Override public String toString() { return "log"; }
    }
}
