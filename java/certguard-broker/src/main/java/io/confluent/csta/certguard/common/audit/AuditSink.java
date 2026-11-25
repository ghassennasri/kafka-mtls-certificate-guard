package io.confluent.csta.certguard.common.audit;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedWriter;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Bounded, asynchronous audit pipeline. Producers (Kafka network threads) only do a non-blocking {@code offer};
 * a single daemon thread writes JSON lines to the local audit file and ships batches to the inventory collector.
 * Queue overflow drops the newest event and increments {@link #dropped} (never blocks a network thread).
 */
public final class AuditSink implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(AuditSink.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final BlockingQueue<ObservationEvent> queue;
    private final int capacity;
    private final Path auditFile;
    private final URI collectorUri;
    private final boolean includePem;
    private final long flushMillis;
    private final HttpClient http;
    private final Thread worker;
    private volatile boolean running = true;

    public final AtomicLong emitted = new AtomicLong();
    public final AtomicLong dropped = new AtomicLong();
    public final AtomicLong sent = new AtomicLong();
    public final AtomicLong sendFailures = new AtomicLong();
    public final AtomicLong fileWriteFailures = new AtomicLong();
    private volatile long lastSuccessfulSendEpochMs = 0;

    public AuditSink(int capacity, Path auditFile, String collectorUrl, boolean includePem, long flushMillis, long httpTimeoutMs) {
        this.capacity = capacity;
        this.queue = new ArrayBlockingQueue<>(capacity);
        this.auditFile = auditFile;
        this.collectorUri = (collectorUrl == null || collectorUrl.isBlank()) ? null : URI.create(collectorUrl);
        this.includePem = includePem;
        this.flushMillis = flushMillis;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofMillis(httpTimeoutMs)).build();
        this.worker = new Thread(this::run, "certguard-audit-sink");
        this.worker.setDaemon(true);
        this.worker.start();
    }

    /** Non-blocking. Returns false (and counts a drop) when the queue is full. */
    public boolean offer(ObservationEvent event) {
        if (queue.offer(event)) { emitted.incrementAndGet(); return true; }
        dropped.incrementAndGet();
        return false;
    }

    public int queueSize() { return queue.size(); }
    public int capacity() { return capacity; }
    public long lastSuccessfulSendEpochMs() { return lastSuccessfulSendEpochMs; }

    private void run() {
        List<ObservationEvent> batch = new ArrayList<>(512);
        while (running || !queue.isEmpty()) {
            try {
                ObservationEvent first = queue.poll(flushMillis, TimeUnit.MILLISECONDS);
                if (first == null) continue;
                batch.clear();
                batch.add(first);
                queue.drainTo(batch, 511);
                List<Map<String, Object>> payload = new ArrayList<>(batch.size());
                for (ObservationEvent e : batch) payload.add(e.toMap(includePem));
                writeFile(payload);
                ship(payload);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (Throwable t) {
                log.warn("audit sink iteration failed: {}", t.toString());
            }
        }
    }

    private void writeFile(List<Map<String, Object>> payload) {
        if (auditFile == null) return;
        try {
            Files.createDirectories(auditFile.getParent());
            try (BufferedWriter w = Files.newBufferedWriter(auditFile, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                for (Map<String, Object> m : payload) { w.write(MAPPER.writeValueAsString(m)); w.newLine(); }
            }
        } catch (IOException e) {
            fileWriteFailures.incrementAndGet();
            if (fileWriteFailures.get() % 100 == 1) log.warn("cannot write audit file {}: {}", auditFile, e.toString());
        }
    }

    private void ship(List<Map<String, Object>> payload) {
        if (collectorUri == null) return;
        try {
            String body = MAPPER.writeValueAsString(payload);
            HttpRequest req = HttpRequest.newBuilder(collectorUri).timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build();
            HttpResponse<Void> resp = http.send(req, HttpResponse.BodyHandlers.discarding());
            if (resp.statusCode() / 100 == 2) { sent.addAndGet(payload.size()); lastSuccessfulSendEpochMs = System.currentTimeMillis(); }
            else { sendFailures.incrementAndGet(); if (sendFailures.get() % 50 == 1) log.warn("collector returned HTTP {}", resp.statusCode()); }
        } catch (Exception e) {
            sendFailures.incrementAndGet();
            if (sendFailures.get() % 50 == 1) log.warn("collector unreachable ({}): events kept in local audit file only", e.toString());
        }
    }

    @Override
    public void close() {
        running = false;
        worker.interrupt();
    }
}
