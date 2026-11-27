package io.confluent.csta.certguard.observability.testkit;

import io.confluent.csta.certguard.observability.common.ObservationExporter;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/** Exporter sink that keeps every event in memory (optionally failing or slow, to test the pipeline). */
public final class CapturingSink implements ObservationExporter.Sink {
    private final List<Map<String, Object>> events = new ArrayList<>();
    public volatile Exception failWith;
    public volatile long delayMs;
    public volatile int calls;

    @Override
    public synchronized void send(List<Map<String, Object>> batch) throws Exception {
        calls++;
        if (delayMs > 0) Thread.sleep(delayMs);
        if (failWith != null) throw failWith;
        events.addAll(batch);
        notifyAll();
    }

    public synchronized List<Map<String, Object>> events(String type) {
        return events.stream().filter(e -> type == null || type.equals(e.get("eventType"))).collect(Collectors.toList());
    }

    /** Waits until at least {@code n} events match, or the timeout expires; returns the matching events. */
    public synchronized List<Map<String, Object>> await(Predicate<Map<String, Object>> match, int n, long timeoutMs) throws InterruptedException {
        long end = System.currentTimeMillis() + timeoutMs;
        while (true) {
            List<Map<String, Object>> m = events.stream().filter(match).collect(Collectors.toList());
            long left = end - System.currentTimeMillis();
            if (m.size() >= n || left <= 0) return m;
            wait(left);
        }
    }

    public List<Map<String, Object>> await(String type, int n, long timeoutMs) throws InterruptedException {
        return await(e -> type.equals(e.get("eventType")), n, timeoutMs);
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> obj(Map<String, Object> e, String key) { return (Map<String, Object>) e.get(key); }
}
