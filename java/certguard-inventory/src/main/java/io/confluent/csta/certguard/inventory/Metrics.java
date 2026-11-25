package io.confluent.csta.certguard.inventory;

import java.time.Instant;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/** In-memory counters/gauges exposed in Prometheus text format by /metrics (low cardinality only). */
public final class Metrics {
    public final AtomicLong eventsReceived = new AtomicLong();
    public final AtomicLong eventsPersisted = new AtomicLong();
    public final AtomicLong eventsDropped = new AtomicLong();
    public final AtomicLong eventsDuplicate = new AtomicLong();
    public final AtomicLong eventsInvalid = new AtomicLong();
    public final AtomicLong batchesFailed = new AtomicLong();
    public final AtomicLong requestsRejected = new AtomicLong();
    public final AtomicReference<Instant> lastIngestAt = new AtomicReference<>();
    public final AtomicReference<Instant> lastCrlRefreshAt = new AtomicReference<>();
    public final AtomicReference<Instant> lastCrlFailureAt = new AtomicReference<>();
    public final Instant startedAt = Instant.now();

    /** Labelled gauges refreshed periodically from the DB: name -> (label value -> gauge). */
    private final ConcurrentHashMap<String, ConcurrentSkipListMap<String, Double>> labelled = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Double> simple = new ConcurrentHashMap<>();

    public void setGauge(String name, double v) { simple.put(name, v); }

    public void replaceLabelled(String name, Map<String, Double> values) {
        labelled.put(name, new ConcurrentSkipListMap<>(values));
    }

    public Map<String, Double> simpleGauges() { return new TreeMap<>(simple); }

    public Map<String, ConcurrentSkipListMap<String, Double>> labelledGauges() { return new TreeMap<>(labelled); }
}
