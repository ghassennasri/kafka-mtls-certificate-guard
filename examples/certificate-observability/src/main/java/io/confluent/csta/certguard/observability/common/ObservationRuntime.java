package io.confluent.csta.certguard.observability.common;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.management.ObjectName;
import java.lang.management.ManagementFactory;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * State shared by every instance of the two extensions in one JVM. Kafka creates a principal builder per connection
 * and an SSL engine factory per listener (and again on reconfiguration), so the exporter thread, the counters and the
 * handshake registry live here and are created once.
 *
 * <p>If the pipeline cannot be created (for example an invalid {@code certguard.observability.*} value), {@link #get}
 * logs the error once and returns null: the extensions then only delegate to Kafka, and authentication is unaffected.
 */
public final class ObservationRuntime implements ObservationRuntimeMBean {
    private static final Logger log = LoggerFactory.getLogger(ObservationRuntime.class);
    private static volatile ObservationRuntime instance;
    private static volatile boolean failed;

    public final ObservabilityConfig config;
    public final ObservationExporter exporter;
    public final HandshakeRegistry handshakes = new HandshakeRegistry(50_000);
    public final Instant startedAt = Instant.now();
    private final PerSecondLimiter failureLimiter;
    private final RateLimitedLog rlog = new RateLimitedLog(log, 60_000);

    public volatile boolean principalBuilderConfigured;
    public volatile boolean sslEngineFactoryConfigured;
    public final AtomicLong buildCalls = new AtomicLong();
    public final AtomicLong repeatedBuildCalls = new AtomicLong();
    public final AtomicLong principalEvents = new AtomicLong();
    public final AtomicLong validationSucceeded = new AtomicLong();
    public final AtomicLong validationFailed = new AtomicLong();
    public final AtomicLong failuresRateLimited = new AtomicLong();
    public final AtomicLong observationErrors = new AtomicLong();
    public final AtomicLong selfChecksIgnored = new AtomicLong();

    /** The JVM-wide runtime, created by the first caller; null when observation is unavailable (see class comment). */
    public static ObservationRuntime get(Map<String, ?> configs) {
        ObservationRuntime r = instance;
        if (r != null || failed) return r;
        synchronized (ObservationRuntime.class) {
            if (instance == null && !failed) {
                try {
                    ObservabilityConfig cfg = new ObservabilityConfig(configs);
                    instance = new ObservationRuntime(cfg, defaultSinks(cfg));
                    instance.registerJmx();
                    Thread hook = new Thread(() -> instance.exporter.shutdown(cfg.shutdownTimeoutMs), "certguard-observability-shutdown");
                    Runtime.getRuntime().addShutdownHook(hook);
                    log.info("certificate observability started (observation only, no security decision): {}", cfg.describe());
                } catch (Throwable t) {
                    failed = true;
                    log.error("certificate observability disabled: {}. Kafka authentication continues unchanged.", t.toString());
                }
            }
            return instance;
        }
    }

    ObservationRuntime(ObservabilityConfig config, List<ObservationExporter.Sink> sinks) {
        this.config = config;
        this.failureLimiter = new PerSecondLimiter(config.failuresPerSecond);
        this.exporter = new ObservationExporter(config, sinks, this::metrics);
    }

    private static List<ObservationExporter.Sink> defaultSinks(ObservabilityConfig cfg) {
        List<ObservationExporter.Sink> sinks = new ArrayList<>(2);
        if (cfg.exportHttp) sinks.add(new ObservationExporter.HttpSink(cfg.collectorUrl, cfg.exportTimeoutMs));
        if (cfg.exportLog) sinks.add(new ObservationExporter.LogSink());
        return sinks;
    }

    /** Hands an observation to the exporter. Never throws and never blocks. */
    public void submit(Observation o) {
        try {
            exporter.offer(o);
        } catch (Throwable t) {
            observationErrors.incrementAndGet();
        }
    }

    /** Admission control for rejected handshakes, so a failure storm cannot flood the queue: beyond the limit, only count. */
    public boolean admitFailure() {
        if (failureLimiter.tryAcquire()) return true;
        failuresRateLimited.incrementAndGet();
        return false;
    }

    /** Records a problem of the observation code itself (never of Kafka's authentication) and logs it at most once a minute. */
    public void observationError(String where, Throwable t) {
        observationErrors.incrementAndGet();
        rlog.warn(where, "certificate observation failed in {} (authentication unaffected): {}", where, t.toString());
    }

    /** Health metrics; key names follow the enforcement extension where the meaning is the same, so the health dashboard reads both. */
    public Map<String, Object> metrics() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("mode", "OBSERVATION_ONLY");
        List<String> components = new ArrayList<>(2);
        if (sslEngineFactoryConfigured) components.add(Observation.SSL_ENGINE_FACTORY);
        if (principalBuilderConfigured) components.add(Observation.PRINCIPAL_BUILDER);
        m.put("components", components);
        m.put("queueSize", exporter.queueSize());
        m.put("queueCapacity", exporter.queueCapacity());
        m.put("emitted", exporter.offered.get());
        m.put("dropped", exporter.dropped.get());
        m.put("sent", exporter.exported.get());
        m.put("sendFailures", exporter.exportFailures.get());
        m.put("exportDropped", exporter.exportDropped.get());
        m.put("buildCalls", buildCalls.get());
        m.put("dedupHits", repeatedBuildCalls.get());
        m.put("principalEvents", principalEvents.get());
        m.put("validationSucceeded", validationSucceeded.get());
        m.put("tlsRejections", validationFailed.get());
        m.put("failuresRateLimited", failuresRateLimited.get());
        m.put("selfChecksIgnored", selfChecksIgnored.get());
        m.put("failuresAggregated", exporter.failuresAggregated.get());
        m.put("observationErrors", observationErrors.get() + exporter.observationErrors.get());
        m.put("handshakeRegistrySize", handshakes.size());
        m.put("handshakeRegistryOverflow", handshakes.overflow.get());
        m.put("lastExportAt", exporter.lastExportMs() == 0 ? null : Instant.ofEpochMilli(exporter.lastExportMs()).toString());
        m.put("startedAt", startedAt.toString());
        return m;
    }

    private void registerJmx() {
        try {
            ManagementFactory.getPlatformMBeanServer().registerMBean(this, new ObjectName("io.confluent.csta.certguard.observability:type=CertificateObservability"));
        } catch (Exception e) {
            log.warn("certificate observability JMX registration failed: {}", e.toString());
        }
    }

    // ---- JMX ----
    @Override public long getQueueSize() { return exporter.queueSize(); }
    @Override public long getEmitted() { return exporter.offered.get(); }
    @Override public long getDropped() { return exporter.dropped.get(); }
    @Override public long getExported() { return exporter.exported.get(); }
    @Override public long getExportFailures() { return exporter.exportFailures.get(); }
    @Override public long getExportDropped() { return exporter.exportDropped.get(); }
    @Override public long getPrincipalEvents() { return principalEvents.get(); }
    @Override public long getValidationSucceeded() { return validationSucceeded.get(); }
    @Override public long getValidationFailed() { return validationFailed.get(); }
    @Override public long getFailuresRateLimited() { return failuresRateLimited.get(); }
    @Override public long getObservationErrors() { return observationErrors.get() + exporter.observationErrors.get(); }

    // ---- tests ----
    /** Test hook: installs a runtime with the given sinks as the JVM-wide instance. */
    public static synchronized ObservationRuntime installForTests(ObservabilityConfig cfg, List<ObservationExporter.Sink> sinks) {
        resetForTests();
        instance = new ObservationRuntime(cfg, sinks);
        return instance;
    }

    /** Test hook: stops and forgets the JVM-wide instance. */
    public static synchronized void resetForTests() {
        if (instance != null) instance.exporter.shutdown(2000);
        instance = null;
        failed = false;
    }

    /** At most {@code max} permits per wall-clock second, shared by all network threads, lock-free. */
    static final class PerSecondLimiter {
        private final int max;
        private final AtomicLong second = new AtomicLong();
        private final AtomicInteger used = new AtomicInteger();

        PerSecondLimiter(int max) { this.max = max; }

        boolean tryAcquire() {
            long now = System.currentTimeMillis() / 1000;
            long s = second.get();
            if (s != now && second.compareAndSet(s, now)) used.set(0);
            return used.incrementAndGet() <= max;
        }
    }
}
