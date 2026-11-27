package io.confluent.csta.certguard.observability.common;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Settings of the observation pipeline, read from the broker configuration ({@code certguard.observability.*}).
 * The first extension instance configured in a JVM creates the shared pipeline; later instances reuse it.
 *
 * <pre>
 * certguard.observability.collector.url          inventory endpoint (POST JSON array); empty = no HTTP export
 * certguard.observability.exporter               http | log | http,log   (default: http when a URL is set, else log)
 * certguard.observability.queue.capacity         10000   events held in memory at most; beyond that, events are dropped and counted
 * certguard.observability.batch.size             500     events per export
 * certguard.observability.batch.linger.ms        500     longest wait for more observations before a partial batch is exported
 * certguard.observability.export.timeout.ms      3000    HTTP connect and request timeout
 * certguard.observability.export.max.retries     8       retries of a failed batch (about 90 s with the default backoff) before it is
 *                                                        dropped and counted; meanwhile new observations wait in the queue
 * certguard.observability.export.retry.backoff.ms 500    first retry delay (doubled at each retry, at most 30 s)
 * certguard.observability.failures.max.per.second 100    rejected handshakes captured per second per JVM; the rest are only counted
 * certguard.observability.failures.aggregation.window.ms 60000  identical rejections (same certificate, IP, listener, reason) merged per window
 * certguard.observability.health.interval.ms     30000   EXTENSION_HEALTH event period (0 = none)
 * certguard.observability.shutdown.timeout.ms    5000    time given to flush the queue when the JVM stops
 * certguard.observability.include.pem            true    include the public certificate (PEM) in events
 * certguard.observability.node.fqdn              node name reported in events (default: the host name)
 * </pre>
 */
public final class ObservabilityConfig {
    public static final String PREFIX = "certguard.observability.";

    public final String collectorUrl;
    public final boolean exportHttp;
    public final boolean exportLog;
    public final int queueCapacity;
    public final int batchSize;
    public final long lingerMs;
    public final long exportTimeoutMs;
    public final int maxRetries;
    public final long retryBackoffMs;
    public final int failuresPerSecond;
    public final long failureWindowMs;
    public final long healthIntervalMs;
    public final long shutdownTimeoutMs;
    public final boolean includePem;
    public final String nodeId;
    public final String nodeFqdn;
    public final String nodeRole;

    public ObservabilityConfig(Map<String, ?> c) {
        collectorUrl = str(c, "collector.url", "").trim();
        String exporter = str(c, "exporter", collectorUrl.isEmpty() ? "log" : "http").toLowerCase(Locale.ROOT);
        exportHttp = exporter.contains("http") && !collectorUrl.isEmpty();
        exportLog = exporter.contains("log");
        queueCapacity = (int) num(c, "queue.capacity", 10_000, 1);
        batchSize = (int) num(c, "batch.size", 500, 1);
        lingerMs = num(c, "batch.linger.ms", 500, 0);
        exportTimeoutMs = num(c, "export.timeout.ms", 3000, 1);
        maxRetries = (int) num(c, "export.max.retries", 8, 0);
        retryBackoffMs = num(c, "export.retry.backoff.ms", 500, 0);
        failuresPerSecond = (int) num(c, "failures.max.per.second", 100, 1);
        failureWindowMs = num(c, "failures.aggregation.window.ms", 60_000, 0);
        healthIntervalMs = num(c, "health.interval.ms", 30_000, 0);
        shutdownTimeoutMs = num(c, "shutdown.timeout.ms", 5000, 0);
        includePem = Boolean.parseBoolean(str(c, "include.pem", "true").trim());
        Object id = c.get("node.id");
        nodeId = id == null ? null : id.toString();
        nodeFqdn = str(c, "node.fqdn", hostName());
        Object roles = c.get("process.roles");
        String r = roles == null ? "" : roles.toString();
        nodeRole = r.contains("controller") ? (r.contains("broker") ? "combined" : "controller") : (r.contains("broker") ? "broker" : null);
    }

    public Map<String, Object> describe() {
        Map<String, Object> m = new LinkedHashMap<>();
        List<String> exporters = new ArrayList<>();
        if (exportHttp) exporters.add("http(" + collectorUrl + ")");
        if (exportLog) exporters.add("log");
        m.put("exporters", exporters);
        m.put("queueCapacity", queueCapacity);
        m.put("batchSize", batchSize);
        m.put("lingerMs", lingerMs);
        m.put("exportTimeoutMs", exportTimeoutMs);
        m.put("maxRetries", maxRetries);
        m.put("failuresPerSecond", failuresPerSecond);
        m.put("failureWindowMs", failureWindowMs);
        m.put("node", nodeId + "/" + nodeFqdn + "/" + nodeRole);
        return m;
    }

    private static String hostName() {
        try { return InetAddress.getLocalHost().getCanonicalHostName(); } catch (Exception e) { return null; }
    }

    static String str(Map<String, ?> c, String key, String dflt) {
        Object v = c.get(PREFIX + key);
        return v == null ? dflt : v.toString();
    }

    private static long num(Map<String, ?> c, String key, long dflt, long min) {
        String v = str(c, key, null);
        if (v == null || v.isBlank()) return dflt;
        try {
            return Math.max(min, Long.parseLong(v.trim()));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(PREFIX + key + " must be a number, got '" + v + "'", e);
        }
    }
}
