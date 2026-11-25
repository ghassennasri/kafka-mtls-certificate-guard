package io.confluent.csta.certguard.inventory;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/** All runtime configuration comes from environment variables (documented in docs/inventory-service.md). */
public final class Config {
    /** Declared first: the field initialisers below record their effective value here. */
    private final Map<String, String> effective = new LinkedHashMap<>();

    public final String httpBind = str("HTTP_BIND", "0.0.0.0");
    public final int httpPort = integer("HTTP_PORT", 8080);
    public final int httpThreads = integer("HTTP_THREADS", 16);
    public final long maxBodyBytes = longv("MAX_BODY_BYTES", 8L * 1024 * 1024);

    public final String dbUrl = str("DB_URL", "jdbc:postgresql://postgres:5432/inventory");
    public final String dbUser = str("DB_USER", "inventory");
    public final String dbPassword = required("DB_PASSWORD");
    public final int dbPoolSize = integer("DB_POOL_SIZE", 8);

    public final int ingestQueueCapacity = integer("INGEST_QUEUE_CAPACITY", 50_000);
    public final int ingestBatchSize = integer("INGEST_BATCH_SIZE", 500);

    public final String crlEndpointsFile = str("CRL_ENDPOINTS_FILE", null);
    public final int crlRefreshSeconds = integer("CRL_REFRESH_SECONDS", 30);
    public final int crlTimeoutMs = integer("CRL_TIMEOUT_MS", 3000);
    public final long crlMaxBytes = longv("CRL_MAX_BYTES", 1_572_864L);
    public final int crlStaleGraceSeconds = integer("CRL_STALE_GRACE_SECONDS", 0);

    public final String identitySeedFile = str("IDENTITY_SEED_FILE", null);

    public final int expiryCheckSeconds = integer("EXPIRY_CHECK_SECONDS", 15);
    public final int anomalyIntervalSeconds = integer("ANOMALY_INTERVAL_SECONDS", 15);
    public final int recentWindowSeconds = integer("RECENT_WINDOW_SECONDS", 120);
    public final int healthIntervalSeconds = integer("HEALTH_INTERVAL_SECONDS", 10);
    public final int observationRetentionDays = integer("OBSERVATION_RETENTION_DAYS", 0);

    public final String logLevel = str("LOG_LEVEL", "INFO");

    public Map<String, String> effectiveValues() { return effective; }

    private String str(String name, String def) {
        String v = System.getenv(name);
        String r = (v == null || v.isBlank()) ? def : v.trim();
        effective.put(name, name.contains("PASSWORD") ? (r == null ? null : "***") : r);
        return r;
    }

    private String required(String name) {
        String r = str(name, null);
        if (r == null) throw new IllegalArgumentException("Environment variable " + name + " is required");
        return r;
    }

    private int integer(String name, int def) { return parse(name, def, Integer::parseInt); }
    private long longv(String name, long def) { return parse(name, def, Long::parseLong); }

    private <T> T parse(String name, T def, Function<String, T> fn) {
        String v = System.getenv(name);
        T r = def;
        if (v != null && !v.isBlank()) {
            try { r = fn.apply(v.trim()); }
            catch (RuntimeException e) { throw new IllegalArgumentException("Invalid value for " + name + ": '" + v + "'"); }
        }
        effective.put(name, String.valueOf(r));
        return r;
    }
}
