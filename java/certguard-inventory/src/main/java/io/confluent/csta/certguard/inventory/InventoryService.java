package io.confluent.csta.certguard.inventory;

import io.confluent.csta.certguard.inventory.api.HttpApi;
import io.confluent.csta.certguard.inventory.crl.CrlEndpoint;
import io.confluent.csta.certguard.inventory.crl.RevocationMonitor;
import io.confluent.csta.certguard.inventory.db.AlertDao;
import io.confluent.csta.certguard.inventory.db.CertificateDao;
import io.confluent.csta.certguard.inventory.db.Db;
import io.confluent.csta.certguard.inventory.db.HealthDao;
import io.confluent.csta.certguard.inventory.db.Schema;
import io.confluent.csta.certguard.inventory.rules.AnomalyEngine;
import io.confluent.csta.certguard.inventory.rules.ExpiryMonitor;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Entry point: wires DB, ingest writer, monitors, HTTP API and the periodic tasks. */
public final class InventoryService {
    private static final JsonLog LOG = JsonLog.get(InventoryService.class);
    public static final String VERSION = "0.1.0";

    public static void main(String[] args) throws Exception {
        Config cfg = new Config();
        JsonLog.setLevel(cfg.logLevel);
        LOG.info("inventory service starting", "version", VERSION, "config", cfg.effectiveValues());

        Db db = new Db(cfg.dbUrl, cfg.dbUser, cfg.dbPassword, cfg.dbPoolSize);
        waitForSchema(db, cfg);

        List<CrlEndpoint> endpoints = loadEndpoints(cfg);
        Metrics metrics = new Metrics();
        RevocationMonitor revocation = new RevocationMonitor(db, cfg, metrics, endpoints);
        revocation.init();

        IdentitySeed seed = new IdentitySeed(db, cfg.identitySeedFile == null ? null : Path.of(cfg.identitySeedFile));
        seed.applyIfChanged();

        EventWriter writer = new EventWriter(db, cfg, metrics, revocation);
        writer.start();

        ExpiryMonitor expiry = new ExpiryMonitor(db);
        AnomalyEngine anomalies = new AnomalyEngine(db);
        HealthDao healthDao = new HealthDao();
        CertificateDao cdao = new CertificateDao();
        AlertDao adao = new AlertDao();

        ScheduledExecutorService scheduler = Executors.newScheduledThreadPool(4, r -> { Thread t = new Thread(r, "scheduler"); t.setDaemon(true); return t; });
        scheduler.scheduleWithFixedDelay(guard("crl-refresh", revocation::refreshAll), 1, cfg.crlRefreshSeconds, TimeUnit.SECONDS);
        scheduler.scheduleWithFixedDelay(guard("expiry", expiry::run), 3, cfg.expiryCheckSeconds, TimeUnit.SECONDS);
        scheduler.scheduleWithFixedDelay(guard("anomalies", anomalies::run), 5, cfg.anomalyIntervalSeconds, TimeUnit.SECONDS);
        scheduler.scheduleWithFixedDelay(guard("identity-seed", seed::applyIfChanged), 10, 10, TimeUnit.SECONDS);
        AtomicInteger healthTicks = new AtomicInteger();
        scheduler.scheduleWithFixedDelay(guard("health", () -> health(db, cfg, metrics, writer, revocation, healthDao, cdao, adao, healthTicks.incrementAndGet())), 2, cfg.healthIntervalSeconds, TimeUnit.SECONDS);

        HttpApi api = new HttpApi(cfg, db, metrics, writer, revocation, () -> scheduler.execute(guard("anomalies-on-change", anomalies::run)));
        api.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            LOG.info("shutting down");
            api.stop();
            scheduler.shutdownNow();
            writer.stop();
            db.close();
        }, "shutdown"));
        LOG.info("inventory service ready", "port", cfg.httpPort, "crlEndpoints", endpoints.size());
        Thread.currentThread().join();
    }

    private static void waitForSchema(Db db, Config cfg) throws InterruptedException {
        int attempt = 0;
        while (true) {
            try {
                Schema.apply(db, cfg.recentWindowSeconds);
                return;
            } catch (Exception e) {
                attempt++;
                LOG.warn("database not ready; retrying", "attempt", attempt, "error", e.getMessage(), "url", cfg.dbUrl);
                Thread.sleep(Math.min(10_000L, 1000L * attempt));
            }
        }
    }

    private static List<CrlEndpoint> loadEndpoints(Config cfg) {
        if (cfg.crlEndpointsFile == null) { LOG.warn("CRL_ENDPOINTS_FILE not set: revocation status will stay CRL_NOT_CONFIGURED"); return List.of(); }
        Path p = Path.of(cfg.crlEndpointsFile);
        if (!Files.exists(p)) { LOG.warn("CRL endpoints file missing: revocation status will stay CRL_NOT_CONFIGURED", "file", p.toString()); return List.of(); }
        try {
            List<CrlEndpoint> list = CrlEndpoint.load(p);
            LOG.info("CRL endpoints loaded", "file", p.toString(), "count", list.size());
            return list;
        } catch (Exception e) {
            LOG.error("CRL endpoints file invalid; no CRL will be fetched", e, "file", p.toString());
            return List.of();
        }
    }

    private static void health(Db db, Config cfg, Metrics metrics, EventWriter writer, RevocationMonitor rev, HealthDao healthDao, CertificateDao cdao, AlertDao adao, int tick) {
        boolean dbOk = db.ping();
        try {
            db.run(c -> {
                healthDao.writeHealth(c, metrics, writer.queueSize(), writer.queueCapacity(), dbOk, writer.isAlive(), VERSION);
                Map<String, Map<String, Double>> g = cdao.gauges(c);
                metrics.replaceLabelled("collector_certificates_by_type", g.get("type"));
                metrics.replaceLabelled("collector_certificates_by_revocation_status", g.get("revocation"));
                metrics.replaceLabelled("collector_certificates_by_expiry_bucket", g.get("expiry"));
                metrics.replaceLabelled("collector_certificates_by_lifecycle", g.get("lifecycle"));
                metrics.replaceLabelled("collector_certificates_by_rotation_status", g.get("rotation"));
                metrics.replaceLabelled("collector_alerts_open", adao.openCountsByType(c));
                metrics.replaceLabelled("collector_crl_last_success_age_seconds", rev.ageGauges());
                double total = 0; for (double v : g.get("type").values()) total += v;
                metrics.setGauge("collector_certificates_total", total);
                metrics.setGauge("collector_identities_total", cdao.count(c, "identities"));
                metrics.setGauge("collector_observations_total", cdao.count(c, "certificate_observations"));
                Map<String, Double> snapshot = new LinkedHashMap<>();
                snapshot.put("events_received_total", (double) metrics.eventsReceived.get());
                snapshot.put("events_persisted_total", (double) metrics.eventsPersisted.get());
                snapshot.put("events_dropped_total", (double) metrics.eventsDropped.get());
                snapshot.put("events_duplicate_total", (double) metrics.eventsDuplicate.get());
                snapshot.put("ingest_queue_size", (double) writer.queueSize());
                snapshot.put("certificates_total", total);
                healthDao.writeMetrics(c, snapshot);
                if (cfg.observationRetentionDays > 0 && tick % 60 == 1) {
                    int purged = cdao.purgeObservationsOlderThan(c, cfg.observationRetentionDays);
                    if (purged > 0) LOG.info("old observations purged", "rows", purged, "retentionDays", cfg.observationRetentionDays);
                }
            });
        } catch (Exception e) {
            LOG.error("health snapshot failed", e);
        }
    }

    private static Runnable guard(String name, Runnable r) {
        return () -> {
            try { r.run(); }
            catch (Throwable t) { LOG.error("scheduled task failed", t, "task", name); }
        };
    }
}
