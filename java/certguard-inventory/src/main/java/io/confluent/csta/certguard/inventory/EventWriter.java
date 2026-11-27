package io.confluent.csta.certguard.inventory;

import io.confluent.csta.certguard.inventory.crl.RevocationMonitor;
import io.confluent.csta.certguard.inventory.db.AlertDao;
import io.confluent.csta.certguard.inventory.db.CertificateDao;
import io.confluent.csta.certguard.inventory.db.Db;
import io.confluent.csta.certguard.inventory.db.IdentityDao;
import io.confluent.csta.certguard.inventory.db.Jdbc;
import io.confluent.csta.certguard.inventory.model.AlertCandidate;
import io.confluent.csta.certguard.inventory.model.CertificateMeta;
import io.confluent.csta.certguard.inventory.model.CertificateRecord;
import io.confluent.csta.certguard.inventory.model.Event;
import io.confluent.csta.certguard.inventory.model.Identity;
import io.confluent.csta.certguard.inventory.rules.AnomalyRules;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Bounded in-memory queue + single writer thread. Ingest handlers only enqueue; this thread persists batches in one
 * transaction each and applies the per-event rules. A batch is retried while the database is unavailable, so no event
 * is lost during an outage. An event the database rejects (bad data) is dropped and counted, so it cannot block the
 * events after it.
 */
public final class EventWriter implements Runnable {
    private static final JsonLog LOG = JsonLog.get(EventWriter.class);

    private final Db db;
    private final Config cfg;
    private final Metrics metrics;
    private final RevocationMonitor revocation;
    private final ArrayBlockingQueue<Event> queue;
    private final CertificateDao cdao = new CertificateDao();
    private final IdentityDao idao = new IdentityDao();
    private final AlertDao adao = new AlertDao();
    private final Thread thread;
    private volatile boolean running = true;
    private volatile boolean alive;

    public EventWriter(Db db, Config cfg, Metrics metrics, RevocationMonitor revocation) {
        this.db = db; this.cfg = cfg; this.metrics = metrics; this.revocation = revocation;
        this.queue = new ArrayBlockingQueue<>(cfg.ingestQueueCapacity);
        this.thread = new Thread(this, "event-writer");
        this.thread.setDaemon(true);
    }

    public void start() { alive = true; thread.start(); }

    public void stop() {
        running = false;
        thread.interrupt();
        try { thread.join(5000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }

    public boolean isAlive() { return alive && thread.isAlive(); }
    public int queueSize() { return queue.size(); }
    public int queueCapacity() { return cfg.ingestQueueCapacity; }

    /** Non-blocking enqueue; counts and reports drops when the queue is full. */
    public boolean offer(Event e) {
        if (queue.offer(e)) return true;
        metrics.eventsDropped.incrementAndGet();
        return false;
    }

    @Override public void run() {
        List<Event> batch = new ArrayList<>(cfg.ingestBatchSize);
        try {
            while (running) {
                Event first = queue.poll(250, TimeUnit.MILLISECONDS);
                if (first == null) continue;
                batch.clear();
                batch.add(first);
                queue.drainTo(batch, cfg.ingestBatchSize - 1);
                persistWithRetry(batch);
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        } catch (Throwable t) {
            LOG.error("writer thread died", t);
        } finally {
            alive = false;
            LOG.info("writer stopped", "remainingInQueue", queue.size());
        }
    }

    private void persistWithRetry(List<Event> batch) throws InterruptedException {
        int attempt = 0;
        while (running) {
            try {
                record(db.tx(c -> persistBatch(c, batch)), batch.size());
                return;
            } catch (SQLException e) {
                if (!isTransient(e)) { persistOneByOne(batch, e); return; }
                attempt++;
                metrics.batchesFailed.incrementAndGet();
                long backoff = Math.min(30_000L, 500L * (1L << Math.min(attempt, 6)));
                LOG.error("database unavailable; retrying the batch", e, "attempt", attempt, "batchSize", batch.size(), "backoffMs", backoff, "sqlState", e.getSQLState());
                Thread.sleep(backoff);
            } catch (RuntimeException e) {
                persistOneByOne(batch, e);
                return;
            }
        }
    }

    /** The database rejected the batch because of its content: store each event on its own, drop the ones it rejects. */
    private void persistOneByOne(List<Event> batch, Exception cause) throws InterruptedException {
        metrics.batchesFailed.incrementAndGet();
        LOG.warn("batch rejected by the database; storing its events one by one", "batchSize", batch.size(), "error", String.valueOf(cause.getMessage()));
        for (Event e : batch) {
            while (running) {
                try {
                    record(db.tx(c -> persistBatch(c, List.of(e))), 1);
                    break;
                } catch (SQLException ex) {
                    if (isTransient(ex)) { Thread.sleep(1000L); continue; }
                    dropInvalid(e, ex);
                    break;
                } catch (RuntimeException ex) {
                    dropInvalid(e, ex);
                    break;
                }
            }
        }
    }

    private void dropInvalid(Event e, Exception cause) {
        metrics.eventsInvalid.incrementAndGet();
        LOG.warn("event dropped: rejected by the database", "eventId", e.eventId, "eventType", e.eventType, "error", String.valueOf(cause.getMessage()));
    }

    private void record(int[] res, int size) {
        metrics.eventsPersisted.addAndGet(res[0]);
        metrics.eventsDuplicate.addAndGet(res[1]);
        metrics.lastIngestAt.set(Instant.now());
        LOG.debug("batch persisted", "size", size, "stored", res[0], "duplicates", res[1]);
    }

    /** Connection, resource and transaction-conflict errors; a null state comes from the pool (no connection available). */
    static boolean isTransient(SQLException e) {
        String s = e.getSQLState();
        return s == null || s.startsWith("08") || s.startsWith("40") || s.startsWith("53") || s.startsWith("57");
    }

    /** Returns {stored, duplicates}. */
    private int[] persistBatch(Connection c, List<Event> batch) throws SQLException {
        Map<String, Identity> identities = idao.loadAll(c);
        int stored = 0, dup = 0;
        for (Event e : batch) {
            if (processOne(c, e, identities)) stored++; else dup++;
        }
        return new int[]{stored, dup};
    }

    private boolean processOne(Connection c, Event e, Map<String, Identity> identities) throws SQLException {
        String fp = null;
        boolean newCert = false;
        CertificateMeta m = e.certificate;
        String principal = e.attributedPrincipal();
        Identity identity = principal == null ? null : identities.get(principal);
        if (m != null && m.isValid()) {
            fp = m.normalizedFingerprint();
            String type = identity == null ? "UNKNOWN" : identity.identityType;
            newCert = cdao.ensureCertificate(c, m, principal, type, e.timestamp);
            if (newCert) {
                revocation.evaluateNew(c, fp, m.issuerDn, m.serialNumber, m.serialNumberHex, Instant.now());
                if (m.crlDistributionPoints != null) {
                    for (String url : m.crlDistributionPoints) {
                        if (url != null && !revocation.allowlistedUrls().contains(url)) adao.raise(c, AnomalyRules.crldpNotAllowlisted(fp, principal, url, m.issuerDn));
                    }
                }
            }
        }
        String ip = Jdbc.ipOrNull(e.sourceIp());
        if (!cdao.insertObservation(c, e, fp, ip)) return false; // duplicate eventId: nothing else changes

        if (fp != null) {
            cdao.touchCertificate(c, fp, e);
            if (ip != null) cdao.upsertSource(c, fp, ip, e.nodeFqdn(), e.listener, e.timestamp, e.effectiveCount());
            CertificateRecord rec = cdao.loadRecord(c, fp);
            if (identity != null && rec != null && "UNKNOWN".equals(rec.certificateType)) { idao.rederiveCertificateTypes(c, principal); rec.certificateType = identity.identityType; }

            AlertCandidate unexpected = AnomalyRules.privilegedUnexpectedIp(identity, fp, ip, e.nodeFqdn(), e.listener);
            if (unexpected != null) adao.raise(c, unexpected.detail("last_seen", String.valueOf(e.timestamp)).detail("detected_by", "ingest"));
            if (rec != null && e.isUse()) {
                if (rec.isRetired()) adao.raise(c, AnomalyRules.retiredCertificateUsed(rec, e.timestamp, ip, e.nodeFqdn()).detail("detected_by", "ingest"));
                if (RevocationMonitor.REVOKED.equals(rec.revocationStatus) && (rec.revocationDate == null || e.timestamp.isAfter(rec.revocationDate)))
                    adao.raise(c, AnomalyRules.revokedCertificateUsed(rec, e.timestamp, ip, e.nodeFqdn()).detail("detected_by", "ingest"));
            }
            if (newCert && rec != null && (principal == null || identity == null)) adao.raise(c, AnomalyRules.unknownIdentity(rec));
        }
        if ("REJECTED".equals(e.eventType) || "REJECTED".equals(e.outcome)) adao.raise(c, AnomalyRules.rejectedAuthentication(e, fp, ip));
        return true;
    }
}
