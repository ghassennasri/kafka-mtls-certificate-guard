package io.confluent.csta.certguard.inventory.rules;

import io.confluent.csta.certguard.inventory.JsonLog;
import io.confluent.csta.certguard.inventory.db.AlertDao;
import io.confluent.csta.certguard.inventory.db.CertificateDao;
import io.confluent.csta.certguard.inventory.db.Db;
import io.confluent.csta.certguard.inventory.model.AlertCandidate;
import io.confluent.csta.certguard.inventory.model.CertificateRecord;

import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Raises CERT_EXPIRED / CERT_EXPIRING alerts (one row per certificate per window) and resolves stale ones. */
public final class ExpiryMonitor {
    private static final JsonLog LOG = JsonLog.get(ExpiryMonitor.class);
    private final Db db;
    private final CertificateDao cdao = new CertificateDao();
    private final AlertDao adao = new AlertDao();

    public ExpiryMonitor(Db db) { this.db = db; }

    public void run() {
        try {
            int[] stats = new int[2];
            db.run(c -> {
                Instant now = Instant.now();
                List<String> expiringKeys = new ArrayList<>(), expiredKeys = new ArrayList<>();
                for (CertificateRecord r : cdao.loadAllRecords(c)) {
                    if (r.notAfter == null || r.isRetired()) continue; // retired certificates are managed out; no expiry noise
                    long remaining = ExpiryBuckets.remainingDays(r.notAfter, now);
                    if (ExpiryBuckets.isExpired(r.notAfter, now)) {
                        String key = ExpiryBuckets.expiredKey(r.fingerprint);
                        expiredKeys.add(key);
                        adao.ensure(c, new AlertCandidate(AlertCandidate.CERT_EXPIRED, AlertCandidate.HIGH, key, r.fingerprint, r.principal, null)
                                .detail("cn", r.cn).detail("not_after", r.notAfter.toString()).detail("expired_days", -remaining)
                                .detail("last_seen", r.lastSeen == null ? null : r.lastSeen.toString()));
                        stats[1]++;
                        continue;
                    }
                    for (int w : ExpiryBuckets.windowsHit(r.notAfter, now)) {
                        String key = ExpiryBuckets.expiringKey(r.fingerprint, w);
                        expiringKeys.add(key);
                        adao.ensure(c, new AlertCandidate(AlertCandidate.CERT_EXPIRING, ExpiryBuckets.severityForWindow(w), key, r.fingerprint, r.principal, null)
                                .detail("window_days", w).detail("remaining_days", remaining).detail("cn", r.cn).detail("not_after", r.notAfter.toString())
                                .detail("expiry_bucket", ExpiryBuckets.bucket(r.notAfter, now)));
                        stats[0]++;
                    }
                }
                adao.resolveMissing(c, AlertCandidate.CERT_EXPIRING, expiringKeys, "certificate no longer within this expiry window (expired, retired or removed)");
                adao.resolveMissing(c, AlertCandidate.CERT_EXPIRED, expiredKeys, "certificate retired or removed");
            });
            LOG.debug("expiry check done", "expiringAlerts", stats[0], "expiredAlerts", stats[1]);
        } catch (SQLException e) {
            LOG.error("expiry check failed", e);
        }
    }
}
