package io.confluent.csta.certguard.inventory.rules;

import io.confluent.csta.certguard.inventory.JsonLog;
import io.confluent.csta.certguard.inventory.db.AlertDao;
import io.confluent.csta.certguard.inventory.db.CertificateDao;
import io.confluent.csta.certguard.inventory.db.Db;
import io.confluent.csta.certguard.inventory.db.IdentityDao;
import io.confluent.csta.certguard.inventory.model.AlertCandidate;

import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Periodic evaluation of {@link AnomalyRules} against a DB snapshot; raises new alerts and resolves disappeared ones. */
public final class AnomalyEngine {
    private static final JsonLog LOG = JsonLog.get(AnomalyEngine.class);
    /** Types whose condition is fully re-derived from the snapshot on every run (so they auto-resolve when it disappears). */
    static final List<String> SNAPSHOT_TYPES = List.of(AlertCandidate.PRIVILEGED_CERT_UNEXPECTED_IP, AlertCandidate.DUPLICATE_CN_UNREGISTERED,
            AlertCandidate.OLD_CERT_REUSE, AlertCandidate.UNKNOWN_IDENTITY, AlertCandidate.RESERVED_IDENTITY_MISUSE, AlertCandidate.PUBLIC_KEY_REUSE);

    private final Db db;
    private final CertificateDao cdao = new CertificateDao();
    private final IdentityDao idao = new IdentityDao();
    private final AlertDao adao = new AlertDao();

    public AnomalyEngine(Db db) { this.db = db; }

    public void run() {
        try {
            Map<String, Integer> raised = new LinkedHashMap<>();
            int[] resolved = new int[1];
            db.run(c -> {
                AnomalyRules.Snapshot snap = new AnomalyRules.Snapshot(cdao.loadAllRecords(c), idao.loadAll(c), cdao.loadAllSources(c), Instant.now());
                List<AlertCandidate> candidates = AnomalyRules.evaluate(snap);
                Map<String, List<String>> keysByType = new LinkedHashMap<>();
                for (String t : SNAPSHOT_TYPES) keysByType.put(t, new ArrayList<>());
                for (AlertCandidate a : candidates) {
                    if (adao.ensure(c, a)) raised.merge(a.type, 1, Integer::sum);
                    keysByType.computeIfAbsent(a.type, k -> new ArrayList<>()).add(a.key);
                }
                for (String t : SNAPSHOT_TYPES) resolved[0] += adao.resolveMissing(c, t, keysByType.get(t), "condition no longer observed");
            });
            if (!raised.isEmpty() || resolved[0] > 0) LOG.info("anomaly evaluation", "newAlerts", raised, "resolved", resolved[0]);
        } catch (SQLException e) {
            LOG.error("anomaly evaluation failed", e);
        }
    }
}
