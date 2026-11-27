package io.confluent.csta.certguard.inventory.db;

import io.confluent.csta.certguard.inventory.model.CertificateMeta;
import io.confluent.csta.certguard.inventory.model.CertificateRecord;
import io.confluent.csta.certguard.inventory.model.Event;
import io.confluent.csta.certguard.inventory.model.SourceObservation;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Certificates, observations, sources and the inventory view. */
public final class CertificateDao {

    /** Inserts the certificate row if unknown. Returns true when the row was created. */
    public boolean ensureCertificate(Connection c, CertificateMeta m, String principal, String certificateType, Instant seenAt) throws SQLException {
        String sql = "INSERT INTO certificates(fingerprint_sha256, public_key_fingerprint_sha256, public_key_algorithm, public_key_size, serial_number, serial_number_hex, " +
                " subject_dn, cn, sans, issuer_dn, not_before, not_after, key_usage, extended_key_usage, crl_distribution_points, ocsp_urls, ca_issuers_urls, " +
                " signature_algorithm, version, pem, principal, certificate_type, first_seen, last_seen, observation_count) " +
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0) ON CONFLICT (fingerprint_sha256) DO NOTHING";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            int i = 1;
            ps.setString(i++, m.normalizedFingerprint());
            ps.setString(i++, m.normalizedPublicKeyFingerprint());
            ps.setString(i++, m.publicKeyAlgorithm);
            Jdbc.setInt(ps, i++, m.publicKeySize);
            ps.setString(i++, m.serialNumber);
            ps.setString(i++, m.serialNumberHex == null ? null : m.serialNumberHex.toLowerCase());
            ps.setString(i++, m.subjectDn);
            ps.setString(i++, m.cn);
            Jdbc.setTextArray(c, ps, i++, m.sans);
            ps.setString(i++, m.issuerDn);
            Jdbc.setInstant(ps, i++, m.notBefore);
            Jdbc.setInstant(ps, i++, m.notAfter);
            Jdbc.setTextArray(c, ps, i++, m.keyUsage);
            Jdbc.setTextArray(c, ps, i++, m.extendedKeyUsage);
            Jdbc.setTextArray(c, ps, i++, m.crlDistributionPoints);
            Jdbc.setTextArray(c, ps, i++, m.ocspUrls);
            Jdbc.setTextArray(c, ps, i++, m.caIssuersUrls);
            ps.setString(i++, m.signatureAlgorithm);
            Jdbc.setInt(ps, i++, m.version);
            ps.setString(i++, m.pem);
            ps.setString(i++, principal);
            ps.setString(i++, certificateType == null ? "UNKNOWN" : certificateType);
            Jdbc.setInstant(ps, i++, seenAt);
            Jdbc.setInstant(ps, i, seenAt);
            return ps.executeUpdate() > 0;
        }
    }

    /** Appends the observation. Returns false when the event_id was already stored (duplicate). */
    public boolean insertObservation(Connection c, Event e, String fingerprint, String sourceIp) throws SQLException {
        String sql = "INSERT INTO certificate_observations(event_id, event_type, observed_at, node_id, node_fqdn, node_role, listener, principal, source_ip, source_port, " +
                " tls_protocol, tls_cipher, tls_session_id, tls_resumed, handshake_observed, connection_id, outcome, reason, policy_version, policy_mode, policy_decision, policy_rule, policy_expected_ips, " +
                " count, fingerprint_sha256, chain, metrics, claimed_principal) " +
                "VALUES (?,?,?,?,?,?,?,?,?::inet,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?::jsonb,?::jsonb,?) ON CONFLICT (event_id) DO NOTHING";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            int i = 1;
            ps.setString(i++, e.eventId);
            ps.setString(i++, e.eventType);
            Jdbc.setInstant(ps, i++, e.timestamp);
            ps.setString(i++, e.node == null ? null : e.node.id);
            ps.setString(i++, e.node == null ? null : e.node.fqdn);
            ps.setString(i++, e.node == null ? null : e.node.role);
            ps.setString(i++, e.listener);
            ps.setString(i++, e.principal);
            ps.setString(i++, sourceIp);
            Jdbc.setInt(ps, i++, e.source == null ? null : e.source.port);
            ps.setString(i++, e.tls == null ? null : e.tls.protocol);
            ps.setString(i++, e.tls == null ? null : e.tls.cipher);
            ps.setString(i++, e.tls == null ? null : e.tls.sessionId);
            Jdbc.setBool(ps, i++, e.tls == null ? null : e.tls.resumed);
            Jdbc.setBool(ps, i++, e.tls == null ? null : e.tls.handshakeObserved);
            ps.setString(i++, e.connectionId);
            ps.setString(i++, e.outcome);
            ps.setString(i++, e.reason);
            ps.setString(i++, e.policy == null ? null : e.policy.version);
            ps.setString(i++, e.policy == null ? null : e.policy.mode);
            ps.setString(i++, e.policy == null ? null : e.policy.decision);
            ps.setString(i++, e.policy == null ? null : e.policy.rule);
            Jdbc.setTextArray(c, ps, i++, e.policy == null ? null : e.policy.expectedIps);
            ps.setInt(i++, e.effectiveCount());
            ps.setString(i++, fingerprint);
            Jdbc.setJson(ps, i++, e.chain == null || e.chain.isEmpty() ? null : e.chain);
            Jdbc.setJson(ps, i++, e.metrics == null || e.metrics.isNull() ? null : e.metrics);
            ps.setString(i, e.claimedPrincipal());
            return ps.executeUpdate() > 0;
        }
    }

    /** Updates counters / last-seen / last outcome and policy fields of a certificate after a non-duplicate observation. */
    public void touchCertificate(Connection c, String fingerprint, Event e) throws SQLException {
        String sql = "UPDATE certificates SET last_seen = GREATEST(last_seen, ?), first_seen = LEAST(first_seen, ?), observation_count = observation_count + ?, " +
                " principal = COALESCE(?, principal), " +
                " last_outcome = CASE WHEN ? >= last_seen THEN COALESCE(?, last_outcome) ELSE last_outcome END, " +
                " last_policy_decision = CASE WHEN ? >= last_seen THEN COALESCE(?, last_policy_decision) ELSE last_policy_decision END, " +
                " last_policy_mode = CASE WHEN ? >= last_seen THEN COALESCE(?, last_policy_mode) ELSE last_policy_mode END, " +
                " last_policy_version = CASE WHEN ? >= last_seen THEN COALESCE(?, last_policy_version) ELSE last_policy_version END, " +
                " last_policy_rule = CASE WHEN ? >= last_seen THEN COALESCE(?, last_policy_rule) ELSE last_policy_rule END, " +
                " updated_at = now() WHERE fingerprint_sha256 = ?";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            int i = 1;
            Jdbc.setInstant(ps, i++, e.timestamp);
            Jdbc.setInstant(ps, i++, e.timestamp);
            ps.setInt(i++, e.effectiveCount());
            ps.setString(i++, e.attributedPrincipal());
            Jdbc.setInstant(ps, i++, e.timestamp); ps.setString(i++, e.outcome);
            Jdbc.setInstant(ps, i++, e.timestamp); ps.setString(i++, e.policy == null ? null : e.policy.decision);
            Jdbc.setInstant(ps, i++, e.timestamp); ps.setString(i++, e.policy == null ? null : e.policy.mode);
            Jdbc.setInstant(ps, i++, e.timestamp); ps.setString(i++, e.policy == null ? null : e.policy.version);
            Jdbc.setInstant(ps, i++, e.timestamp); ps.setString(i++, e.policy == null ? null : e.policy.rule);
            ps.setString(i, fingerprint);
            ps.executeUpdate();
        }
    }

    public void upsertSource(Connection c, String fingerprint, String sourceIp, String nodeFqdn, String listener, Instant seenAt, int count) throws SQLException {
        String sql = "INSERT INTO certificate_sources(fingerprint_sha256, source_ip, node_fqdn, listener, first_seen, last_seen, observation_count) VALUES (?,?::inet,?,?,?,?,?) " +
                "ON CONFLICT (fingerprint_sha256, source_ip, node_fqdn, listener) DO UPDATE SET last_seen = GREATEST(certificate_sources.last_seen, EXCLUDED.last_seen), " +
                " first_seen = LEAST(certificate_sources.first_seen, EXCLUDED.first_seen), observation_count = certificate_sources.observation_count + EXCLUDED.observation_count";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, fingerprint);
            ps.setString(2, sourceIp);
            ps.setString(3, nodeFqdn == null ? "" : nodeFqdn);
            ps.setString(4, listener == null ? "" : listener);
            Jdbc.setInstant(ps, 5, seenAt);
            Jdbc.setInstant(ps, 6, seenAt);
            ps.setInt(7, count);
            ps.executeUpdate();
        }
    }

    public boolean retire(Connection c, String fingerprint) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("UPDATE certificates SET lifecycle_status='RETIRED', retired_at=COALESCE(retired_at, now()), updated_at=now() WHERE fingerprint_sha256=?")) {
            ps.setString(1, fingerprint);
            return ps.executeUpdate() > 0;
        }
    }

    /** Loads every certificate (with current revocation status) for the rule engines. */
    public List<CertificateRecord> loadAllRecords(Connection c) throws SQLException {
        String sql = "SELECT c.fingerprint_sha256, c.public_key_fingerprint_sha256, c.principal, c.cn, c.issuer_dn, c.serial_number, c.certificate_type, c.lifecycle_status, " +
                " c.not_before, c.not_after, c.first_seen, c.last_seen, c.retired_at, rs.status AS revocation_status, rs.revocation_date " +
                "FROM certificates c LEFT JOIN revocation_status rs ON rs.fingerprint_sha256 = c.fingerprint_sha256 ORDER BY c.fingerprint_sha256";
        List<CertificateRecord> out = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement(sql); ResultSet rs = ps.executeQuery()) {
            while (rs.next()) out.add(record(rs));
        }
        return out;
    }

    public CertificateRecord loadRecord(Connection c, String fingerprint) throws SQLException {
        String sql = "SELECT c.fingerprint_sha256, c.public_key_fingerprint_sha256, c.principal, c.cn, c.issuer_dn, c.serial_number, c.certificate_type, c.lifecycle_status, " +
                " c.not_before, c.not_after, c.first_seen, c.last_seen, c.retired_at, rs.status AS revocation_status, rs.revocation_date " +
                "FROM certificates c LEFT JOIN revocation_status rs ON rs.fingerprint_sha256 = c.fingerprint_sha256 WHERE c.fingerprint_sha256 = ?";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, fingerprint);
            try (ResultSet rs = ps.executeQuery()) { return rs.next() ? record(rs) : null; }
        }
    }

    private static CertificateRecord record(ResultSet rs) throws SQLException {
        CertificateRecord r = new CertificateRecord();
        r.fingerprint = rs.getString("fingerprint_sha256");
        r.publicKeyFingerprint = rs.getString("public_key_fingerprint_sha256");
        r.principal = rs.getString("principal");
        r.cn = rs.getString("cn");
        r.issuerDn = rs.getString("issuer_dn");
        r.serialNumber = rs.getString("serial_number");
        r.certificateType = rs.getString("certificate_type");
        r.lifecycleStatus = rs.getString("lifecycle_status");
        r.notBefore = Jdbc.getInstant(rs, "not_before");
        r.notAfter = Jdbc.getInstant(rs, "not_after");
        r.firstSeen = Jdbc.getInstant(rs, "first_seen");
        r.lastSeen = Jdbc.getInstant(rs, "last_seen");
        r.retiredAt = Jdbc.getInstant(rs, "retired_at");
        String rv = rs.getString("revocation_status");
        r.revocationStatus = rv == null ? "UNKNOWN" : rv;
        r.revocationDate = Jdbc.getInstant(rs, "revocation_date");
        return r;
    }

    public List<SourceObservation> loadAllSources(Connection c) throws SQLException {
        List<SourceObservation> out = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement("SELECT fingerprint_sha256, host(source_ip) AS ip, node_fqdn, listener, first_seen, last_seen, observation_count FROM certificate_sources");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                SourceObservation s = new SourceObservation();
                s.fingerprint = rs.getString(1); s.sourceIp = rs.getString(2); s.nodeFqdn = rs.getString(3); s.listener = rs.getString(4);
                s.firstSeen = Jdbc.getInstant(rs, "first_seen"); s.lastSeen = Jdbc.getInstant(rs, "last_seen"); s.observationCount = rs.getLong("observation_count");
                out.add(s);
            }
        }
        return out;
    }

    /** Latest observation of a use of the certificate (see Event#isUse) after the given instant, or null. */
    public Instant lastUseAfter(Connection c, String fingerprint, Instant after) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT max(observed_at) FROM certificate_observations WHERE fingerprint_sha256=? AND " + Event.USE_EVENT_SQL + " AND observed_at > ?")) {
            ps.setString(1, fingerprint);
            Jdbc.setInstant(ps, 2, after == null ? Instant.EPOCH : after);
            try (ResultSet rs = ps.executeQuery()) { return rs.next() ? Jdbc.getInstant(rs, 1) : null; }
        }
    }

    // ---------------------------------------------------------------- read API

    public static final class InventoryFilter {
        public String principal, tenant, issuer, node, listener, sourceIp, revocationStatus, expiryBucket, cn, lifecycleStatus, certificateType;
        public Integer expiringWithinDays;
        public int limit = 1000;
    }

    public List<Map<String, Object>> inventory(Connection c, InventoryFilter f) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT v.* FROM v_certificate_inventory v WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if (f.principal != null) { sql.append(" AND v.principal = ?"); args.add(f.principal); }
        if (f.cn != null) { sql.append(" AND v.cn = ?"); args.add(f.cn); }
        if (f.tenant != null) { sql.append(" AND v.tenant = ?"); args.add(f.tenant); }
        if (f.issuer != null) { sql.append(" AND v.issuer_dn = ?"); args.add(f.issuer); }
        if (f.revocationStatus != null) { sql.append(" AND v.revocation_status = ?"); args.add(f.revocationStatus); }
        if (f.expiryBucket != null) { sql.append(" AND v.expiry_bucket = ?"); args.add(f.expiryBucket); }
        if (f.lifecycleStatus != null) { sql.append(" AND v.lifecycle_status = ?"); args.add(f.lifecycleStatus); }
        if (f.certificateType != null) { sql.append(" AND v.certificate_type = ?"); args.add(f.certificateType); }
        if (f.expiringWithinDays != null) { sql.append(" AND v.remaining_days <= ?"); args.add(f.expiringWithinDays); }
        if (f.node != null) { sql.append(" AND EXISTS (SELECT 1 FROM certificate_sources s WHERE s.fingerprint_sha256 = v.fingerprint_sha256 AND s.node_fqdn = ?)"); args.add(f.node); }
        if (f.listener != null) { sql.append(" AND EXISTS (SELECT 1 FROM certificate_sources s WHERE s.fingerprint_sha256 = v.fingerprint_sha256 AND s.listener = ?)"); args.add(f.listener); }
        if (f.sourceIp != null) { sql.append(" AND EXISTS (SELECT 1 FROM certificate_sources s WHERE s.fingerprint_sha256 = v.fingerprint_sha256 AND s.source_ip = ?::inet)"); args.add(f.sourceIp); }
        sql.append(" ORDER BY v.principal NULLS LAST, v.cn, v.not_before DESC LIMIT ").append(Math.max(1, Math.min(f.limit, 100_000)));
        try (PreparedStatement ps = c.prepareStatement(sql.toString())) {
            for (int i = 0; i < args.size(); i++) ps.setObject(i + 1, args.get(i));
            try (ResultSet rs = ps.executeQuery()) { return Jdbc.rows(rs); }
        }
    }

    public Map<String, Object> detail(Connection c, String fingerprint) throws SQLException {
        Map<String, Object> out = new LinkedHashMap<>();
        List<Map<String, Object>> inv = one(c, "SELECT v.* FROM v_certificate_inventory v WHERE v.fingerprint_sha256 = ?", fingerprint);
        if (inv.isEmpty()) return null;
        Map<String, Object> cert = inv.get(0);
        List<Map<String, Object>> raw = one(c, "SELECT pem, sans, key_usage, extended_key_usage, crl_distribution_points, ocsp_urls, ca_issuers_urls, version, updated_at FROM certificates WHERE fingerprint_sha256 = ?", fingerprint);
        if (!raw.isEmpty()) cert.putAll(raw.get(0));
        out.put("certificate", cert);
        out.put("sources", one(c, "SELECT host(source_ip) AS source_ip, node_fqdn, listener, first_seen, last_seen, observation_count FROM certificate_sources WHERE fingerprint_sha256 = ? ORDER BY last_seen DESC", fingerprint));
        out.put("recentObservations", one(c, "SELECT event_id, event_type, observed_at, node_fqdn, node_role, listener, principal, host(source_ip) AS source_ip, source_port, tls_protocol, tls_cipher, tls_resumed, handshake_observed, connection_id, outcome, reason, policy_version, policy_mode, policy_decision, policy_rule, count FROM certificate_observations WHERE fingerprint_sha256 = ? ORDER BY observed_at DESC LIMIT 100", fingerprint));
        List<Map<String, Object>> rev = one(c, "SELECT status, source, revocation_date, revocation_reason, last_checked, crl_this_update, crl_next_update, crl_number, status_since FROM revocation_status WHERE fingerprint_sha256 = ?", fingerprint);
        out.put("revocation", rev.isEmpty() ? Map.of("status", "UNKNOWN") : rev.get(0));
        out.put("revocationHistory", one(c, "SELECT old_status, new_status, source, revocation_date, revocation_reason, crl_number, changed_at FROM revocation_history WHERE fingerprint_sha256 = ? ORDER BY changed_at DESC LIMIT 50", fingerprint));
        out.put("relatedSameCn", one(c, "SELECT v.fingerprint_sha256, v.principal, v.cn, v.serial_number, v.not_before, v.not_after, v.rotation_status, v.lifecycle_status, v.revocation_status, v.registration_status, v.first_seen, v.last_seen, v.observed_ips FROM v_certificate_inventory v WHERE v.cn = (SELECT cn FROM certificates WHERE fingerprint_sha256 = ?) AND v.fingerprint_sha256 <> ? ORDER BY v.not_before DESC", fingerprint, fingerprint));
        out.put("relatedSamePublicKey", one(c, "SELECT v.fingerprint_sha256, v.principal, v.cn, v.serial_number, v.issuer_dn, v.not_before, v.not_after, v.lifecycle_status, v.revocation_status, v.first_seen, v.last_seen FROM v_certificate_inventory v WHERE v.public_key_fingerprint_sha256 = (SELECT public_key_fingerprint_sha256 FROM certificates WHERE fingerprint_sha256 = ?) AND v.fingerprint_sha256 <> ? ORDER BY v.not_before DESC", fingerprint, fingerprint));
        List<Map<String, Object>> ident = one(c, "SELECT i.principal, i.identity_type, i.tenant, i.owner, i.reserved, i.expected_issuer_dn, i.status, i.expected_ips FROM identities i JOIN certificates c ON c.principal = i.principal WHERE c.fingerprint_sha256 = ?", fingerprint);
        Map<String, Object> ips = new LinkedHashMap<>();
        List<Object> expected = new ArrayList<>();
        if (!ident.isEmpty()) {
            Object arr = ident.get(0).get("expected_ips");
            if (arr instanceof List) for (Object o : (List<?>) arr) expected.add(Jdbc.hostOf(String.valueOf(o)));
        }
        List<String> observed = new ArrayList<>();
        for (Map<String, Object> s : one(c, "SELECT DISTINCT host(source_ip) AS ip FROM certificate_sources WHERE fingerprint_sha256 = ? ORDER BY 1", fingerprint)) observed.add(String.valueOf(s.get("ip")));
        List<String> unexpected = new ArrayList<>();
        for (String ip : observed) if (!expected.contains(ip)) unexpected.add(ip);
        ips.put("expected", expected);
        ips.put("observed", observed);
        ips.put("unexpected", ident.isEmpty() ? List.of() : unexpected);
        ips.put("identityRegistered", !ident.isEmpty());
        out.put("identity", ident.isEmpty() ? null : ident.get(0));
        out.put("expectedVsObservedIps", ips);
        out.put("openAlerts", one(c, "SELECT id, alert_type, severity, principal, host(source_ip) AS source_ip, details, first_raised, last_raised, occurrences FROM security_alerts WHERE fingerprint_sha256 = ? AND status='OPEN' ORDER BY last_raised DESC", fingerprint));
        return out;
    }

    public List<Map<String, Object>> observations(Connection c, String fingerprint, String principal, String eventType, int limit) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT id, event_id, event_type, observed_at, received_at, node_id, node_fqdn, node_role, listener, principal, host(source_ip) AS source_ip, source_port, tls_protocol, tls_cipher, tls_session_id, tls_resumed, handshake_observed, connection_id, outcome, reason, policy_version, policy_mode, policy_decision, policy_rule, policy_expected_ips, count, fingerprint_sha256, metrics FROM certificate_observations WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if (fingerprint != null) { sql.append(" AND fingerprint_sha256 = ?"); args.add(fingerprint); }
        if (principal != null) { sql.append(" AND principal = ?"); args.add(principal); }
        if (eventType != null) { sql.append(" AND event_type = ?"); args.add(eventType); }
        sql.append(" ORDER BY observed_at DESC LIMIT ").append(Math.max(1, Math.min(limit, 10_000)));
        try (PreparedStatement ps = c.prepareStatement(sql.toString())) {
            for (int i = 0; i < args.size(); i++) ps.setObject(i + 1, args.get(i));
            try (ResultSet rs = ps.executeQuery()) { return Jdbc.rows(rs); }
        }
    }

    public Map<String, Map<String, Double>> gauges(Connection c) throws SQLException {
        Map<String, Map<String, Double>> out = new LinkedHashMap<>();
        out.put("type", group(c, "SELECT certificate_type, count(*) FROM v_certificate_inventory GROUP BY 1"));
        out.put("revocation", group(c, "SELECT revocation_status, count(*) FROM v_certificate_inventory GROUP BY 1"));
        out.put("expiry", group(c, "SELECT expiry_bucket, count(*) FROM v_certificate_inventory GROUP BY 1"));
        out.put("lifecycle", group(c, "SELECT lifecycle_status, count(*) FROM certificates GROUP BY 1"));
        out.put("rotation", group(c, "SELECT rotation_status, count(*) FROM v_certificate_inventory GROUP BY 1"));
        return out;
    }

    private static Map<String, Double> group(Connection c, String sql) throws SQLException {
        Map<String, Double> m = new LinkedHashMap<>();
        try (PreparedStatement ps = c.prepareStatement(sql); ResultSet rs = ps.executeQuery()) {
            while (rs.next()) m.put(rs.getString(1) == null ? "null" : rs.getString(1), rs.getDouble(2));
        }
        return m;
    }

    public long count(Connection c, String table) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT count(*) FROM " + table); ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getLong(1); }
    }

    public int purgeObservationsOlderThan(Connection c, int days) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("DELETE FROM certificate_observations WHERE observed_at < now() - make_interval(days => ?)")) {
            ps.setInt(1, days);
            return ps.executeUpdate();
        }
    }

    private static List<Map<String, Object>> one(Connection c, String sql, Object... args) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) ps.setObject(i + 1, args[i]);
            try (ResultSet rs = ps.executeQuery()) { return Jdbc.rows(rs); }
        }
    }
}
