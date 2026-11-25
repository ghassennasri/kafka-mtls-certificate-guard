package io.confluent.csta.certguard.inventory.db;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** revocation_status / revocation_history / crl_issuers / crl_fetches persistence. */
public final class RevocationDao {

    /** Result of a status application: previous status (null when there was no row yet) and new status. */
    public static final class Change {
        public final String oldStatus; public final String newStatus; public final boolean changed;
        Change(String oldStatus, String newStatus, boolean changed) { this.oldStatus = oldStatus; this.newStatus = newStatus; this.changed = changed; }
    }

    /** Creates the initial status row for a new certificate (no-op if present). */
    public void ensureStatus(Connection c, String fingerprint, String status, String source) throws SQLException {
        boolean inserted;
        try (PreparedStatement ps = c.prepareStatement("INSERT INTO revocation_status(fingerprint_sha256, status, source, status_since, updated_at) VALUES (?,?,?,now(),now()) ON CONFLICT (fingerprint_sha256) DO NOTHING")) {
            ps.setString(1, fingerprint); ps.setString(2, status); ps.setString(3, source);
            inserted = ps.executeUpdate() > 0;
        }
        if (inserted) history(c, fingerprint, null, status, source, null, null, null, null);
    }

    /** Applies a status; writes history when the status (or revocation facts) changed. */
    public Change apply(Connection c, String fingerprint, String status, String source, Instant revocationDate, String reason,
                        String crlNumber, Instant thisUpdate, Instant nextUpdate, Instant checkedAt) throws SQLException {
        String old = null; boolean exists = false;
        try (PreparedStatement ps = c.prepareStatement("SELECT status FROM revocation_status WHERE fingerprint_sha256=? FOR UPDATE")) {
            ps.setString(1, fingerprint);
            try (ResultSet rs = ps.executeQuery()) { if (rs.next()) { exists = true; old = rs.getString(1); } }
        }
        boolean changed = !exists || !status.equals(old);
        String sql = "INSERT INTO revocation_status(fingerprint_sha256, status, source, revocation_date, revocation_reason, last_checked, crl_this_update, crl_next_update, crl_number, status_since, updated_at) " +
                "VALUES (?,?,?,?,?,?,?,?,?,now(),now()) ON CONFLICT (fingerprint_sha256) DO UPDATE SET status=EXCLUDED.status, source=EXCLUDED.source, revocation_date=EXCLUDED.revocation_date, " +
                " revocation_reason=EXCLUDED.revocation_reason, last_checked=COALESCE(EXCLUDED.last_checked, revocation_status.last_checked), crl_this_update=COALESCE(EXCLUDED.crl_this_update, revocation_status.crl_this_update), " +
                " crl_next_update=COALESCE(EXCLUDED.crl_next_update, revocation_status.crl_next_update), crl_number=COALESCE(EXCLUDED.crl_number, revocation_status.crl_number), " +
                " status_since = CASE WHEN revocation_status.status = EXCLUDED.status THEN revocation_status.status_since ELSE now() END, updated_at=now()";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, fingerprint); ps.setString(2, status); ps.setString(3, source);
            Jdbc.setInstant(ps, 4, revocationDate); ps.setString(5, reason); Jdbc.setInstant(ps, 6, checkedAt);
            Jdbc.setInstant(ps, 7, thisUpdate); Jdbc.setInstant(ps, 8, nextUpdate); ps.setString(9, crlNumber);
            ps.executeUpdate();
        }
        if (changed) history(c, fingerprint, old, status, source, revocationDate, reason, crlNumber, thisUpdate);
        return new Change(old, status, changed);
    }

    private void history(Connection c, String fp, String oldStatus, String newStatus, String source, Instant revocationDate, String reason, String crlNumber, Instant thisUpdate) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("INSERT INTO revocation_history(fingerprint_sha256, old_status, new_status, source, revocation_date, revocation_reason, crl_number, crl_this_update, changed_at) VALUES (?,?,?,?,?,?,?,?,now())")) {
            ps.setString(1, fp); ps.setString(2, oldStatus); ps.setString(3, newStatus); ps.setString(4, source);
            Jdbc.setInstant(ps, 5, revocationDate); ps.setString(6, reason); ps.setString(7, crlNumber); Jdbc.setInstant(ps, 8, thisUpdate);
            ps.executeUpdate();
        }
    }

    /** Certificates (fingerprint, serial, issuer_dn, current status, revocation_date) for all distinct issuers; grouped by raw issuer_dn string. */
    public Map<String, List<String[]>> certificatesByIssuer(Connection c) throws SQLException {
        Map<String, List<String[]>> out = new LinkedHashMap<>();
        try (PreparedStatement ps = c.prepareStatement("SELECT c.fingerprint_sha256, c.serial_number, c.serial_number_hex, COALESCE(c.issuer_dn,''), rs.status FROM certificates c LEFT JOIN revocation_status rs ON rs.fingerprint_sha256 = c.fingerprint_sha256");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) out.computeIfAbsent(rs.getString(4), k -> new ArrayList<>()).add(new String[]{rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(5)});
        }
        return out;
    }

    // ----------------------------------------------------------------- issuers

    public static final class IssuerState {
        public String issuerDn, url, issuerCertFile, status, lastError, lastOutcome, crlNumber;
        public Instant lastSuccessAt, lastFailureAt, thisUpdate, nextUpdate;
        public Integer revokedCount;
        public byte[] crlDer;
    }

    public Map<String, IssuerState> loadIssuers(Connection c) throws SQLException {
        Map<String, IssuerState> out = new LinkedHashMap<>();
        try (PreparedStatement ps = c.prepareStatement("SELECT issuer_dn, url, issuer_cert_file, status, last_success_at, last_failure_at, last_error, last_outcome, crl_number, this_update, next_update, revoked_count, crl_der FROM crl_issuers");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                IssuerState s = new IssuerState();
                s.issuerDn = rs.getString("issuer_dn"); s.url = rs.getString("url"); s.issuerCertFile = rs.getString("issuer_cert_file"); s.status = rs.getString("status");
                s.lastSuccessAt = Jdbc.getInstant(rs, "last_success_at"); s.lastFailureAt = Jdbc.getInstant(rs, "last_failure_at");
                s.lastError = rs.getString("last_error"); s.lastOutcome = rs.getString("last_outcome"); s.crlNumber = rs.getString("crl_number");
                s.thisUpdate = Jdbc.getInstant(rs, "this_update"); s.nextUpdate = Jdbc.getInstant(rs, "next_update");
                int rc = rs.getInt("revoked_count"); s.revokedCount = rs.wasNull() ? null : rc;
                s.crlDer = rs.getBytes("crl_der");
                out.put(s.issuerDn, s);
            }
        }
        return out;
    }

    public void upsertIssuer(Connection c, IssuerState s) throws SQLException {
        String sql = "INSERT INTO crl_issuers(issuer_dn, url, issuer_cert_file, status, last_success_at, last_failure_at, last_error, last_outcome, crl_number, this_update, next_update, revoked_count, crl_der, updated_at) " +
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,now()) ON CONFLICT (issuer_dn) DO UPDATE SET url=EXCLUDED.url, issuer_cert_file=EXCLUDED.issuer_cert_file, status=EXCLUDED.status, " +
                " last_success_at=EXCLUDED.last_success_at, last_failure_at=EXCLUDED.last_failure_at, last_error=EXCLUDED.last_error, last_outcome=EXCLUDED.last_outcome, crl_number=EXCLUDED.crl_number, " +
                " this_update=EXCLUDED.this_update, next_update=EXCLUDED.next_update, revoked_count=EXCLUDED.revoked_count, crl_der=COALESCE(EXCLUDED.crl_der, crl_issuers.crl_der), updated_at=now()";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, s.issuerDn); ps.setString(2, s.url); ps.setString(3, s.issuerCertFile); ps.setString(4, s.status);
            Jdbc.setInstant(ps, 5, s.lastSuccessAt); Jdbc.setInstant(ps, 6, s.lastFailureAt); ps.setString(7, s.lastError); ps.setString(8, s.lastOutcome);
            ps.setString(9, s.crlNumber); Jdbc.setInstant(ps, 10, s.thisUpdate); Jdbc.setInstant(ps, 11, s.nextUpdate); Jdbc.setInt(ps, 12, s.revokedCount);
            ps.setBytes(13, s.crlDer);
            ps.executeUpdate();
        }
    }

    public void insertFetch(Connection c, String url, String issuerDn, Instant started, Instant finished, Integer httpStatus, Integer bytes, String outcome,
                            String crlNumber, Instant thisUpdate, Instant nextUpdate, Integer revokedCount, String error) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("INSERT INTO crl_fetches(url, issuer_dn, started_at, finished_at, http_status, bytes, outcome, crl_number, this_update, next_update, revoked_count, error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")) {
            ps.setString(1, url); ps.setString(2, issuerDn); Jdbc.setInstant(ps, 3, started); Jdbc.setInstant(ps, 4, finished);
            Jdbc.setInt(ps, 5, httpStatus); Jdbc.setInt(ps, 6, bytes); ps.setString(7, outcome); ps.setString(8, crlNumber);
            Jdbc.setInstant(ps, 9, thisUpdate); Jdbc.setInstant(ps, 10, nextUpdate); Jdbc.setInt(ps, 11, revokedCount); ps.setString(12, error);
            ps.executeUpdate();
        }
    }

    public List<Map<String, Object>> recentFetches(Connection c, String issuerDn, int limit) throws SQLException {
        String sql = "SELECT id, url, issuer_dn, started_at, finished_at, http_status, bytes, outcome, crl_number, this_update, next_update, revoked_count, error FROM crl_fetches " +
                (issuerDn == null ? "" : "WHERE issuer_dn = ? ") + "ORDER BY started_at DESC LIMIT ?";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            int i = 1;
            if (issuerDn != null) ps.setString(i++, issuerDn);
            ps.setInt(i, limit);
            try (ResultSet rs = ps.executeQuery()) { return Jdbc.rows(rs); }
        }
    }

    /** revocation status counts per raw issuer_dn string. */
    public Map<String, Map<String, Long>> statusCountsByIssuer(Connection c) throws SQLException {
        Map<String, Map<String, Long>> out = new LinkedHashMap<>();
        try (PreparedStatement ps = c.prepareStatement("SELECT COALESCE(c.issuer_dn,''), COALESCE(rs.status,'UNKNOWN'), count(*) FROM certificates c LEFT JOIN revocation_status rs ON rs.fingerprint_sha256=c.fingerprint_sha256 GROUP BY 1,2");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) out.computeIfAbsent(rs.getString(1), k -> new LinkedHashMap<>()).put(rs.getString(2), rs.getLong(3));
        }
        return out;
    }
}
