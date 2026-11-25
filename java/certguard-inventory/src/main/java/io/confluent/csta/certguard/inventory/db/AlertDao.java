package io.confluent.csta.certguard.inventory.db;

import io.confluent.csta.certguard.inventory.model.AlertCandidate;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Idempotent security alert persistence (one row per alert_key, re-raised rows bump occurrences). */
public final class AlertDao {

    /** Raises (or re-raises / re-opens) an alert. Returns true when a new row was created. */
    public boolean raise(Connection c, AlertCandidate a) throws SQLException {
        String sql = "INSERT INTO security_alerts(alert_key, alert_type, severity, fingerprint_sha256, principal, source_ip, details, first_raised, last_raised, occurrences, status) " +
                "VALUES (?,?,?,?,?,?::inet,?::jsonb,now(),now(),1,'OPEN') " +
                "ON CONFLICT (alert_key) DO UPDATE SET last_raised = now(), occurrences = security_alerts.occurrences + 1, " +
                "  severity = EXCLUDED.severity, details = EXCLUDED.details, source_ip = COALESCE(EXCLUDED.source_ip, security_alerts.source_ip), " +
                "  status = 'OPEN', resolved_at = NULL, resolved_reason = NULL " +
                "RETURNING (xmax = 0) AS inserted, (first_raised = last_raised) AS fresh";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, a.key);
            ps.setString(2, a.type);
            ps.setString(3, a.severity);
            ps.setString(4, a.fingerprint);
            ps.setString(5, a.principal);
            ps.setString(6, Jdbc.ipOrNull(a.sourceIp));
            Jdbc.setJson(ps, 7, a.details);
            try (ResultSet rs = ps.executeQuery()) { return rs.next() && rs.getBoolean(1); }
        }
    }

    /**
     * Makes sure the alert is OPEN without counting a new occurrence: used by periodic evaluations that re-derive the
     * same condition from a snapshot (no new evidence). A RESOLVED alert whose condition reappears is re-opened and counted.
     */
    public boolean ensure(Connection c, AlertCandidate a) throws SQLException {
        String sql = "INSERT INTO security_alerts(alert_key, alert_type, severity, fingerprint_sha256, principal, source_ip, details, first_raised, last_raised, occurrences, status) " +
                "VALUES (?,?,?,?,?,?::inet,?::jsonb,now(),now(),1,'OPEN') " +
                "ON CONFLICT (alert_key) DO UPDATE SET severity = EXCLUDED.severity, details = EXCLUDED.details, source_ip = COALESCE(EXCLUDED.source_ip, security_alerts.source_ip), " +
                "  last_raised = CASE WHEN security_alerts.status = 'RESOLVED' THEN now() ELSE security_alerts.last_raised END, " +
                "  occurrences = CASE WHEN security_alerts.status = 'RESOLVED' THEN security_alerts.occurrences + 1 ELSE security_alerts.occurrences END, " +
                "  status = 'OPEN', resolved_at = NULL, resolved_reason = NULL " +
                "RETURNING (xmax = 0) AS inserted";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, a.key);
            ps.setString(2, a.type);
            ps.setString(3, a.severity);
            ps.setString(4, a.fingerprint);
            ps.setString(5, a.principal);
            ps.setString(6, Jdbc.ipOrNull(a.sourceIp));
            Jdbc.setJson(ps, 7, a.details);
            try (ResultSet rs = ps.executeQuery()) { return rs.next() && rs.getBoolean(1); }
        }
    }

    /** Resolves OPEN alerts of a type whose key is not in the active set (auto-resolution of disappeared conditions). */
    public int resolveMissing(Connection c, String type, Collection<String> activeKeys, String reason) throws SQLException {
        String sql = "UPDATE security_alerts SET status='RESOLVED', resolved_at=now(), resolved_reason=? " +
                "WHERE alert_type = ? AND status = 'OPEN' AND NOT (alert_key = ANY(?))";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, reason);
            ps.setString(2, type);
            ps.setArray(3, c.createArrayOf("text", activeKeys.toArray(new String[0])));
            return ps.executeUpdate();
        }
    }

    public int resolveKey(Connection c, String key, String reason) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("UPDATE security_alerts SET status='RESOLVED', resolved_at=now(), resolved_reason=? WHERE alert_key=? AND status='OPEN'")) {
            ps.setString(1, reason);
            ps.setString(2, key);
            return ps.executeUpdate();
        }
    }

    public boolean resolveById(Connection c, long id, String reason) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("UPDATE security_alerts SET status='RESOLVED', resolved_at=now(), resolved_reason=? WHERE id=? AND status='OPEN'")) {
            ps.setString(1, reason);
            ps.setLong(2, id);
            return ps.executeUpdate() > 0;
        }
    }

    public List<Map<String, Object>> list(Connection c, String status, String type, String fingerprint, int limit) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT id, alert_type, severity, status, fingerprint_sha256, principal, host(source_ip) AS source_ip, details, first_raised, last_raised, occurrences, resolved_at, resolved_reason, alert_key FROM security_alerts WHERE 1=1");
        if (status != null) sql.append(" AND status = ?");
        if (type != null) sql.append(" AND alert_type = ?");
        if (fingerprint != null) sql.append(" AND fingerprint_sha256 = ?");
        sql.append(" ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'WARNING' THEN 2 ELSE 3 END, last_raised DESC LIMIT ?");
        try (PreparedStatement ps = c.prepareStatement(sql.toString())) {
            int i = 1;
            if (status != null) ps.setString(i++, status);
            if (type != null) ps.setString(i++, type);
            if (fingerprint != null) ps.setString(i++, fingerprint);
            ps.setInt(i, limit);
            try (ResultSet rs = ps.executeQuery()) { return Jdbc.rows(rs); }
        }
    }

    public Map<String, Double> openCountsByType(Connection c) throws SQLException {
        Map<String, Double> out = new LinkedHashMap<>();
        try (PreparedStatement ps = c.prepareStatement("SELECT alert_type, count(*) FROM security_alerts WHERE status='OPEN' GROUP BY alert_type");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) out.put(rs.getString(1), rs.getDouble(2));
        }
        return out;
    }
}
