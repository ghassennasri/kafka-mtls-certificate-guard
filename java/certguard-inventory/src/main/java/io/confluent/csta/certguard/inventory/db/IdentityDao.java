package io.confluent.csta.certguard.inventory.db;

import io.confluent.csta.certguard.inventory.model.CertificateMeta;
import io.confluent.csta.certguard.inventory.model.Identity;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Identity registry persistence. */
public final class IdentityDao {

    public Map<String, Identity> loadAll(Connection c) throws SQLException {
        Map<String, Identity> out = new LinkedHashMap<>();
        try (PreparedStatement ps = c.prepareStatement("SELECT principal, cn, tenant, owner, identity_type, expected_ips, reserved, expected_issuer_dn, status, registered_at, updated_at, offboarded_at FROM identities ORDER BY principal");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                Identity i = new Identity();
                i.principal = rs.getString("principal");
                i.cn = rs.getString("cn");
                i.tenant = rs.getString("tenant");
                i.owner = rs.getString("owner");
                i.identityType = rs.getString("identity_type");
                List<String> ips = new ArrayList<>();
                for (String ip : Jdbc.getTextArray(rs, "expected_ips")) ips.add(Jdbc.hostOf(ip));
                i.expectedIps = ips;
                i.reserved = rs.getBoolean("reserved");
                i.expectedIssuerDn = rs.getString("expected_issuer_dn");
                i.status = rs.getString("status");
                i.registeredAt = Jdbc.getInstant(rs, "registered_at");
                i.updatedAt = Jdbc.getInstant(rs, "updated_at");
                i.offboardedAt = Jdbc.getInstant(rs, "offboarded_at");
                out.put(i.principal, i);
            }
        }
        try (PreparedStatement ps = c.prepareStatement("SELECT principal, fingerprint_sha256, registration_status, registered_at, retired_at, valid_until_overlap FROM identity_certificates ORDER BY registered_at");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                Identity i = out.get(rs.getString("principal"));
                if (i == null) continue;
                Identity.RegisteredCertificate rc = new Identity.RegisteredCertificate();
                rc.fingerprint = rs.getString("fingerprint_sha256");
                rc.status = rs.getString("registration_status");
                rc.registeredAt = Jdbc.getInstant(rs, "registered_at");
                rc.retiredAt = Jdbc.getInstant(rs, "retired_at");
                rc.overlapUntil = Jdbc.getInstant(rs, "valid_until_overlap");
                i.certificates.add(rc);
            }
        }
        return out;
    }

    public Identity get(Connection c, String principal) throws SQLException {
        return loadAll(c).get(principal);
    }

    /** Upserts the identity and its registered certificates, and re-derives certificate_type for its certificates. */
    public void upsert(Connection c, Identity i) throws SQLException {
        String sql = "INSERT INTO identities(principal, cn, tenant, owner, identity_type, expected_ips, reserved, expected_issuer_dn, status, registered_at, updated_at) " +
                "VALUES (?,?,?,?,?,?::inet[],?,?,'ACTIVE',now(),now()) " +
                "ON CONFLICT (principal) DO UPDATE SET cn=EXCLUDED.cn, tenant=EXCLUDED.tenant, owner=EXCLUDED.owner, identity_type=EXCLUDED.identity_type, " +
                " expected_ips=EXCLUDED.expected_ips, reserved=EXCLUDED.reserved, expected_issuer_dn=EXCLUDED.expected_issuer_dn, status='ACTIVE', offboarded_at=NULL, updated_at=now()";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, i.principal);
            ps.setString(2, i.cn);
            ps.setString(3, i.tenant);
            ps.setString(4, i.owner);
            ps.setString(5, i.identityType);
            List<String> ips = new ArrayList<>();
            if (i.expectedIps != null) for (String ip : i.expectedIps) { String v = Jdbc.ipOrNull(ip); if (v != null) ips.add(v); }
            Jdbc.setTextArray(c, ps, 6, ips);
            ps.setBoolean(7, i.reserved);
            ps.setString(8, i.expectedIssuerDn);
            ps.executeUpdate();
        }
        if (i.certificates != null) {
            for (Identity.RegisteredCertificate rc : i.certificates) {
                if (rc.fingerprint == null) continue;
                registerCertificate(c, i.principal, rc.fingerprint, rc.status, rc.overlapUntil);
            }
        }
        rederiveCertificateTypes(c, i.principal);
    }

    public void registerCertificate(Connection c, String principal, String fingerprint, String status, Instant overlapUntil) throws SQLException {
        String st = "RETIRED".equalsIgnoreCase(status) ? "RETIRED" : "REGISTERED";
        String sql = "INSERT INTO identity_certificates(principal, fingerprint_sha256, registration_status, registered_at, retired_at, valid_until_overlap) " +
                "VALUES (?,?,?,now(), CASE WHEN ?='RETIRED' THEN now() END, ?) " +
                "ON CONFLICT (principal, fingerprint_sha256) DO UPDATE SET registration_status=EXCLUDED.registration_status, " +
                " retired_at = CASE WHEN EXCLUDED.registration_status='RETIRED' THEN COALESCE(identity_certificates.retired_at, now()) ELSE NULL END, " +
                " valid_until_overlap = COALESCE(EXCLUDED.valid_until_overlap, identity_certificates.valid_until_overlap)";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, principal);
            ps.setString(2, CertificateMeta.normalizeHex(fingerprint));
            ps.setString(3, st);
            ps.setString(4, st);
            Jdbc.setInstant(ps, 5, overlapUntil);
            ps.executeUpdate();
        }
    }

    /** certificate_type follows the registry: registered principal -> identity type, otherwise UNKNOWN. */
    public void rederiveCertificateTypes(Connection c, String principal) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("UPDATE certificates c SET certificate_type = COALESCE((SELECT identity_type FROM identities i WHERE i.principal = c.principal), 'UNKNOWN'), updated_at = now() WHERE c.principal = ?")) {
            ps.setString(1, principal);
            ps.executeUpdate();
        }
    }

    public boolean offboard(Connection c, String principal) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("UPDATE identities SET status='OFFBOARDED', offboarded_at=now(), updated_at=now() WHERE principal=?")) {
            ps.setString(1, principal);
            return ps.executeUpdate() > 0;
        }
    }

    public List<Map<String, Object>> listForApi(Connection c) throws SQLException {
        String sql = "SELECT i.principal, i.cn, i.tenant, i.owner, i.identity_type, i.expected_ips, i.reserved, i.expected_issuer_dn, i.status, i.registered_at, i.updated_at, i.offboarded_at, " +
                " (SELECT json_agg(json_build_object('fingerprint', ic.fingerprint_sha256, 'status', ic.registration_status, 'registeredAt', ic.registered_at, 'retiredAt', ic.retired_at, 'overlapUntil', ic.valid_until_overlap) ORDER BY ic.registered_at) " +
                "   FROM identity_certificates ic WHERE ic.principal = i.principal) AS certificates, " +
                " (SELECT count(*) FROM certificates ce WHERE ce.principal = i.principal) AS observed_certificates " +
                "FROM identities i ORDER BY i.principal";
        try (PreparedStatement ps = c.prepareStatement(sql); ResultSet rs = ps.executeQuery()) { return Jdbc.rows(rs); }
    }
}
