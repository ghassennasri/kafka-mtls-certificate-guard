package io.confluent.csta.certguard.inventory.rules;

import io.confluent.csta.certguard.inventory.model.AlertCandidate;
import io.confluent.csta.certguard.inventory.model.CertificateRecord;
import io.confluent.csta.certguard.inventory.model.Dn;
import io.confluent.csta.certguard.inventory.model.Event;
import io.confluent.csta.certguard.inventory.model.Identity;
import io.confluent.csta.certguard.inventory.model.SourceObservation;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Pure anomaly rules over an in-memory snapshot of the inventory. No I/O here so the rules are unit-testable;
 * {@link AnomalyEngine} loads the snapshot from PostgreSQL and persists the resulting alerts.
 */
public final class AnomalyRules {
    private AnomalyRules() { }

    public static final class Snapshot {
        public final List<CertificateRecord> certificates;
        public final Map<String, Identity> identities;
        public final List<SourceObservation> sources;
        public final Instant now;

        public Snapshot(List<CertificateRecord> certificates, Map<String, Identity> identities, List<SourceObservation> sources, Instant now) {
            this.certificates = certificates; this.identities = identities; this.sources = sources; this.now = now;
        }

        /** fingerprint -> registration (REGISTERED/RETIRED) across all identities. */
        Map<String, Identity.RegisteredCertificate> registrations() {
            Map<String, Identity.RegisteredCertificate> m = new HashMap<>();
            for (Identity i : identities.values()) for (Identity.RegisteredCertificate rc : i.certificates) m.putIfAbsent(rc.fingerprint, rc);
            return m;
        }
    }

    /** Evaluates every periodic rule and returns the alerts that should currently be OPEN. */
    public static List<AlertCandidate> evaluate(Snapshot s) {
        List<AlertCandidate> out = new ArrayList<>();
        out.addAll(privilegedUnexpectedIp(s));
        out.addAll(duplicateCnUnregistered(s));
        out.addAll(oldCertReuse(s));
        out.addAll(unknownIdentity(s));
        out.addAll(reservedIdentityMisuse(s));
        out.addAll(publicKeyReuse(s));
        return out;
    }

    // ------------------------------------------------------------------ per-event rules (also used at ingest)

    public static boolean ipExpected(Identity identity, String ip) {
        if (identity == null || ip == null) return true;
        for (String e : identity.expectedIps) if (ip.equals(e)) return true;
        return false;
    }

    /** PRIVILEGED_CERT_UNEXPECTED_IP for one (certificate, source ip) pair; null when not applicable. */
    public static AlertCandidate privilegedUnexpectedIp(Identity identity, String fingerprint, String ip, String nodeFqdn, String listener) {
        if (identity == null || !identity.isPrivileged() || ip == null || ipExpected(identity, ip)) return null;
        return new AlertCandidate(AlertCandidate.PRIVILEGED_CERT_UNEXPECTED_IP, AlertCandidate.CRITICAL,
                AlertCandidate.PRIVILEGED_CERT_UNEXPECTED_IP + ":" + fingerprint + ":" + ip, fingerprint, identity.principal, ip)
                .detail("identity_type", identity.identityType).detail("expected_ips", identity.expectedIps)
                .detail("observed_ip", ip).detail("node_fqdn", nodeFqdn).detail("listener", listener);
    }

    public static AlertCandidate rejectedAuthentication(Event e, String fingerprint, String ip) {
        String reason = e.reason == null ? "" : e.reason;
        String key = AlertCandidate.REJECTED_AUTHENTICATION + ":" + nz(e.nodeFqdn()) + ":" + nz(e.listener) + ":" + nz(ip) + ":" + nz(fingerprint);
        return new AlertCandidate(AlertCandidate.REJECTED_AUTHENTICATION, AlertCandidate.WARNING, key, fingerprint, e.principal, ip)
                .detail("node_fqdn", e.nodeFqdn()).detail("listener", e.listener).detail("reason", reason)
                .detail("claimed_principal", e.claimedPrincipal())
                .detail("outcome", e.outcome).detail("tls_protocol", e.tls == null ? null : e.tls.protocol)
                .detail("policy_rule", e.policy == null ? null : e.policy.rule).detail("last_event_at", e.timestamp == null ? null : e.timestamp.toString());
    }

    public static AlertCandidate revokedCertificateUsed(CertificateRecord cert, Instant usedAt, String ip, String nodeFqdn) {
        return new AlertCandidate(AlertCandidate.REVOKED_CERT_USED, AlertCandidate.CRITICAL, AlertCandidate.REVOKED_CERT_USED + ":" + cert.fingerprint, cert.fingerprint, cert.principal, ip)
                .detail("revocation_date", cert.revocationDate == null ? null : cert.revocationDate.toString())
                .detail("used_at", usedAt == null ? null : usedAt.toString()).detail("node_fqdn", nodeFqdn).detail("cn", cert.cn);
    }

    public static AlertCandidate retiredCertificateUsed(CertificateRecord cert, Instant usedAt, String ip, String nodeFqdn) {
        return new AlertCandidate(AlertCandidate.OLD_CERT_REUSE, AlertCandidate.HIGH, AlertCandidate.OLD_CERT_REUSE + ":" + cert.fingerprint, cert.fingerprint, cert.principal, ip)
                .detail("kind", "RETIRED").detail("retired_at", cert.retiredAt == null ? null : cert.retiredAt.toString())
                .detail("used_at", usedAt == null ? null : usedAt.toString()).detail("node_fqdn", nodeFqdn).detail("cn", cert.cn);
    }

    public static AlertCandidate unknownIdentity(CertificateRecord cert) {
        String key = AlertCandidate.UNKNOWN_IDENTITY + ":" + (cert.principal != null ? cert.principal : "fp:" + cert.fingerprint);
        return new AlertCandidate(AlertCandidate.UNKNOWN_IDENTITY, AlertCandidate.WARNING, key, cert.fingerprint, cert.principal, null)
                .detail("cn", cert.cn).detail("issuer_dn", cert.issuerDn);
    }

    public static AlertCandidate crldpNotAllowlisted(String fingerprint, String principal, String url, String issuerDn) {
        return new AlertCandidate(AlertCandidate.CRLDP_NOT_ALLOWLISTED, AlertCandidate.INFO, AlertCandidate.CRLDP_NOT_ALLOWLISTED + ":" + fingerprint + ":" + url, fingerprint, principal, null)
                .detail("url", url).detail("issuer_dn", issuerDn).detail("note", "CRL distribution point from the certificate is not in the configured allowlist and will never be fetched");
    }

    // ------------------------------------------------------------------ periodic rules

    static List<AlertCandidate> privilegedUnexpectedIp(Snapshot s) {
        Map<String, CertificateRecord> byFp = byFingerprint(s);
        List<AlertCandidate> out = new ArrayList<>();
        Set<String> seen = new TreeSet<>();
        for (SourceObservation src : s.sources) {
            CertificateRecord c = byFp.get(src.fingerprint);
            if (c == null || c.principal == null) continue;
            Identity id = s.identities.get(c.principal);
            AlertCandidate a = privilegedUnexpectedIp(id, c.fingerprint, src.sourceIp, src.nodeFqdn, src.listener);
            if (a != null && seen.add(a.key)) out.add(a.detail("last_seen", src.lastSeen == null ? null : src.lastSeen.toString()));
        }
        return out;
    }

    static List<AlertCandidate> duplicateCnUnregistered(Snapshot s) {
        Map<String, Identity.RegisteredCertificate> reg = s.registrations();
        Map<String, List<CertificateRecord>> groups = activeGroups(s);
        List<AlertCandidate> out = new ArrayList<>();
        for (Map.Entry<String, List<CertificateRecord>> g : groups.entrySet()) {
            if (g.getValue().size() < 2) continue;
            List<String> all = new ArrayList<>(), unregistered = new ArrayList<>();
            for (CertificateRecord c : g.getValue()) { all.add(c.fingerprint); if (!reg.containsKey(c.fingerprint)) unregistered.add(c.fingerprint); }
            if (unregistered.isEmpty()) continue; // legitimate rotation: every certificate is registered
            CertificateRecord newest = g.getValue().get(0);
            out.add(new AlertCandidate(AlertCandidate.DUPLICATE_CN_UNREGISTERED, AlertCandidate.HIGH, AlertCandidate.DUPLICATE_CN_UNREGISTERED + ":" + g.getKey(), newest.fingerprint, newest.principal, null)
                    .detail("cn", newest.cn).detail("certificate_count", all.size()).detail("fingerprints", all).detail("unregistered_fingerprints", unregistered));
        }
        return out;
    }

    static List<AlertCandidate> oldCertReuse(Snapshot s) {
        Map<String, Identity.RegisteredCertificate> reg = s.registrations();
        List<AlertCandidate> out = new ArrayList<>();
        for (CertificateRecord c : s.certificates) {
            if (c.isRetired() && c.retiredAt != null && c.lastSeen != null && c.lastSeen.isAfter(c.retiredAt)) {
                out.add(retiredCertificateUsed(c, c.lastSeen, null, null));
            }
        }
        for (List<CertificateRecord> group : legitimateGroups(s).values()) {
            if (group.size() < 2) continue;
            CertificateRecord current = group.get(0);
            for (int i = 1; i < group.size(); i++) {
                CertificateRecord old = group.get(i);
                Identity.RegisteredCertificate rc = reg.get(old.fingerprint);
                Instant overlapEnd = rc == null ? null : rc.overlapUntil;
                Instant threshold = current.firstSeen == null ? current.notBefore : current.firstSeen;
                if (overlapEnd != null && (threshold == null || overlapEnd.isAfter(threshold))) threshold = overlapEnd;
                if (threshold == null || old.lastSeen == null) continue;
                if (old.lastSeen.isAfter(threshold)) {
                    out.add(new AlertCandidate(AlertCandidate.OLD_CERT_REUSE, AlertCandidate.HIGH, AlertCandidate.OLD_CERT_REUSE + ":" + old.fingerprint, old.fingerprint, old.principal, null)
                            .detail("kind", "SUPERSEDED").detail("superseded_by", current.fingerprint).detail("current_first_seen", current.firstSeen == null ? null : current.firstSeen.toString())
                            .detail("overlap_until", overlapEnd == null ? null : overlapEnd.toString()).detail("used_at", old.lastSeen.toString()).detail("cn", old.cn));
                }
            }
        }
        return out;
    }

    static List<AlertCandidate> unknownIdentity(Snapshot s) {
        Map<String, AlertCandidate> out = new LinkedHashMap<>();
        for (CertificateRecord c : s.certificates) {
            if (c.principal != null && s.identities.containsKey(c.principal)) continue;
            AlertCandidate a = unknownIdentity(c);
            out.putIfAbsent(a.key, a);
        }
        return new ArrayList<>(out.values());
    }

    static List<AlertCandidate> reservedIdentityMisuse(Snapshot s) {
        List<AlertCandidate> out = new ArrayList<>();
        Map<String, Identity> reservedByCn = new HashMap<>();
        for (Identity i : s.identities.values()) if (i.reserved && i.cn != null) reservedByCn.put(i.cn, i);
        for (CertificateRecord c : s.certificates) {
            Identity own = c.principal == null ? null : s.identities.get(c.principal);
            if (own != null && own.reserved && own.expectedIssuerDn != null && c.issuerDn != null && !Dn.equal(own.expectedIssuerDn, c.issuerDn)) {
                out.add(new AlertCandidate(AlertCandidate.RESERVED_IDENTITY_MISUSE, AlertCandidate.CRITICAL, AlertCandidate.RESERVED_IDENTITY_MISUSE + ":" + c.fingerprint, c.fingerprint, c.principal, null)
                        .detail("kind", "UNEXPECTED_ISSUER").detail("expected_issuer_dn", own.expectedIssuerDn).detail("issuer_dn", c.issuerDn).detail("cn", c.cn));
                continue;
            }
            if (c.cn != null) {
                Identity reserved = reservedByCn.get(c.cn);
                boolean sameIdentity = reserved != null && (reserved.principal.equals(c.principal));
                boolean applicationType = own != null ? "APPLICATION".equals(own.identityType) : "APPLICATION".equals(c.certificateType);
                if (reserved != null && !sameIdentity && applicationType) {
                    out.add(new AlertCandidate(AlertCandidate.RESERVED_IDENTITY_MISUSE, AlertCandidate.CRITICAL, AlertCandidate.RESERVED_IDENTITY_MISUSE + ":" + c.fingerprint, c.fingerprint, c.principal, null)
                            .detail("kind", "APPLICATION_CERT_WITH_RESERVED_CN").detail("reserved_principal", reserved.principal).detail("cn", c.cn).detail("issuer_dn", c.issuerDn));
                }
            }
        }
        return out;
    }

    static List<AlertCandidate> publicKeyReuse(Snapshot s) {
        Map<String, List<CertificateRecord>> byKey = new LinkedHashMap<>();
        for (CertificateRecord c : s.certificates) if (c.publicKeyFingerprint != null) byKey.computeIfAbsent(c.publicKeyFingerprint, k -> new ArrayList<>()).add(c);
        List<AlertCandidate> out = new ArrayList<>();
        for (Map.Entry<String, List<CertificateRecord>> e : byKey.entrySet()) {
            if (e.getValue().size() < 2) continue;
            List<String> fps = new ArrayList<>(); Set<String> principals = new TreeSet<>();
            for (CertificateRecord c : e.getValue()) { fps.add(c.fingerprint); if (c.principal != null) principals.add(c.principal); }
            CertificateRecord first = e.getValue().get(0);
            out.add(new AlertCandidate(AlertCandidate.PUBLIC_KEY_REUSE, AlertCandidate.INFO, AlertCandidate.PUBLIC_KEY_REUSE + ":" + e.getKey(), first.fingerprint, first.principal, null)
                    .detail("public_key_fingerprint_sha256", e.getKey()).detail("fingerprints", fps).detail("principals", principals).detail("certificate_count", fps.size()));
        }
        return out;
    }

    // ------------------------------------------------------------------ helpers

    /**
     * Like {@link #activeGroups}, restricted to the certificates that legitimately represent their principal, as the
     * rotation status of v_certificate_inventory: when the identity has registered certificates, unregistered ones are
     * left out; when it declares an expected issuer, certificates from another CA are left out. Those certificates
     * have their own alerts, and a newer unauthorised certificate must not make the registered one look superseded.
     */
    static Map<String, List<CertificateRecord>> legitimateGroups(Snapshot s) {
        Map<String, List<CertificateRecord>> out = new LinkedHashMap<>();
        for (Map.Entry<String, List<CertificateRecord>> g : activeGroups(s).entrySet()) {
            List<CertificateRecord> kept = new ArrayList<>();
            for (CertificateRecord c : g.getValue()) if (!excludedFromRotation(c, s)) kept.add(c);
            out.put(g.getKey(), kept);
        }
        return out;
    }

    static boolean excludedFromRotation(CertificateRecord c, Snapshot s) {
        Identity id = c.principal == null ? null : s.identities.get(c.principal);
        if (id == null) return false;
        if (id.expectedIssuerDn != null && !id.expectedIssuerDn.equals(c.issuerDn)) return true;
        boolean hasRegistered = false, listed = false;
        for (Identity.RegisteredCertificate rc : id.certificates) {
            if ("REGISTERED".equals(rc.status)) hasRegistered = true;
            if (rc.fingerprint.equals(c.fingerprint)) listed = true;
        }
        return hasRegistered && !listed;
    }

    /** Non-retired certificates grouped by principal (or cn), newest not_before first. */
    static Map<String, List<CertificateRecord>> activeGroups(Snapshot s) {
        Map<String, List<CertificateRecord>> groups = new LinkedHashMap<>();
        for (CertificateRecord c : s.certificates) if (!c.isRetired()) groups.computeIfAbsent(c.rotationGroup(), k -> new ArrayList<>()).add(c);
        Comparator<CertificateRecord> newestFirst = Comparator.comparing((CertificateRecord c) -> c.notBefore == null ? Instant.MIN : c.notBefore).reversed()
                .thenComparing(c -> c.firstSeen == null ? Instant.MIN : c.firstSeen, Comparator.reverseOrder());
        for (List<CertificateRecord> g : groups.values()) g.sort(newestFirst);
        return groups;
    }

    private static Map<String, CertificateRecord> byFingerprint(Snapshot s) {
        Map<String, CertificateRecord> m = new HashMap<>();
        for (CertificateRecord c : s.certificates) m.put(c.fingerprint, c);
        return m;
    }

    private static String nz(String s) { return s == null ? "-" : s; }
}
