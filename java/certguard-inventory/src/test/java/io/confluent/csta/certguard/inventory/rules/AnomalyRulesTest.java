package io.confluent.csta.certguard.inventory.rules;

import io.confluent.csta.certguard.inventory.model.AlertCandidate;
import io.confluent.csta.certguard.inventory.model.CertificateRecord;
import io.confluent.csta.certguard.inventory.model.Event;
import io.confluent.csta.certguard.inventory.model.Identity;
import io.confluent.csta.certguard.inventory.model.SourceObservation;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnomalyRulesTest {
    static final Instant NOW = Instant.parse("2026-11-24T12:00:00Z");
    static final String APP_CA = "CN=Example Application CA,O=Example Corp,C=EU";
    static final String INFRA_CA = "CN=Example Infrastructure CA,O=Example Corp,C=EU";

    @Test
    void privilegedCertificateFromUnexpectedIpIsCritical() {
        Identity broker = identity("User:broker01", "broker01", "BROKER", false, "172.30.0.11");
        CertificateRecord c = cert("b1", "User:broker01", "broker01", INFRA_CA, NOW.minusSeconds(86_400 * 10));
        AnomalyRules.Snapshot s = snap(List.of(c), List.of(broker),
                List.of(new SourceObservation("b1", "172.30.0.11", "broker02", "INTERNAL", NOW), new SourceObservation("b1", "172.31.0.199", "broker02", "INTERNAL", NOW)));
        List<AlertCandidate> alerts = byType(AnomalyRules.evaluate(s), AlertCandidate.PRIVILEGED_CERT_UNEXPECTED_IP);
        assertEquals(1, alerts.size());
        assertEquals("172.31.0.199", alerts.get(0).sourceIp);
        assertEquals(AlertCandidate.CRITICAL, alerts.get(0).severity);
        assertEquals("PRIVILEGED_CERT_UNEXPECTED_IP:b1:172.31.0.199", alerts.get(0).key);
        // per-event variant used at ingest produces the same key (idempotent with the periodic rule)
        assertEquals(alerts.get(0).key, AnomalyRules.privilegedUnexpectedIp(broker, "b1", "172.31.0.199", "broker02", "INTERNAL").key);
        assertNull(AnomalyRules.privilegedUnexpectedIp(broker, "b1", "172.30.0.11", "broker02", "INTERNAL"));
        assertNull(AnomalyRules.privilegedUnexpectedIp(identity("User:finance-app", "finance-app", "APPLICATION", false), "x", "1.2.3.4", null, null), "applications are not privileged");
    }

    @Test
    void duplicateCnIsOnlyAnAnomalyWhenACertificateIsUnregistered() {
        Identity fin = identity("User:finance-app", "finance-app", "APPLICATION", false);
        CertificateRecord old = cert("f1", "User:finance-app", "finance-app", APP_CA, NOW.minusSeconds(86_400 * 300));
        CertificateRecord neu = cert("f2", "User:finance-app", "finance-app", APP_CA, NOW.minusSeconds(86_400));
        List<AlertCandidate> alerts = byType(AnomalyRules.evaluate(snap(List.of(old, neu), List.of(fin), List.of())), AlertCandidate.DUPLICATE_CN_UNREGISTERED);
        assertEquals(1, alerts.size());
        assertEquals("DUPLICATE_CN_UNREGISTERED:User:finance-app", alerts.get(0).key);
        assertEquals(List.of("f1", "f2"), ((List<?>) alerts.get(0).details.get("unregistered_fingerprints")).stream().map(String::valueOf).sorted().collect(Collectors.toList()));

        register(fin, "f1", null); register(fin, "f2", null);
        assertTrue(byType(AnomalyRules.evaluate(snap(List.of(old, neu), List.of(fin), List.of())), AlertCandidate.DUPLICATE_CN_UNREGISTERED).isEmpty(), "legitimate rotation: all registered");
    }

    @Test
    void oldCertificateReuseAfterRetirementOrOverlap() {
        Identity fin = identity("User:finance-app", "finance-app", "APPLICATION", false);
        CertificateRecord retired = cert("r1", "User:finance-app", "finance-app", APP_CA, NOW.minusSeconds(86_400 * 400));
        retired.lifecycleStatus = "RETIRED"; retired.retiredAt = NOW.minusSeconds(3600); retired.lastSeen = NOW.minusSeconds(60);
        List<AlertCandidate> a = byType(AnomalyRules.evaluate(snap(List.of(retired), List.of(fin), List.of())), AlertCandidate.OLD_CERT_REUSE);
        assertEquals(1, a.size());
        assertEquals("RETIRED", a.get(0).details.get("kind"));

        CertificateRecord old = cert("o1", "User:finance-app", "finance-app", APP_CA, NOW.minusSeconds(86_400 * 300));
        CertificateRecord neu = cert("n1", "User:finance-app", "finance-app", APP_CA, NOW.minusSeconds(86_400));
        neu.firstSeen = NOW.minusSeconds(7200);
        old.lastSeen = NOW.minusSeconds(60); // still presented after the new one appeared, no overlap declared
        register(fin, "o1", null); register(fin, "n1", null);
        a = byType(AnomalyRules.evaluate(snap(List.of(old, neu), List.of(fin), List.of())), AlertCandidate.OLD_CERT_REUSE);
        assertEquals(1, a.size());
        assertEquals("SUPERSEDED", a.get(0).details.get("kind"));
        assertEquals("n1", a.get(0).details.get("superseded_by"));

        register(fin, "o1", NOW.plusSeconds(86_400)); // overlap window declared until tomorrow
        assertTrue(byType(AnomalyRules.evaluate(snap(List.of(old, neu), List.of(fin), List.of())), AlertCandidate.OLD_CERT_REUSE).isEmpty());
    }

    @Test
    void unknownIdentityIsRaisedPerPrincipal() {
        CertificateRecord c1 = cert("u1", "User:ghost", "ghost", APP_CA, NOW);
        CertificateRecord c2 = cert("u2", "User:ghost", "ghost", APP_CA, NOW);
        CertificateRecord c3 = cert("u3", null, "rejected-cn", "CN=Evil CA", NOW);
        List<AlertCandidate> a = byType(AnomalyRules.evaluate(snap(List.of(c1, c2, c3), List.of(), List.of())), AlertCandidate.UNKNOWN_IDENTITY);
        assertEquals(2, a.size());
        assertEquals("UNKNOWN_IDENTITY:User:ghost", a.get(0).key);
        assertEquals("UNKNOWN_IDENTITY:fp:u3", a.get(1).key);
        assertTrue(byType(AnomalyRules.evaluate(snap(List.of(c1), List.of(identity("User:ghost", "ghost", "APPLICATION", false)), List.of())), AlertCandidate.UNKNOWN_IDENTITY).isEmpty());
    }

    @Test
    void reservedIdentityMisuse() {
        Identity admin = identity("User:kafka-admin", "kafka-admin", "ADMIN", true);
        admin.expectedIssuerDn = INFRA_CA;
        CertificateRecord wrongIssuer = cert("a1", "User:kafka-admin", "kafka-admin", APP_CA, NOW);
        List<AlertCandidate> a = byType(AnomalyRules.evaluate(snap(List.of(wrongIssuer), List.of(admin), List.of())), AlertCandidate.RESERVED_IDENTITY_MISUSE);
        assertEquals(1, a.size());
        assertEquals("UNEXPECTED_ISSUER", a.get(0).details.get("kind"));

        CertificateRecord rightIssuer = cert("a2", "User:kafka-admin", "kafka-admin", INFRA_CA, NOW);
        assertTrue(byType(AnomalyRules.evaluate(snap(List.of(rightIssuer), List.of(admin), List.of())), AlertCandidate.RESERVED_IDENTITY_MISUSE).isEmpty());

        // an application certificate (per registry) carrying a reserved CN
        Identity tenantApp = identity("Tenant:finance/kafka-admin", "kafka-admin", "APPLICATION", false);
        CertificateRecord appWithReservedCn = cert("a3", "Tenant:finance/kafka-admin", "kafka-admin", APP_CA, NOW);
        a = byType(AnomalyRules.evaluate(snap(List.of(appWithReservedCn), List.of(admin, tenantApp), List.of())), AlertCandidate.RESERVED_IDENTITY_MISUSE);
        assertEquals(1, a.size());
        assertEquals("APPLICATION_CERT_WITH_RESERVED_CN", a.get(0).details.get("kind"));
    }

    @Test
    void publicKeyReuseIsInformational() {
        CertificateRecord c1 = cert("k1", "User:a", "a", APP_CA, NOW); c1.publicKeyFingerprint = "pk";
        CertificateRecord c2 = cert("k2", "User:b", "b", APP_CA, NOW); c2.publicKeyFingerprint = "pk";
        CertificateRecord c3 = cert("k3", "User:c", "c", APP_CA, NOW); c3.publicKeyFingerprint = "other";
        List<AlertCandidate> a = byType(AnomalyRules.evaluate(snap(List.of(c1, c2, c3), List.of(), List.of())), AlertCandidate.PUBLIC_KEY_REUSE);
        assertEquals(1, a.size());
        assertEquals(AlertCandidate.INFO, a.get(0).severity);
        assertEquals("PUBLIC_KEY_REUSE:pk", a.get(0).key);
    }

    @Test
    void rejectedAuthenticationKeyIsStablePerNodeListenerIpAndCert() {
        Event e = new Event();
        e.eventType = "REJECTED"; e.listener = "CLIENT"; e.reason = "PKIX path building failed"; e.timestamp = NOW;
        e.node = new Event.Node(); e.node.fqdn = "broker01.example.test";
        AlertCandidate a = AnomalyRules.rejectedAuthentication(e, null, "172.31.0.250");
        assertEquals("REJECTED_AUTHENTICATION:broker01.example.test:CLIENT:172.31.0.250:-", a.key);
        assertEquals(a.key, AnomalyRules.rejectedAuthentication(e, null, "172.31.0.250").key);
        assertNotNull(a.details.get("reason"));
    }

    @Test
    void newerUnregisteredDuplicateDoesNotMakeTheRegisteredCertificateOld() {
        Identity fin = identity("User:finance-app", "finance-app", "APPLICATION", false);
        CertificateRecord registered = cert("v3", "User:finance-app", "finance-app", APP_CA, NOW.minusSeconds(120));
        CertificateRecord duplicate = cert("dup", "User:finance-app", "finance-app", APP_CA, NOW.minusSeconds(60)); // issued later
        registered.lastSeen = NOW; duplicate.lastSeen = NOW;
        register(fin, "v3", null);
        assertTrue(byType(AnomalyRules.evaluate(snap(List.of(registered, duplicate), List.of(fin), List.of())), AlertCandidate.OLD_CERT_REUSE).isEmpty(),
                "the unregistered duplicate is reported as a duplicate name, not as the current certificate");
        assertEquals(1, byType(AnomalyRules.evaluate(snap(List.of(registered, duplicate), List.of(fin), List.of())), AlertCandidate.DUPLICATE_CN_UNREGISTERED).size());
    }

    // ------------------------------------------------------------------ fixtures

    static AnomalyRules.Snapshot snap(List<CertificateRecord> certs, List<Identity> ids, List<SourceObservation> sources) {
        Map<String, Identity> m = new LinkedHashMap<>();
        for (Identity i : ids) m.put(i.principal, i);
        return new AnomalyRules.Snapshot(new ArrayList<>(certs), m, new ArrayList<>(sources), NOW);
    }

    static Identity identity(String principal, String cn, String type, boolean reserved, String... ips) {
        Identity i = new Identity();
        i.principal = principal; i.cn = cn; i.identityType = type; i.reserved = reserved; i.expectedIps = new ArrayList<>(List.of(ips));
        return i;
    }

    static void register(Identity i, String fp, Instant overlapUntil) {
        i.certificates.removeIf(rc -> rc.fingerprint.equals(fp));
        Identity.RegisteredCertificate rc = new Identity.RegisteredCertificate();
        rc.fingerprint = fp; rc.overlapUntil = overlapUntil; rc.registeredAt = NOW;
        i.certificates.add(rc);
    }

    static CertificateRecord cert(String fp, String principal, String cn, String issuer, Instant notBefore) {
        CertificateRecord c = CertificateRecord.of(fp, principal, cn);
        c.issuerDn = issuer; c.notBefore = notBefore; c.notAfter = notBefore.plusSeconds(86_400 * 365); c.firstSeen = notBefore; c.lastSeen = NOW.minusSeconds(86_400 * 2);
        c.publicKeyFingerprint = "pk-" + fp;
        return c;
    }

    static List<AlertCandidate> byType(List<AlertCandidate> all, String type) {
        return all.stream().filter(a -> a.type.equals(type)).collect(Collectors.toList());
    }
}
