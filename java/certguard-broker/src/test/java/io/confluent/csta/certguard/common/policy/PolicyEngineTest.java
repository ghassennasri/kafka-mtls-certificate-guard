package io.confluent.csta.certguard.common.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import io.confluent.csta.certguard.common.cert.CertificateMetadata;
import io.confluent.csta.certguard.common.cert.CertificateMetadataExtractor;
import io.confluent.csta.certguard.common.revocation.RevocationSnapshot;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Pure policy evaluation tests (no Kafka, no network). A self-signed test certificate is generated in memory. */
class PolicyEngineTest {
    static CertificateMetadata broker;
    static LocalPolicy policy;

    @BeforeAll
    static void setup() throws Exception {
        X509Certificate c = TestCerts.selfSigned("CN=broker01.example.test,OU=Kafka Brokers,O=Example Corp,C=EU", 3001);
        broker = CertificateMetadataExtractor.extract(c);
        String yaml = "version: 3\nprivileged-identities:\n  broker01.example.test:\n    allowed-ips: [172.30.0.11]\n    allowed-listeners: [INTERNAL, controller]\napplication-identities:\n  finance-app:\n    approved-certificates: [" + broker.fingerprintSha256 + "]\ndenylist:\n  certificate-fingerprints: []\n  public-key-fingerprints: []\n  issuer-serials: [{issuer: \"" + broker.issuerDn + "\", serial: \"4242\"}]\n";
        policy = LocalPolicy.fromJson(new ObjectMapper(new YAMLFactory()).readTree(yaml), "test");
        assertEquals(3, policy.version);
    }

    private PolicyEngine.Context ctx(String principal, boolean su, String ip, String listener) {
        PolicyEngine.Context c = new PolicyEngine.Context();
        c.principalName = principal; c.superUser = su; c.certificate = broker; c.sourceIp = ip; c.listener = listener; c.now = Instant.now();
        return c;
    }

    @Test void allowsBoundMachineFromExpectedIpAndListener() {
        PolicyEngine.Decision d = PolicyEngine.evaluate(ctx("broker01.example.test", true, "172.30.0.11", "INTERNAL"), policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, new PolicyEngine.Settings());
        assertEquals(PolicyEngine.Code.ALLOW, d.code, d.toString());
    }

    @Test void listenerComparisonIsCaseInsensitive() {
        PolicyEngine.Decision d = PolicyEngine.evaluate(ctx("broker01.example.test", true, "172.30.0.11", "CONTROLLER"), policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, new PolicyEngine.Settings());
        assertEquals(PolicyEngine.Code.ALLOW, d.code, d.toString());
    }

    @Test void deniesUnexpectedIpAndReportsExpectedOnes() {
        PolicyEngine.Decision d = PolicyEngine.evaluate(ctx("broker01.example.test", true, "172.30.0.12", "INTERNAL"), policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, new PolicyEngine.Settings());
        assertEquals(PolicyEngine.Code.DENY_UNEXPECTED_IP, d.code);
        assertEquals(java.util.List.of("172.30.0.11"), d.expectedIps);
    }

    @Test void deniesUnexpectedListener() {
        assertEquals(PolicyEngine.Code.DENY_UNEXPECTED_LISTENER, PolicyEngine.evaluate(ctx("broker01.example.test", true, "172.30.0.11", "CLIENT"), policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, new PolicyEngine.Settings()).code);
    }

    @Test void superUserWithoutEntryFailsClosed() {
        assertEquals(PolicyEngine.Code.DENY_PRIVILEGED_UNBOUND, PolicyEngine.evaluate(ctx("broker09.example.test", true, "172.30.0.11", "INTERNAL"), policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, new PolicyEngine.Settings()).code);
    }

    @Test void missingPolicyFailsClosedForPrivilegedOnly() {
        assertEquals(PolicyEngine.Code.DENY_POLICY_UNAVAILABLE, PolicyEngine.evaluate(ctx("broker01.example.test", true, "172.30.0.11", "INTERNAL"), LocalPolicy.EMPTY, PolicyStore.Status.MISSING, RevocationSnapshot.EMPTY, new PolicyEngine.Settings()).code);
        assertEquals(PolicyEngine.Code.ALLOW_UNLISTED_APPLICATION, PolicyEngine.evaluate(ctx("hr-app", false, "172.31.0.102", "CLIENT"), LocalPolicy.EMPTY, PolicyStore.Status.MISSING, RevocationSnapshot.EMPTY, new PolicyEngine.Settings()).code);
    }

    @Test void badPolicyUpdateKeepsTheLastValidPolicyForPrivilegedIdentities() {
        for (PolicyStore.Status st : new PolicyStore.Status[]{PolicyStore.Status.INVALID, PolicyStore.Status.SIGNATURE_INVALID,
                PolicyStore.Status.ROLLBACK_REJECTED, PolicyStore.Status.MISSING}) {
            PolicyEngine.Decision d = PolicyEngine.evaluate(ctx("broker01.example.test", true, "172.30.0.11", "INTERNAL"), policy, st, RevocationSnapshot.EMPTY, new PolicyEngine.Settings());
            assertEquals(PolicyEngine.Code.ALLOW, d.code, st + ": " + d);
        }
    }

    @Test void bindingCanBeLimitedToSomeListeners() {
        PolicyEngine.Settings s = new PolicyEngine.Settings();
        s.bindingListeners = Set.of("CLIENT", "INTERNAL");
        assertEquals(PolicyEngine.Code.ALLOW_UNLISTED_APPLICATION, PolicyEngine.evaluate(ctx("broker01.example.test", true, "172.30.0.99", "CONTROLLER"), policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, s).code);
        assertEquals(PolicyEngine.Code.DENY_UNEXPECTED_IP, PolicyEngine.evaluate(ctx("broker01.example.test", true, "172.30.0.99", "INTERNAL"), policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, s).code);
    }

    @Test void allowlistAcceptsOnlyApprovedFingerprints() throws Exception {
        assertEquals(PolicyEngine.Code.ALLOW, PolicyEngine.evaluate(ctx("finance-app", false, "172.31.0.101", "CLIENT"), policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, new PolicyEngine.Settings()).code);
        PolicyEngine.Context other = ctx("finance-app", false, "172.31.0.101", "CLIENT");
        other.certificate = CertificateMetadataExtractor.extract(TestCerts.selfSigned("CN=finance-app,O=Example Corp,C=EU", 1003));
        assertEquals(PolicyEngine.Code.DENY_CERT_NOT_APPROVED, PolicyEngine.evaluate(other, policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, new PolicyEngine.Settings()).code);
    }

    @Test void denylistByIssuerSerialAndFingerprint() throws Exception {
        PolicyEngine.Context c = ctx("payment-app", false, "172.31.0.103", "CLIENT");
        c.certificate = CertificateMetadataExtractor.extract(TestCerts.selfSigned(broker.subjectDn, 4242));
        assertEquals(PolicyEngine.Code.DENY_DENYLIST_ISSUER_SERIAL, PolicyEngine.evaluate(c, policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, new PolicyEngine.Settings()).code);
    }

    @Test void expiredCertificateDeniedEvenIfSessionResumed() {
        PolicyEngine.Context c = ctx("hr-app", false, "172.31.0.102", "CLIENT");
        c.now = broker.notAfter.plusSeconds(1);
        assertEquals(PolicyEngine.Code.DENY_EXPIRED, PolicyEngine.evaluate(c, policy, PolicyStore.Status.LOADED, RevocationSnapshot.EMPTY, new PolicyEngine.Settings()).code);
    }

    @Test void revokedInSnapshotIsDeniedAndStaleIsConfigurable() {
        java.util.Map<BigInteger, RevocationSnapshot.RevokedEntry> rev = new java.util.HashMap<>();
        rev.put(broker.serialNumber, new RevocationSnapshot.RevokedEntry(broker.serialNumber, Instant.now(), "KEY_COMPROMISE"));
        RevocationSnapshot.IssuerState fresh = new RevocationSnapshot.IssuerState(broker.issuerDn, "http://x", RevocationSnapshot.SourceStatus.FRESH, BigInteger.ONE, Instant.now(), Instant.now().plusSeconds(3600), Instant.now(), Instant.now(), null, rev);
        RevocationSnapshot snap = new RevocationSnapshot(1, java.util.Map.of(broker.issuerDn, fresh), Instant.now());
        assertEquals(PolicyEngine.Code.DENY_REVOKED_CRL, PolicyEngine.evaluate(ctx("hr-app", false, "1.2.3.4", "CLIENT"), policy, PolicyStore.Status.LOADED, snap, new PolicyEngine.Settings()).code);
        RevocationSnapshot.IssuerState stale = new RevocationSnapshot.IssuerState(broker.issuerDn, "http://x", RevocationSnapshot.SourceStatus.STALE, BigInteger.ONE, Instant.now(), Instant.now().minusSeconds(1), Instant.now(), Instant.now(), null, java.util.Map.of());
        RevocationSnapshot staleSnap = new RevocationSnapshot(2, java.util.Map.of(broker.issuerDn, stale), Instant.now());
        PolicyEngine.Settings deny = new PolicyEngine.Settings(); deny.crlStaleAction = PolicyEngine.DegradedAction.DENY;
        assertEquals(PolicyEngine.Code.DENY_CRL_STALE, PolicyEngine.evaluate(ctx("hr-app", false, "1.2.3.4", "CLIENT"), policy, PolicyStore.Status.LOADED, staleSnap, deny).code);
        PolicyEngine.Decision warn = PolicyEngine.evaluate(ctx("hr-app", false, "1.2.3.4", "CLIENT"), policy, PolicyStore.Status.LOADED, staleSnap, new PolicyEngine.Settings());
        assertTrue(warn.allowed()); assertTrue(warn.warnings.contains(PolicyEngine.Code.WARN_CRL_STALE));
    }
}
