package io.confluent.csta.certguard.common.runtime;

import io.confluent.csta.certguard.common.cert.CertificateMetadata;
import io.confluent.csta.certguard.common.cert.CertificateMetadataExtractor;
import io.confluent.csta.certguard.common.policy.TestCerts;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLSession;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Re-evaluation of ESTABLISHED sessions after a policy change (the principal is resolved once per connection in the
 * Confluent build, so this is the only path that re-assesses an open connection). Verifies coverage: every open,
 * fully observed session is evaluated; closed and not-yet-authenticated ones are skipped and counted.
 */
class SessionReevaluationTest {

    private static SSLSession fakeSession() {
        // identity-based equals/hashCode, like the JDK's SSLSessionImpl
        Object[] self = new Object[1];
        self[0] = Proxy.newProxyInstance(SSLSession.class.getClassLoader(), new Class<?>[]{SSLSession.class}, (proxy, m, args) -> {
            switch (m.getName()) {
                case "hashCode": return System.identityHashCode(proxy);
                case "equals": return proxy == args[0];
                case "toString": return "fake-session@" + System.identityHashCode(proxy);
                default: return null;
            }
        });
        return (SSLSession) self[0];
    }

    private static void writePolicy(Path file, int version, String broker02Ip) throws Exception {
        Files.writeString(file, "version: " + version + "\nprivileged-identities:\n  broker02.example.test:\n    allowed-ips: [" + broker02Ip
                + "]\n    allowed-listeners: [INTERNAL]\n# padding " + "x".repeat(version) + "\n");
    }

    @org.junit.jupiter.api.AfterEach
    void reset() { ObserverRuntime.resetForTests(); }

    @Test
    void everyOpenSessionIsReevaluatedAndClosedOnesAreSkipped() throws Exception {
        ObserverRuntime.resetForTests();
        Path dir = Files.createTempDirectory("certguard-reeval");
        Path policy = dir.resolve("policy.yaml");
        writePolicy(policy, 1, "172.30.0.12");
        Map<String, Object> cfg = new HashMap<>();
        cfg.put("certguard.security.mode", "ENFORCE_POLICY");
        cfg.put("certguard.policy.file", policy.toString());
        cfg.put("certguard.policy.reload.seconds", "0");          // reload driven by the test
        cfg.put("certguard.observer.audit.file", dir.resolve("audit.jsonl").toString());
        cfg.put("certguard.observer.health.seconds", "0");
        cfg.put("certguard.observer.heartbeat.seconds", "0");
        cfg.put("certguard.revocation.terminate.connections", "true");
        cfg.put("super.users", "User:broker02.example.test");
        cfg.put("node.id", "11");
        ObserverRuntime rt = ObserverRuntime.getOrCreate(cfg);
        assertEquals(1, rt.policyStore.current().version);

        CertificateMetadata cert = CertificateMetadataExtractor.extract(TestCerts.selfSigned("CN=broker02.example.test,O=Example Corp,C=EU", 3003));
        SSLSession[] keep = new SSLSession[5];              // strong references, like live engines
        SessionRegistry.SessionState[] st = new SessionRegistry.SessionState[5];
        for (int i = 0; i < 5; i++) {
            keep[i] = fakeSession();
            st[i] = rt.sessions.get(keep[i], "172.30.0.12");
            st[i].sourceIp = "172.30.0.12"; st[i].listener = "INTERNAL";
            if (i < 4) { st[i].certificate = cert; st[i].principal = "User:broker02.example.test"; st[i].decisionCode = "ALLOW"; st[i].announced.set(true); }
        }
        st[3].closed.set(true);                             // connection already closed
        // st[4]: handshake observed, principal not resolved yet

        // same policy content re-applied: nothing changes
        rt.reevaluateSessions("unchanged");
        assertEquals(0, rt.lastReevaluation.get("changed"));
        assertEquals(3, rt.lastReevaluation.get("evaluated"));

        // policy v2 removes broker02's address: the three open sessions must all flip and be marked
        writePolicy(policy, 2, "172.30.0.99");
        assertTrue(rt.policyStore.reload());
        rt.reevaluateSessions("policy v2");
        assertEquals(5, rt.lastReevaluation.get("tracked"));
        assertEquals(3, rt.lastReevaluation.get("evaluated"));
        assertEquals(3, rt.lastReevaluation.get("changed"));
        assertEquals(3, rt.lastReevaluation.get("markedForTermination"));
        assertEquals(1, rt.lastReevaluation.get("skippedClosed"));
        assertEquals(1, rt.lastReevaluation.get("skippedIncomplete"));
        for (int i = 0; i < 3; i++) { assertEquals("DENY_UNEXPECTED_IP", st[i].decisionCode); assertTrue(st[i].terminate.get()); }
        assertEquals("ALLOW", st[3].decisionCode);
        assertFalse(st[3].terminate.get());
        assertFalse(st[4].terminate.get());

        // restoring the address flips them back (no new termination marks are removed: a marked connection is cut)
        writePolicy(policy, 3, "172.30.0.12");
        assertTrue(rt.policyStore.reload());
        rt.reevaluateSessions("policy v3");
        assertEquals(3, rt.lastReevaluation.get("changed"));
        assertEquals("ALLOW", st[0].decisionCode);
    }
}
