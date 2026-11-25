package io.confluent.csta.certguard.common.runtime;

import io.confluent.csta.certguard.common.cert.CertificateMetadata;
import io.confluent.csta.certguard.common.cert.CertificateMetadataExtractor;
import io.confluent.csta.certguard.common.policy.PolicyStore;
import io.confluent.csta.certguard.common.policy.TestCerts;
import org.junit.jupiter.api.AfterEach;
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
 * The policy file may override certguard.security.mode at runtime (no broker restart). Switching to ENFORCE_POLICY must
 * also terminate established connections whose decision was already DENY while observing.
 */
class PolicyModeOverrideTest {

    @AfterEach
    void reset() { ObserverRuntime.resetForTests(); }

    private static SSLSession fakeSession() {
        return (SSLSession) Proxy.newProxyInstance(SSLSession.class.getClassLoader(), new Class<?>[]{SSLSession.class}, (proxy, m, args) -> {
            switch (m.getName()) {
                case "hashCode": return System.identityHashCode(proxy);
                case "equals": return proxy == args[0];
                default: return null;
            }
        });
    }

    private static void write(Path f, int version, String modeLine) throws Exception {
        Files.writeString(f, "version: " + version + "\n" + (modeLine == null ? "" : modeLine + "\n")
                + "privileged-identities:\n  broker01.example.test:\n    allowed-ips: [172.28.0.11]\n    allowed-listeners: [INTERNAL]\n"
                + "# " + "x".repeat(version) + "\n");
    }

    @Test
    void policyFileSwitchesModeAndEnforcesOnEstablishedConnections() throws Exception {
        ObserverRuntime.resetForTests();
        Path dir = Files.createTempDirectory("certguard-mode");
        Path policy = dir.resolve("policy.yaml");
        write(policy, 1, null);
        Map<String, Object> cfg = new HashMap<>();
        cfg.put("certguard.security.mode", "OBSERVE_ONLY");               // static broker config
        cfg.put("certguard.policy.file", policy.toString());
        cfg.put("certguard.policy.reload.seconds", "0");
        cfg.put("certguard.observer.audit.file", dir.resolve("audit.jsonl").toString());
        cfg.put("certguard.observer.health.seconds", "0");
        cfg.put("certguard.observer.heartbeat.seconds", "0");
        cfg.put("certguard.revocation.terminate.connections", "true");
        cfg.put("super.users", "User:broker01.example.test");
        ObserverRuntime rt = ObserverRuntime.getOrCreate(cfg);
        assertFalse(rt.enforcing());
        assertEquals(ExtensionConfig.Mode.OBSERVE_ONLY, rt.mode());

        // a stolen broker certificate is connected from a foreign host: denied, but only observed
        CertificateMetadata cert = CertificateMetadataExtractor.extract(TestCerts.selfSigned("CN=broker01.example.test,O=Example Corp,C=EU", 3001));
        SSLSession s = fakeSession();
        SessionRegistry.SessionState st = rt.sessions.get(s, "172.28.0.199");
        st.certificate = cert; st.principal = "User:broker01.example.test"; st.sourceIp = "172.28.0.199"; st.listener = "INTERNAL";
        rt.reevaluateSessions("initial");
        assertEquals("DENY_UNEXPECTED_IP", st.decisionCode);
        assertFalse(st.terminate.get(), "observe mode must not cut the connection");

        // the platform team switches to enforcement in the policy file: same decision, now enforced on the open connection
        write(policy, 2, "mode: ENFORCE_POLICY");
        assertTrue(rt.policyStore.reload());
        assertTrue(rt.enforcing());
        rt.reevaluateSessions("policy v2");
        assertEquals(0, rt.lastReevaluation.get("changed"));
        assertEquals(1, rt.lastReevaluation.get("markedForTermination"));
        assertTrue(st.terminate.get());

        // an invalid mode is rejected and the previous policy (ENFORCE_POLICY) stays in force
        write(policy, 3, "mode: ENFORCE_SOMETIMES");
        assertFalse(rt.policyStore.reload());
        assertEquals(PolicyStore.Status.INVALID, rt.policyStore.status());
        assertTrue(rt.enforcing());

        // removing the key falls back to the static broker config
        write(policy, 4, null);
        assertTrue(rt.policyStore.reload());
        assertEquals(ExtensionConfig.Mode.OBSERVE_ONLY, rt.mode());
    }
}
