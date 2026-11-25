package io.confluent.csta.certguard.ssl;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Pins the listener-detection rule derived from the configs Kafka hands to a per-listener SslEngineFactory. */
class CertGuardSslEngineFactoryTest {

    /** Shape observed in cp-server 8.4.1 for the CLIENT listener factory: every listener's hint is present, but the
     *  current listener's own prefixed truststore key has been consumed into the effective ssl.truststore.location. */
    private static Map<String, Object> clientListenerConfigs() {
        Map<String, Object> c = new HashMap<>();
        c.put("ssl.truststore.location", "/etc/kafka/secrets/truststore-app-ca.p12");
        c.put("listener.name.client.certguard.listener.name", "CLIENT");
        c.put("listener.name.internal.certguard.listener.name", "INTERNAL");
        c.put("listener.name.admin.certguard.listener.name", "ADMIN");
        c.put("listener.name.controller.certguard.listener.name", "CONTROLLER");
        c.put("listener.name.internal.ssl.truststore.location", "/etc/kafka/secrets/truststore-infra-ca.p12");
        c.put("listener.name.admin.ssl.truststore.location", "/etc/kafka/secrets/truststore-admin-ca.p12");
        c.put("listener.name.controller.ssl.truststore.location", "/etc/kafka/secrets/truststore-infra-ca.p12");
        return c;
    }

    @Test void currentListenerIsTheOneWhosePrefixedKeyWasConsumed() {
        assertEquals("CLIENT", CertGuardSslEngineFactory.detectListener(clientListenerConfigs()));
    }

    @Test void directHintWins() {
        Map<String, Object> c = clientListenerConfigs();
        c.put("certguard.listener.name", "ADMIN");
        assertEquals("ADMIN", CertGuardSslEngineFactory.detectListener(c));
    }

    @Test void controllerOnlyNodeHasASingleHint() {
        Map<String, Object> c = new HashMap<>();
        c.put("ssl.truststore.location", "/etc/kafka/secrets/truststore-infra-ca.p12");
        c.put("listener.name.controller.certguard.listener.name", "CONTROLLER");
        assertEquals("CONTROLLER", CertGuardSslEngineFactory.detectListener(c));
    }

    @Test void clientSideFactoryFallsBackToTruststoreMatch() {
        // node-to-controller client factory: the controller listener's prefixed key is also present (not consumed)
        Map<String, Object> c = clientListenerConfigs();
        c.put("listener.name.client.ssl.truststore.location", "/etc/kafka/secrets/truststore-app-ca.p12");
        c.put("ssl.truststore.location", "/etc/kafka/secrets/truststore-admin-ca.p12");
        assertEquals("ADMIN", CertGuardSslEngineFactory.detectListener(c));
    }

    @Test void noHintsMeansUnknown() {
        Map<String, Object> c = new HashMap<>();
        c.put("ssl.truststore.location", "/x.p12");
        assertNull(CertGuardSslEngineFactory.detectListener(c));
    }
}
