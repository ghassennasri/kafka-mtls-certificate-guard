package io.confluent.csta.certguard.observability.ssl;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class ListenerHintTest {
    static Map<String, Object> hinted() {
        Map<String, Object> m = new HashMap<>();
        m.put("listener.name.client.certguard.observability.listener.name", "CLIENT");
        m.put("listener.name.internal.certguard.observability.listener.name", "INTERNAL");
        m.put("listener.name.admin.certguard.observability.listener.name", "ADMIN");
        return m;
    }

    @Test
    void currentListenerIsTheOneWhosePrefixedStoreSettingKafkaConsumed() {
        Map<String, Object> m = hinted();                         // as Kafka builds the CLIENT listener's settings
        m.put("ssl.truststore.location", "/s/truststore-app-ca.p12");
        m.put("listener.name.internal.ssl.truststore.location", "/s/truststore-infra-ca.p12");
        m.put("listener.name.admin.ssl.truststore.location", "/s/truststore-admin-ca.p12");
        assertEquals("CLIENT", ListenerHint.detect(m));
    }

    @Test
    void outgoingConnectionFactoryIsMatchedByItsTruststore() {
        Map<String, Object> m = hinted();                         // no prefixed setting consumed: match the effective truststore
        m.put("ssl.truststore.location", "/s/truststore-infra-ca.p12");
        m.put("listener.name.client.ssl.truststore.location", "/s/truststore-app-ca.p12");
        m.put("listener.name.internal.ssl.truststore.location", "/s/truststore-infra-ca.p12");
        m.put("listener.name.admin.ssl.truststore.location", "/s/truststore-admin-ca.p12");
        assertEquals("INTERNAL", ListenerHint.detect(m));
    }

    @Test
    void ambiguousSettingsGiveNoListenerRatherThanAGuess() {
        Map<String, Object> m = hinted();
        m.put("ssl.truststore.location", "/s/shared.p12");
        m.put("listener.name.client.ssl.truststore.location", "/s/shared.p12");
        m.put("listener.name.internal.ssl.truststore.location", "/s/shared.p12");
        m.put("listener.name.admin.ssl.truststore.location", "/s/admin.p12");
        assertNull(ListenerHint.detect(m));
    }

    @Test
    void directOrSingleHint() {
        assertEquals("X", ListenerHint.detect(Map.of("certguard.observability.listener.name", "X")));
        assertEquals("ONLY", ListenerHint.detect(Map.of("listener.name.only.certguard.observability.listener.name", "ONLY")));
        assertNull(ListenerHint.detect(Map.of()));
    }
}
