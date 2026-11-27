package io.confluent.csta.certguard.observability.ssl;

import io.confluent.csta.certguard.observability.common.ObservationRuntime;
import org.apache.kafka.common.security.ssl.SslPrincipalMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.TrustManagerFactory;
import java.util.HashMap;
import java.util.Map;

/** Setup of the observing SSL engine factory: which listener, which principal mapping, which trust manager algorithm. */
public final class ObservingSslEngineFactorySupport {
    private static final Logger log = LoggerFactory.getLogger(ObservingSslEngineFactorySupport.class);
    public static final String TMF_ALGORITHM = "ssl.trustmanager.algorithm";
    static final String OBSERVING_PRINCIPAL_BUILDER = "io.confluent.csta.certguard.observability.CertificateObservabilityPrincipalBuilder";

    private ObservingSslEngineFactorySupport() {}

    /** Everything one factory instance needs; null when observation is unavailable (the factory is then purely native). */
    public static Setup prepare(Map<String, ?> configs) {
        try {
            ObservationRuntime rt = ObservationRuntime.get(configs);
            if (rt == null) return null;
            rt.sslEngineFactoryConfigured = true;
            Object pb = configs.get("principal.builder.class");
            String pbName = pb instanceof Class ? ((Class<?>) pb).getName() : pb == null ? null : pb.toString().trim();
            boolean principalEventExpected = OBSERVING_PRINCIPAL_BUILDER.equals(pbName) || rt.principalBuilderConfigured;
            Object rules = configs.get("ssl.principal.mapping.rules");
            SslPrincipalMapper mapper = SslPrincipalMapper.fromRules(rules == null ? "DEFAULT" : rules.toString());
            return new Setup(rt, ListenerHint.detect(configs), principalEventExpected, mapper, withObservingAlgorithm(configs));
        } catch (Throwable t) {
            log.error("certificate observation unavailable for this listener ({}); native SSL engine factory behaviour", t.toString());
            return null;
        }
    }

    /** Copy of the configuration whose trust manager algorithm resolves to the observing decorator of the native one. */
    public static Map<String, Object> withObservingAlgorithm(Map<String, ?> configs) {
        Map<String, Object> c = new HashMap<>(configs);
        Object alg = configs.get(TMF_ALGORITHM);
        String a = alg == null || alg.toString().isBlank() ? TrustManagerFactory.getDefaultAlgorithm() : alg.toString();
        if (!a.startsWith(ObservingTrustManagerFactory.PREFIX)) c.put(TMF_ALGORITHM, ObservingTrustManagerFactory.PREFIX + a);
        return c;
    }

    public static final class Setup {
        private final ObservationRuntime rt;
        private final String listener;
        private final boolean principalEventExpected;
        private final SslPrincipalMapper mapper;
        private final Map<String, Object> observingConfigs;

        Setup(ObservationRuntime rt, String listener, boolean principalEventExpected, SslPrincipalMapper mapper, Map<String, Object> observingConfigs) {
            this.rt = rt; this.listener = listener; this.principalEventExpected = principalEventExpected; this.mapper = mapper; this.observingConfigs = observingConfigs;
        }

        public ObservationRuntime runtime() { return rt; }
        public String listener() { return listener; }
        public boolean principalEventExpected() { return principalEventExpected; }
        public Map<String, Object> observingConfigs() { return observingConfigs; }

        /** Registers the provider and publishes this factory's context to the trust manager factory, for the current thread. */
        public void activate() {
            ObservingTrustManagerFactory.install();
            ObservingTrustManagerFactory.CONTEXT.set(new ObservingTrustManagerFactory.Context(rt, listener, principalEventExpected, mapper));
        }

        public void deactivate() { ObservingTrustManagerFactory.CONTEXT.remove(); }
    }
}
