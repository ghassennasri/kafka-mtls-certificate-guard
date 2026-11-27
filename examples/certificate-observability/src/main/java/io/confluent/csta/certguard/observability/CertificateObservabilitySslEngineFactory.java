package io.confluent.csta.certguard.observability;

import io.confluent.csta.certguard.observability.common.ObservationRuntime;
import io.confluent.csta.certguard.observability.ssl.ObservingSslEngineFactorySupport;
import org.apache.kafka.common.security.ssl.DefaultSslEngineFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;

/**
 * Observation-only SSL engine factory ({@code ssl.engine.factory.class}): Kafka's own {@link DefaultSslEngineFactory},
 * unchanged, except that its trust managers are decorated to report the client certificates they validate, including
 * the ones they reject, with the native rejection reason.
 *
 * <p>How it plugs in (see {@link #configure}): the factory asks Kafka's {@code DefaultSslEngineFactory} to obtain its
 * trust managers through the algorithm {@code CertGuardObserving-<ssl.trustmanager.algorithm>}, which resolves to the
 * native trust manager factory plus an observing decorator ({@code ObservingTrustManagerFactory}). Everything else is
 * inherited: keystore and truststore loading, SSLContext, cipher suites and protocols, SSLEngine creation (client and
 * server), {@code ssl.client.auth}, dynamic reconfiguration and store reload. The SSLEngine is not wrapped, sessions
 * are not modified, and established connections are never touched.
 *
 * <p>Same approach as Kafka's {@code CommonNameLoggingSslEngineFactory} (KAFKA-15273), which wraps the trust manager
 * factory to log the CN of expired client certificates, but using public APIs only.
 *
 * <p>What this class can not do, by construction: reject or accept a certificate (the native trust manager decides and
 * its exception is rethrown unchanged), check CRLs or OCSP, apply allowlists, relax validation, or close connections.
 * If the observation pipeline cannot start, the factory configures itself exactly like {@code DefaultSslEngineFactory}.
 *
 * <p><b>Reference example.</b> This class illustrates how a Kafka extension point can be used for certificate
 * observability. It is not production-ready, not an officially supported Confluent feature, and not a recommendation
 * to deploy custom security extensions in production. Although it does not intentionally change any authentication
 * decision, it runs inside the broker JVM and needs security, performance, compatibility and operational validation
 * before any use.
 */
public class CertificateObservabilitySslEngineFactory extends DefaultSslEngineFactory {
    private static final Logger log = LoggerFactory.getLogger(CertificateObservabilitySslEngineFactory.class);

    private boolean observing;

    /**
     * Configures Kafka's native factory, with the trust manager algorithm pointed at the observing decorator.
     * If anything in the observation setup fails, falls back to the native configuration; if the native configuration
     * itself is invalid, Kafka's own exception is thrown, as without this extension.
     */
    @Override
    public void configure(Map<String, ?> configs) {
        ObservingSslEngineFactorySupport.Setup setup = ObservingSslEngineFactorySupport.prepare(configs);
        if (setup == null) {                       // observation unavailable: plain DefaultSslEngineFactory
            super.configure(configs);
            return;
        }
        try {
            setup.activate();
            super.configure(setup.observingConfigs());
            observing = true;
            log.info("certificate observation active on listener {} (trust manager algorithm {}, principal events expected: {})",
                    setup.listener(), setup.observingConfigs().get(ObservingSslEngineFactorySupport.TMF_ALGORITHM), setup.principalEventExpected());
        } catch (RuntimeException observingFailed) {
            setup.deactivate();
            super.configure(configs);              // throws Kafka's own exception if the native configuration is invalid
            observing = false;
            ObservationRuntime rt = setup.runtime();
            rt.observationError("ssl engine factory", observingFailed);
            log.error("certificate observation not installed on listener {}; the listener runs with the native trust managers: {}",
                    setup.listener(), observingFailed.toString());
        } finally {
            setup.deactivate();
        }
    }

    /** Kafka compares the next configuration with the stored one: translate it the same way, so rebuilds happen exactly when they would natively. */
    @Override
    public boolean shouldBeRebuilt(Map<String, Object> nextConfigs) {
        return super.shouldBeRebuilt(observing ? ObservingSslEngineFactorySupport.withObservingAlgorithm(nextConfigs) : nextConfigs);
    }
}
