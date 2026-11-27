package io.confluent.csta.certguard.observability.ssl;

import io.confluent.csta.certguard.observability.common.ObservationRuntime;
import org.apache.kafka.common.security.ssl.SslPrincipalMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.ManagerFactoryParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.TrustManagerFactorySpi;
import javax.net.ssl.X509ExtendedTrustManager;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;

/**
 * A TrustManagerFactory that builds the native one and decorates its trust managers with {@link ObservingTrustManager}.
 *
 * <p>Kafka's {@code DefaultSslEngineFactory} obtains its trust managers with
 * {@code TrustManagerFactory.getInstance(ssl.trustmanager.algorithm)}. The observing SSL engine factory passes it the
 * algorithm {@code CertGuardObserving-<native algorithm>} (for example {@code CertGuardObserving-PKIX}), which this
 * JCA provider resolves to: create the native factory for {@code <native algorithm>}, initialise it with the same
 * truststore, wrap what it returns. Truststore loading, PKIX validation, TLS protocol handling and SSLEngine creation
 * remain Kafka's and the JDK's. Only public APIs are used (the Kafka hook {@code getTrustManagers} takes a
 * package-private type and is not used).
 *
 * <p>The provider only answers to algorithm names with that prefix and is added at the lowest priority: no other
 * lookup in the JVM is affected.
 */
public final class ObservingTrustManagerFactory extends TrustManagerFactorySpi {
    private static final Logger log = LoggerFactory.getLogger(ObservingTrustManagerFactory.class);
    public static final String PREFIX = "CertGuardObserving-";
    static final String PROVIDER = "CertGuardObservability";

    /** Context of the SSL engine factory being configured, read when Kafka builds its trust managers on the same thread. */
    static final ThreadLocal<Context> CONTEXT = new ThreadLocal<>();

    static final class Context {
        final ObservationRuntime rt;
        final String listener;
        final boolean principalEventExpected;
        final SslPrincipalMapper mapper;

        Context(ObservationRuntime rt, String listener, boolean principalEventExpected, SslPrincipalMapper mapper) {
            this.rt = rt; this.listener = listener; this.principalEventExpected = principalEventExpected; this.mapper = mapper;
        }
    }

    private final String nativeAlgorithm;
    private final Context context = CONTEXT.get();
    private TrustManagerFactory nativeFactory;

    ObservingTrustManagerFactory(String nativeAlgorithm) { this.nativeAlgorithm = nativeAlgorithm; }

    static synchronized void install() {
        if (Security.getProvider(PROVIDER) == null) Security.addProvider(new ObservingProvider());
    }

    @Override
    protected void engineInit(KeyStore ks) throws KeyStoreException {
        try {
            nativeFactory = TrustManagerFactory.getInstance(nativeAlgorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new KeyStoreException("native trust manager algorithm " + nativeAlgorithm + " not available", e);
        }
        nativeFactory.init(ks);
    }

    @Override
    protected void engineInit(ManagerFactoryParameters spec) throws InvalidAlgorithmParameterException {
        try {
            nativeFactory = TrustManagerFactory.getInstance(nativeAlgorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new InvalidAlgorithmParameterException("native trust manager algorithm " + nativeAlgorithm + " not available", e);
        }
        nativeFactory.init(spec);
    }

    @Override
    protected TrustManager[] engineGetTrustManagers() {
        TrustManager[] tms = nativeFactory.getTrustManagers();
        if (context == null) return tms;                 // not created by the observing SSL engine factory: native as is
        TrustManager[] out = tms.clone();
        for (int i = 0; i < out.length; i++) {
            if (out[i] instanceof X509ExtendedTrustManager)
                out[i] = new ObservingTrustManager((X509ExtendedTrustManager) out[i], context.rt, context.listener, context.principalEventExpected, context.mapper);
            else
                log.warn("trust manager {} is not an X509ExtendedTrustManager: left as is, not observed", out[i].getClass().getName());
        }
        return out;
    }

    /** Resolves "CertGuardObserving-<algorithm>" to {@link ObservingTrustManagerFactory}; nothing else. */
    static final class ObservingProvider extends Provider {
        ObservingProvider() {
            super(PROVIDER, "1.0", "Observation-only decorator of the configured TrustManagerFactory (certificate observability example)");
        }

        @Override
        public synchronized Service getService(String type, String algorithm) {
            if ("TrustManagerFactory".equals(type) && algorithm != null && algorithm.length() > PREFIX.length()
                    && algorithm.regionMatches(true, 0, PREFIX, 0, PREFIX.length()))
                return new Service(this, type, algorithm, ObservingTrustManagerFactory.class.getName(), null, null) {
                    @Override
                    public Object newInstance(Object param) {
                        return new ObservingTrustManagerFactory(getAlgorithm().substring(PREFIX.length()));
                    }
                };
            return super.getService(type, algorithm);
        }
    }
}
