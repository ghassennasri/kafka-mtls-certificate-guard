package io.confluent.csta.certguard.ssl;

import io.confluent.csta.certguard.common.runtime.ObserverRuntime;
import org.apache.kafka.common.KafkaException;
import org.apache.kafka.common.config.SslConfigs;
import org.apache.kafka.common.config.types.Password;
import org.apache.kafka.common.security.auth.SslEngineFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Drop-in replacement for Kafka's DefaultSslEngineFactory (public API: {@code ssl.engine.factory.class}, KIP-519)
 * that keeps the standard JSSE validation untouched but wraps the trust managers and the server SSLEngine so that:
 * <ul>
 *   <li>certificates presented during <em>failed</em> handshakes are observed with the rejection reason and the
 *       actual peer address (observation point B);</li>
 *   <li>handshake completion, TLS session resumption and connection close become observable (connection lifecycle);</li>
 *   <li>optionally, a revoked certificate (local CRL snapshot) is rejected at the TLS layer and an established
 *       connection whose certificate becomes revoked is terminated on its next I/O.</li>
 * </ul>
 * Supported stores: file-based JKS/PKCS12 keystores and truststores (PEM values in the broker configuration are not supported).
 */
public class CertGuardSslEngineFactory implements SslEngineFactory {
    private static final Logger log = LoggerFactory.getLogger(CertGuardSslEngineFactory.class);

    private Map<String, ?> configs;
    private SSLContext sslContext;
    private String[] cipherSuites;
    private String[] enabledProtocols;
    private String clientAuth;
    private KeyStore keystore;
    private KeyStore truststore;
    private long keystoreMtime;
    private long truststoreMtime;
    private ObserverRuntime rt;
    private String listenerName;  // from listener.name.<l>.certguard.listener.name (prefix stripped by Kafka)

    @Override
    public void configure(Map<String, ?> configs) {
        this.configs = configs;
        Object modeV = configs.get("certguard.security.mode"); String mode = modeV == null ? "OFF" : modeV.toString();
        this.rt = "OFF".equalsIgnoreCase(mode) ? null : ObserverRuntime.getOrCreate(configs);
        this.listenerName = detectListener(configs);
        try {
            List<String> cs = list(configs.get(SslConfigs.SSL_CIPHER_SUITES_CONFIG));
            cipherSuites = cs.isEmpty() ? null : cs.toArray(new String[0]);
            List<String> ep = list(configs.get(SslConfigs.SSL_ENABLED_PROTOCOLS_CONFIG));
            enabledProtocols = ep.isEmpty() ? null : ep.toArray(new String[0]);
            clientAuth = str(configs, "ssl.client.auth", "none").toLowerCase(Locale.ROOT);

            keystore = loadStore(str(configs, SslConfigs.SSL_KEYSTORE_TYPE_CONFIG, "PKCS12"), str(configs, SslConfigs.SSL_KEYSTORE_LOCATION_CONFIG, null), pw(configs, SslConfigs.SSL_KEYSTORE_PASSWORD_CONFIG));
            truststore = loadStore(str(configs, SslConfigs.SSL_TRUSTSTORE_TYPE_CONFIG, "PKCS12"), str(configs, SslConfigs.SSL_TRUSTSTORE_LOCATION_CONFIG, null), pw(configs, SslConfigs.SSL_TRUSTSTORE_PASSWORD_CONFIG));
            keystoreMtime = mtime(str(configs, SslConfigs.SSL_KEYSTORE_LOCATION_CONFIG, null));
            truststoreMtime = mtime(str(configs, SslConfigs.SSL_TRUSTSTORE_LOCATION_CONFIG, null));

            String protocol = str(configs, SslConfigs.SSL_PROTOCOL_CONFIG, "TLSv1.3");
            String provider = str(configs, SslConfigs.SSL_PROVIDER_CONFIG, null);
            SSLContext ctx = provider == null ? SSLContext.getInstance(protocol) : SSLContext.getInstance(protocol, provider);

            KeyManager[] kms = null;
            if (keystore != null) {
                KeyManagerFactory kmf = KeyManagerFactory.getInstance(str(configs, SslConfigs.SSL_KEYMANAGER_ALGORITHM_CONFIG, KeyManagerFactory.getDefaultAlgorithm()));
                char[] keyPw = pw(configs, SslConfigs.SSL_KEY_PASSWORD_CONFIG);
                kmf.init(keystore, keyPw != null ? keyPw : pw(configs, SslConfigs.SSL_KEYSTORE_PASSWORD_CONFIG));
                kms = kmf.getKeyManagers();
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(str(configs, SslConfigs.SSL_TRUSTMANAGER_ALGORITHM_CONFIG, TrustManagerFactory.getDefaultAlgorithm()));
            tmf.init(truststore);
            TrustManager[] tms = tmf.getTrustManagers();
            if (rt != null) {
                for (int i = 0; i < tms.length; i++)
                    if (tms[i] instanceof X509ExtendedTrustManager) tms[i] = new ObservingTrustManager((X509ExtendedTrustManager) tms[i], rt, listenerName);
            }
            String sr = str(configs, SslConfigs.SSL_SECURE_RANDOM_IMPLEMENTATION_CONFIG, null);
            ctx.init(kms, tms, sr == null ? null : SecureRandom.getInstance(sr));
            if (rt != null && rt.config.disableServerSessionCache) {
                // Reduces server-side stateful resumption (TLS 1.2 cache). Stateless TLS 1.3 tickets are governed by the
                // JVM property jdk.tls.server.enableSessionTicketExtension, not by this cache.
                ctx.getServerSessionContext().setSessionCacheSize(1);
                ctx.getServerSessionContext().setSessionTimeout(1);
            }
            this.sslContext = ctx;
            log.info("CertGuardSslEngineFactory configured (observer {}, listener={}, keystore={}, truststore={}, clientAuth={})",
                    rt == null ? "OFF" : rt.mode(), listenerName, str(configs, SslConfigs.SSL_KEYSTORE_LOCATION_CONFIG, null), str(configs, SslConfigs.SSL_TRUSTSTORE_LOCATION_CONFIG, null), clientAuth);
        } catch (GeneralSecurityException | IOException e) {
            throw new KafkaException("CertGuardSslEngineFactory configuration failed", e);
        }
    }

    @Override
    public SSLEngine createClientSslEngine(String peerHost, int peerPort, String endpointIdentification) {
        SSLEngine e = sslContext.createSSLEngine(peerHost, peerPort);
        apply(e);
        e.setUseClientMode(true);
        SSLParameters p = e.getSSLParameters();
        p.setEndpointIdentificationAlgorithm(endpointIdentification);
        e.setSSLParameters(p);
        return e;
    }

    @Override
    public SSLEngine createServerSslEngine(String peerHost, int peerPort) {
        SSLEngine e = sslContext.createSSLEngine(peerHost, peerPort);
        apply(e);
        e.setUseClientMode(false);
        if ("required".equals(clientAuth)) e.setNeedClientAuth(true);
        else if ("requested".equals(clientAuth)) e.setWantClientAuth(true);
        return rt == null ? e : new ObservingSslEngine(e, rt, peerHost, peerPort, listenerName);
    }

    private void apply(SSLEngine e) {
        if (cipherSuites != null) e.setEnabledCipherSuites(cipherSuites);
        if (enabledProtocols != null) e.setEnabledProtocols(enabledProtocols);
    }

    @Override
    public boolean shouldBeRebuilt(Map<String, Object> nextConfigs) {
        for (String k : reconfigurableConfigs()) if (!Objects.equals(configs.get(k), nextConfigs.get(k))) return true;
        return mtime(str(nextConfigs, SslConfigs.SSL_KEYSTORE_LOCATION_CONFIG, null)) != keystoreMtime
                || mtime(str(nextConfigs, SslConfigs.SSL_TRUSTSTORE_LOCATION_CONFIG, null)) != truststoreMtime;
    }

    @Override
    public Set<String> reconfigurableConfigs() { return SslConfigs.RECONFIGURABLE_CONFIGS; }

    @Override
    public KeyStore keystore() { return keystore; }

    @Override
    public KeyStore truststore() { return truststore; }

    @Override
    public void close() { /* shared runtime stays alive */ }

    /**
     * Identifies the listener this factory serves. Kafka's channelBuilderConfigs keeps the custom per-listener hint
     * {@code listener.name.<l>.certguard.listener.name} for EVERY listener (unknown keys are not stripped), but it consumes
     * the current listener's own {@code listener.name.<l>.ssl.truststore.location} into the effective
     * {@code ssl.truststore.location}. The current listener is therefore the hinted listener whose prefixed truststore
     * key is absent; for the node's client-side factories (e.g. the broker -> controller connection) the effective
     * truststore is matched against the remaining prefixed values instead.
     */
    static String detectListener(Map<String, ?> configs) {
        Object direct = configs.get("certguard.listener.name");
        if (direct != null) return direct.toString();
        java.util.regex.Pattern p = java.util.regex.Pattern.compile("^listener\\.name\\.([a-z0-9_-]+)\\.certguard\\.listener\\.name$");
        java.util.Map<String, String> hints = new java.util.LinkedHashMap<>();
        for (Map.Entry<String, ?> e : configs.entrySet()) {
            java.util.regex.Matcher m = p.matcher(e.getKey());
            if (m.matches() && e.getValue() != null) hints.put(m.group(1), e.getValue().toString());
        }
        if (hints.isEmpty()) return null;
        java.util.List<String> missing = new java.util.ArrayList<>();
        for (String l : hints.keySet()) if (configs.get("listener.name." + l + ".ssl.truststore.location") == null && configs.get("listener.name." + l + ".ssl.keystore.location") == null) missing.add(l);
        if (missing.size() == 1) return hints.get(missing.get(0));
        String ts = str(configs, SslConfigs.SSL_TRUSTSTORE_LOCATION_CONFIG, "");
        for (String l : hints.keySet()) if (ts.equals(str(configs, "listener.name." + l + ".ssl.truststore.location", null))) return hints.get(l);
        return hints.size() == 1 ? hints.values().iterator().next() : null;
    }

    // ---- helpers ----
    private static KeyStore loadStore(String type, String location, char[] password) throws GeneralSecurityException, IOException {
        if (location == null || location.isBlank()) return null;
        KeyStore ks = KeyStore.getInstance(type);
        try (InputStream in = Files.newInputStream(Path.of(location))) { ks.load(in, password); }
        return ks;
    }

    private static long mtime(String location) {
        if (location == null) return -1;
        try { return Files.getLastModifiedTime(Path.of(location)).toMillis(); } catch (IOException e) { return -1; }
    }

    private static String str(Map<String, ?> c, String k, String d) { Object v = c.get(k); return v == null ? d : v.toString(); }

    private static char[] pw(Map<String, ?> c, String k) {
        Object v = c.get(k);
        if (v == null) return null;
        if (v instanceof Password) return ((Password) v).value().toCharArray();
        return v.toString().toCharArray();
    }

    @SuppressWarnings("unchecked")
    private static List<String> list(Object v) {
        if (v == null) return Collections.emptyList();
        if (v instanceof List) return (List<String>) v;
        return List.of(v.toString().split("\\s*,\\s*"));
    }
}
