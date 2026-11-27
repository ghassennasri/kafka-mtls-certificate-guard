package io.confluent.csta.certguard.observability.testkit;

import org.apache.kafka.common.config.ConfigDef;
import org.apache.kafka.common.security.auth.SslEngineFactory;
import org.apache.kafka.common.security.ssl.DefaultSslEngineFactory;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/**
 * A small mTLS world shared by the tests: an application CA trusted by the "CLIENT" listener, a CA nobody trusts, an
 * intermediate that is not a CA, and client certificates for each case (valid, expired, untrusted, broken chain).
 */
public final class Lab {
    public static final String RULES = "RULE:^CN=([^,]+).*$/$1/,DEFAULT";
    public final Path dir;
    public final TestPki.Issued appCa, rogueCa, notACa;
    public final TestPki.Issued broker, finance, financeRotated, expired, untrusted, brokenChain, other;
    public final Path serverKeystore, serverTruststore, clientTruststore;

    public Lab() throws Exception {
        dir = Files.createTempDirectory("observability-lab");
        appCa = TestPki.ca("CN=Example Application CA,O=Example Corp,C=EU");
        rogueCa = TestPki.ca("CN=Rogue CA,O=Nobody,C=EU");
        notACa = TestPki.intermediate("CN=Not A CA,O=Example Corp,C=EU", appCa, false);
        broker = TestPki.leaf("broker01.example.test", appCa);
        finance = TestPki.leaf("finance-app", appCa);
        financeRotated = TestPki.leaf("finance-app", appCa);
        other = TestPki.leaf("hr-app", appCa);
        Instant now = Instant.now();
        expired = TestPki.leaf("payment-app", appCa, now.minus(Duration.ofDays(30)), now.minus(Duration.ofDays(1)));
        untrusted = TestPki.leaf("finance-app", rogueCa);
        brokenChain = TestPki.leaf("orders-app", notACa);
        serverKeystore = TestPki.keystore(dir, "broker01", broker.keys, broker.cert);
        serverTruststore = TestPki.truststore(dir, "truststore-app-ca", appCa.cert);
        clientTruststore = TestPki.truststore(dir, "client-truststore", appCa.cert);
    }

    /** Typed SSL settings as Kafka passes them to an SSL engine factory (parsed by Kafka's own ConfigDef). */
    public Map<String, Object> serverConfigs(String protocol) {
        Properties p = new Properties();
        p.put("ssl.keystore.location", serverKeystore.toString());
        p.put("ssl.keystore.password", TestPki.PASSWORD);
        p.put("ssl.key.password", TestPki.PASSWORD);
        p.put("ssl.keystore.type", "PKCS12");
        p.put("ssl.truststore.location", serverTruststore.toString());
        p.put("ssl.truststore.password", TestPki.PASSWORD);
        p.put("ssl.truststore.type", "PKCS12");
        p.put("ssl.protocol", protocol);
        p.put("ssl.enabled.protocols", protocol);
        Map<String, Object> m = new HashMap<>(new ConfigDef().withClientSslSupport().parse(p));
        m.put("ssl.client.auth", "required");
        m.put("ssl.principal.mapping.rules", RULES);
        m.put("node.id", "11");
        m.put("process.roles", "broker");
        m.put("certguard.observability.node.fqdn", "broker01.example.test");
        m.put("listener.name.client.certguard.observability.listener.name", "CLIENT");
        return m;
    }

    /** A client engine presenting the given identity (key and chain), created by Kafka's DefaultSslEngineFactory. */
    public SSLEngine clientEngine(String protocol, KeyPair keys, X509Certificate... chain) throws Exception {
        return clientFactory(protocol, keys, chain).createClientSslEngine("broker01.example.test", 9093, "");
    }

    public SslEngineFactory clientFactory(String protocol, KeyPair keys, X509Certificate... chain) throws Exception {
        Path ks = TestPki.keystore(dir, "client-" + System.nanoTime(), keys, chain);
        Properties p = new Properties();
        p.put("ssl.keystore.location", ks.toString());
        p.put("ssl.keystore.password", TestPki.PASSWORD);
        p.put("ssl.key.password", TestPki.PASSWORD);
        p.put("ssl.keystore.type", "PKCS12");
        p.put("ssl.truststore.location", clientTruststore.toString());
        p.put("ssl.truststore.password", TestPki.PASSWORD);
        p.put("ssl.truststore.type", "PKCS12");
        p.put("ssl.protocol", protocol);
        p.put("ssl.enabled.protocols", protocol);
        DefaultSslEngineFactory f = new DefaultSslEngineFactory();
        f.configure(new HashMap<>(new ConfigDef().withClientSslSupport().parse(p)));
        return f;
    }

    /** A client that presents {@code shown}'s certificate but signs with another key: trust validation passes, the handshake does not. */
    public SSLEngine impostorEngine(String protocol, TestPki.Issued shown, KeyPair signingKey) throws Exception {
        return presentingEngine(protocol, signingKey.getPrivate(), shown.cert);
    }

    /**
     * A client that always presents the given chain. A standard Java key manager only sends a certificate whose issuer the
     * server lists as acceptable; an attacker's client sends whatever it has. This one behaves like the attacker.
     */
    public SSLEngine presentingEngine(String protocol, PrivateKey key, X509Certificate... chain) throws Exception {
        X509ExtendedKeyManager km = new X509ExtendedKeyManager() {
            @Override public String[] getClientAliases(String keyType, Principal[] issuers) { return new String[]{"me"}; }
            @Override public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) { return "me"; }
            @Override public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) { return "me"; }
            @Override public String[] getServerAliases(String keyType, Principal[] issuers) { return null; }
            @Override public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) { return null; }
            @Override public X509Certificate[] getCertificateChain(String alias) { return chain; }
            @Override public PrivateKey getPrivateKey(String alias) { return key; }
        };
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(TestPki.load(clientTruststore));
        SSLContext ctx = SSLContext.getInstance(protocol);
        ctx.init(new javax.net.ssl.KeyManager[]{km}, tmf.getTrustManagers(), null);
        SSLEngine e = ctx.createSSLEngine("broker01.example.test", 9093);
        e.setUseClientMode(true);
        e.setEnabledProtocols(new String[]{protocol});
        return e;
    }

    public static List<String> protocols() { return List.of("TLSv1.2", "TLSv1.3"); }
}
