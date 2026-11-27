package io.confluent.csta.certguard.observability;

import io.confluent.csta.certguard.observability.common.ObservabilityConfig;
import io.confluent.csta.certguard.observability.common.ObservationRuntime;
import io.confluent.csta.certguard.observability.testkit.CapturingSink;
import io.confluent.csta.certguard.observability.testkit.Handshake;
import io.confluent.csta.certguard.observability.testkit.Lab;
import org.apache.kafka.common.security.auth.SslEngineFactory;
import org.apache.kafka.common.security.ssl.DefaultSslEngineFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.confluent.csta.certguard.observability.testkit.TestPki;

import javax.net.ssl.SSLEngine;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static io.confluent.csta.certguard.observability.testkit.CapturingSink.obj;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Real TLS handshakes (TLS 1.2 and 1.3) through the observing SSL engine factory, compared with Kafka's own factory. */
class CertificateObservabilitySslEngineFactoryTest {
    static Lab lab;
    CapturingSink sink;
    ObservationRuntime rt;

    @BeforeAll
    static void createPki() throws Exception { lab = new Lab(); }

    @BeforeEach
    void runtime() { sink = new CapturingSink(); rt = ObservationRuntime.installForTests(config(Map.of()), List.of(sink)); }

    @AfterEach
    void reset() { ObservationRuntime.resetForTests(); }

    static ObservabilityConfig config(Map<String, String> extra) {
        Map<String, Object> m = new HashMap<>();
        m.put("certguard.observability.batch.linger.ms", "0");
        m.put("certguard.observability.health.interval.ms", "0");
        m.put("certguard.observability.node.fqdn", "broker01.example.test");
        m.put("node.id", "11");
        m.put("process.roles", "broker");
        m.putAll(extra);
        return new ObservabilityConfig(m);
    }

    static List<String> protocols() { return Lab.protocols(); }

    static SslEngineFactory observing(Map<String, Object> configs) {
        CertificateObservabilitySslEngineFactory f = new CertificateObservabilitySslEngineFactory();
        f.configure(configs);
        return f;
    }

    static SslEngineFactory nativeFactory(Map<String, Object> configs) {
        DefaultSslEngineFactory f = new DefaultSslEngineFactory();
        f.configure(configs);
        return f;
    }

    static Handshake connect(SslEngineFactory server, SSLEngine client, int port) {
        return Handshake.run(client, server.createServerSslEngine("10.1.2.3", port));
    }

    @ParameterizedTest
    @MethodSource("protocols")
    void trustedCertificateIsReportedAsValidatedNotAsAConnection(String protocol) throws Exception {
        Handshake h = connect(observing(lab.serverConfigs(protocol)), lab.clientEngine(protocol, lab.finance.keys, lab.finance.cert), 45001);
        assertTrue(h.succeeded(), h.outcome());

        Map<String, Object> e = sink.await("CERTIFICATE_VALIDATION_SUCCEEDED", 1, 5000).get(0);
        assertEquals("VALIDATED", e.get("outcome"));
        assertNull(e.get("principal"), "no authenticated principal at trust-validation time");
        assertEquals("User:finance-app", obj(e, "observation").get("claimedPrincipal"));
        assertEquals("CLIENT", e.get("listener"));
        assertEquals("10.1.2.3", obj(e, "source").get("ip"));
        assertEquals(45001, obj(e, "source").get("port"));
        assertEquals(protocol, obj(e, "tls").get("protocol"));
        assertEquals("finance-app", obj(e, "certificate").get("cn"));
        assertEquals(1L, e.get("count"), "without the principal builder this event is the only report of the connection");
        assertNotNull(e.get("connectionId"));
        assertEquals("broker01.example.test", obj(e, "node").get("fqdn"));
        assertTrue(sink.events("CERTIFICATE_VALIDATION_FAILED").isEmpty());
    }

    /** The handshake outcome on both sides, exception class and message included, is the native one for every case. */
    @ParameterizedTest
    @MethodSource("protocols")
    void handshakeOutcomesAreIdenticalToKafkasOwnFactory(String protocol) throws Exception {
        Map<String, Object> cfg = lab.serverConfigs(protocol);
        SslEngineFactory nat = nativeFactory(cfg), obs = observing(cfg);
        Object[][] cases = {   // name, key, chain presented by a client that always sends its certificate
                {"valid", lab.finance, new X509Certificate[]{lab.finance.cert}},
                {"expired", lab.expired, new X509Certificate[]{lab.expired.cert}},
                {"untrusted CA", lab.untrusted, new X509Certificate[]{lab.untrusted.cert}},
                {"intermediate is not a CA", lab.brokenChain, new X509Certificate[]{lab.brokenChain.cert, lab.notACa.cert}},
                {"intermediate missing", lab.brokenChain, new X509Certificate[]{lab.brokenChain.cert}},
        };
        int port = 46000;
        for (Object[] c : cases) {
            TestPki.Issued who = (TestPki.Issued) c[1];
            X509Certificate[] chain = (X509Certificate[]) c[2];
            String expected = connect(nat, lab.presentingEngine(protocol, who.keys.getPrivate(), chain), port++).outcome();
            String actual = connect(obs, lab.presentingEngine(protocol, who.keys.getPrivate(), chain), port++).outcome();
            assertEquals(expected, actual, c[0] + " (" + protocol + ")");
        }
        assertEquals(1, sink.await("CERTIFICATE_VALIDATION_SUCCEEDED", 1, 5000).size());
        assertEquals(4, sink.await("CERTIFICATE_VALIDATION_FAILED", 4, 5000).size());

        // A standard Java client does not send a certificate from a CA the server does not list: the handshake fails with an
        // empty certificate chain before any trust manager call, natively and here alike, and no validation event exists.
        String expected = connect(nat, lab.clientEngine(protocol, lab.untrusted.keys, lab.untrusted.cert), port++).outcome();
        String actual = connect(obs, lab.clientEngine(protocol, lab.untrusted.keys, lab.untrusted.cert), port++).outcome();
        assertEquals(expected, actual);
        assertTrue(actual.startsWith("server=javax.net.ssl.SSLHandshakeException"), actual);
        Thread.sleep(300);
        assertEquals(4, sink.events("CERTIFICATE_VALIDATION_FAILED").size());
    }

    @ParameterizedTest
    @MethodSource("protocols")
    void rejectedCertificatesCarryTheNativeReasonAndOnlyAClaimedIdentity(String protocol) throws Exception {
        SslEngineFactory obs = observing(lab.serverConfigs(protocol));
        Handshake expired = connect(obs, lab.presentingEngine(protocol, lab.expired.keys.getPrivate(), lab.expired.cert), 45002);
        Handshake untrusted = connect(obs, lab.presentingEngine(protocol, lab.untrusted.keys.getPrivate(), lab.untrusted.cert), 45003);
        Handshake broken = connect(obs, lab.presentingEngine(protocol, lab.brokenChain.keys.getPrivate(), lab.brokenChain.cert, lab.notACa.cert), 45004);
        assertFalse(expired.succeeded());
        assertFalse(untrusted.succeeded());
        assertFalse(broken.succeeded());

        List<Map<String, Object>> failed = sink.await("CERTIFICATE_VALIDATION_FAILED", 3, 5000);
        assertEquals(3, failed.size());
        failed.sort(java.util.Comparator.comparing(e -> (Integer) obj(e, "source").get("port")));
        Handshake[] hs = {expired, untrusted, broken};
        String[] claimed = {"User:payment-app", "User:finance-app", "User:orders-app"};
        for (int i = 0; i < 3; i++) {
            Map<String, Object> e = failed.get(i);
            assertEquals("REJECTED", e.get("outcome"));
            assertNull(e.get("principal"), "a rejected certificate never has an authenticated principal");
            assertEquals(claimed[i], obj(e, "observation").get("claimedPrincipal"));
            String nativeMessage = hs[i].serverError.getMessage().replaceFirst("^\\([a-z_]+\\) ", "");   // JSSE prefixes the TLS alert
            assertTrue(((String) e.get("reason")).contains(nativeMessage), "reason must be the native one: " + e.get("reason") + " vs " + nativeMessage);
            assertEquals(45002 + i, obj(e, "source").get("port"));
            assertEquals(1L, e.get("count"));
        }
        assertTrue(((String) failed.get(0).get("reason")).contains("validity"), failed.get(0).get("reason").toString());
    }

    /** A chain can pass trust validation and the handshake still fail: that is never reported as a connection. */
    @ParameterizedTest
    @MethodSource("protocols")
    void successfulValidationIsNotReportedAsASuccessfulHandshake(String protocol) throws Exception {
        Handshake h = connect(observing(lab.serverConfigs(protocol)), lab.impostorEngine(protocol, lab.finance, lab.other.keys), 45005);
        assertFalse(h.succeeded(), "the impostor cannot prove possession of the private key");
        List<Map<String, Object>> ok = sink.await("CERTIFICATE_VALIDATION_SUCCEEDED", 1, 5000);
        assertEquals(1, ok.size());
        assertEquals("VALIDATED", ok.get(0).get("outcome"));
        assertTrue(sink.events("PRINCIPAL_RESOLVED").isEmpty());
        assertTrue(sink.events("CERTIFICATE_VALIDATION_FAILED").isEmpty(), "the failure is not a trust failure");
    }

    @Test
    void resumedTls12SessionIsNotValidatedAgain() throws Exception {
        SslEngineFactory server = observing(lab.serverConfigs("TLSv1.2"));
        SslEngineFactory client = lab.clientFactory("TLSv1.2", lab.finance.keys, lab.finance.cert);
        assertTrue(Handshake.run(client.createClientSslEngine("broker01.example.test", 9093, ""), server.createServerSslEngine("10.1.2.3", 45010)).succeeded());
        Handshake second = Handshake.run(client.createClientSslEngine("broker01.example.test", 9093, ""), server.createServerSslEngine("10.1.2.3", 45011));
        assertTrue(second.succeeded(), second.outcome());
        sink.await("CERTIFICATE_VALIDATION_SUCCEEDED", 2, 1500);
        assertEquals(1, sink.events("CERTIFICATE_VALIDATION_SUCCEEDED").size(), "TLS 1.2 resumption skips certificate validation");
        assertEquals(1, rt.validationSucceeded.get());
    }

    /** Kafka's SslFactory validates the keystore against the truststore with engines that have no peer: not a connection. */
    @Test
    void kafkasOwnInMemorySslSelfCheckIsNotReported() throws Exception {
        SslEngineFactory obs = observing(lab.serverConfigs("TLSv1.3"));
        Handshake h = Handshake.run(lab.clientEngine("TLSv1.3", lab.finance.keys, lab.finance.cert), obs.createServerSslEngine("", -1));
        assertTrue(h.succeeded(), h.outcome());
        Thread.sleep(300);
        assertTrue(sink.events(null).isEmpty());
        assertEquals(1, rt.selfChecksIgnored.get());
    }

    @Test
    void decisionToRebuildIsTheNativeOne() throws Exception {
        Map<String, Object> cfg = lab.serverConfigs("TLSv1.3");
        SslEngineFactory nat = nativeFactory(cfg), obs = observing(cfg);
        Map<String, Object> same = new HashMap<>(cfg);
        Map<String, Object> changed = new HashMap<>(cfg);
        changed.put("ssl.truststore.location", lab.clientTruststore.toString());
        assertEquals(nat.shouldBeRebuilt(same), obs.shouldBeRebuilt(same));
        assertFalse(obs.shouldBeRebuilt(same));
        assertEquals(nat.shouldBeRebuilt(changed), obs.shouldBeRebuilt(changed));
        assertTrue(obs.shouldBeRebuilt(changed));
        assertEquals(nat.truststore().size(), obs.truststore().size());
    }

    @Test
    void serverCertificateChecksOfOutgoingConnectionsAreNotObserved() throws Exception {
        // the node as a TLS client (for example broker -> controller): trust decisions on the server certificate are delegated only
        Map<String, Object> cfg = lab.serverConfigs("TLSv1.3");
        SslEngineFactory obsAsClient = observing(cfg);
        Handshake h = Handshake.run(obsAsClient.createClientSslEngine("broker01.example.test", 9093, ""), nativeFactory(cfg).createServerSslEngine("10.1.2.3", 45012));
        assertTrue(h.succeeded(), h.outcome());
        Thread.sleep(300);
        assertTrue(sink.events(null).isEmpty(), "no client certificate was validated by the observing side");
    }

    @Test
    void invalidObservationSettingsLeaveAPurelyNativeFactory() throws Exception {
        ObservationRuntime.resetForTests();
        Map<String, Object> cfg = lab.serverConfigs("TLSv1.3");
        cfg.put("certguard.observability.queue.capacity", "not-a-number");
        Handshake ok = connect(observing(cfg), lab.clientEngine("TLSv1.3", lab.finance.keys, lab.finance.cert), 45013);
        Handshake ko = connect(observing(cfg), lab.clientEngine("TLSv1.3", lab.expired.keys, lab.expired.cert), 45014);
        assertTrue(ok.succeeded(), ok.outcome());
        assertFalse(ko.succeeded());
        assertNull(ObservationRuntime.get(cfg), "observation stays disabled, authentication is unaffected");
    }
}
