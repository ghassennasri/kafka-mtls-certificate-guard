package io.confluent.csta.certguard.observability;

import io.confluent.csta.certguard.observability.common.ObservationRuntime;
import io.confluent.csta.certguard.observability.testkit.CapturingSink;
import io.confluent.csta.certguard.observability.testkit.Handshake;
import io.confluent.csta.certguard.observability.testkit.Lab;
import org.apache.kafka.common.KafkaException;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.SslAuthenticationContext;
import org.apache.kafka.common.security.auth.SslEngineFactory;
import org.apache.kafka.common.security.authenticator.DefaultKafkaPrincipalBuilder;
import org.apache.kafka.common.security.ssl.SslPrincipalMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.security.auth.x500.X500Principal;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static io.confluent.csta.certguard.observability.testkit.CapturingSink.obj;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The principal is Kafka's own, observation happens once per connection, and failures of observation stay invisible. */
class CertificateObservabilityPrincipalBuilderTest {
    static Lab lab;
    CapturingSink sink;
    ObservationRuntime rt;

    @BeforeAll
    static void createPki() throws Exception { lab = new Lab(); }

    @BeforeEach
    void runtime() {
        sink = new CapturingSink();
        rt = ObservationRuntime.installForTests(CertificateObservabilitySslEngineFactoryTest.config(Map.of()), List.of(sink));
    }

    @AfterEach
    void reset() { ObservationRuntime.resetForTests(); }

    static List<String> protocols() { return Lab.protocols(); }

    static CertificateObservabilityPrincipalBuilder builder(String rules) {
        CertificateObservabilityPrincipalBuilder b = new CertificateObservabilityPrincipalBuilder();
        b.configure(Map.of("ssl.principal.mapping.rules", rules, "principal.builder.class", CertificateObservabilityPrincipalBuilder.class.getName()));
        return b;
    }

    static DefaultKafkaPrincipalBuilder kafka(String rules) { return new DefaultKafkaPrincipalBuilder(null, SslPrincipalMapper.fromRules(rules)); }

    SSLSession establishedSession(String protocol) throws Exception {
        Handshake h = CertificateObservabilitySslEngineFactoryTest.connect(
                CertificateObservabilitySslEngineFactoryTest.nativeFactory(lab.serverConfigs(protocol)),
                lab.clientEngine(protocol, lab.finance.keys, lab.finance.cert), 45100);
        assertTrue(h.succeeded(), h.outcome());
        return h.serverSession();
    }

    static SslAuthenticationContext ctx(SSLSession s) throws Exception {
        return new SslAuthenticationContext(s, InetAddress.getByName("10.1.2.3"), "CLIENT");
    }

    @ParameterizedTest
    @MethodSource("protocols")
    void principalIsExactlyKafkasOwn(String protocol) throws Exception {
        SslAuthenticationContext c = ctx(establishedSession(protocol));
        KafkaPrincipal expected = kafka(Lab.RULES).build(c);
        assertEquals(expected, builder(Lab.RULES).build(c));
        assertEquals(new KafkaPrincipal("User", "finance-app"), expected);
        assertEquals(kafka("DEFAULT").build(c), builder("DEFAULT").build(c));
    }

    /** Apache Kafka calls build() for every principal() call; Confluent Platform once per connection. Either way: one event. */
    @Test
    void oneEventPerConnectionEvenWhenBuildIsCalledOnEveryRequest() throws Exception {
        SslAuthenticationContext c = ctx(establishedSession("TLSv1.3"));
        CertificateObservabilityPrincipalBuilder perConnection = builder(Lab.RULES);
        for (int i = 0; i < 5; i++) perConnection.build(c);
        builder(Lab.RULES).build(c);                       // a second connection: a new builder instance

        List<Map<String, Object>> events = sink.await("PRINCIPAL_RESOLVED", 2, 5000);
        Thread.sleep(200);
        assertEquals(2, sink.events("PRINCIPAL_RESOLVED").size());
        assertEquals(6, rt.buildCalls.get());
        assertEquals(4, rt.repeatedBuildCalls.get());
        Map<String, Object> e = events.get(0);
        assertEquals("User:finance-app", e.get("principal"));
        assertEquals("ACCEPTED", e.get("outcome"));
        assertEquals("10.1.2.3", obj(e, "source").get("ip"));
        assertNull(obj(e, "source").get("port"), "the port is only known from the trust manager's view of the handshake");
        assertNull(obj(e, "tls").get("handshakeObserved"), "unknown without the SSL engine factory example");
        assertNull(obj(e, "observation").get("claimedPrincipal"), "an authenticated principal is not a claim");
        assertEquals("CLIENT", e.get("listener"));
        assertEquals(1L, e.get("count"));
    }

    @Test
    void kraftForwardingSerdeIsKafkasOwn() throws Exception {
        KafkaPrincipal p = new KafkaPrincipal("User", "broker01.example.test");
        byte[] ours = builder(Lab.RULES).serialize(p);
        assertArrayEquals(kafka(Lab.RULES).serialize(p), ours);
        assertEquals(p, builder(Lab.RULES).deserialize(ours));
        assertEquals(kafka(Lab.RULES).deserialize(ours), builder(Lab.RULES).deserialize(ours));
    }

    @Test
    void exceptionsOfTheNativeBuilderPropagateUnchanged() throws Exception {
        String noMatch = "RULE:^CN=nobody$/x/";               // no DEFAULT: Kafka's mapper fails for finance-app
        SslAuthenticationContext c = ctx(establishedSession("TLSv1.3"));
        KafkaException expected = assertThrows(KafkaException.class, () -> kafka(noMatch).build(c));
        KafkaException actual = assertThrows(KafkaException.class, () -> builder(noMatch).build(c));
        assertEquals(expected.getClass(), actual.getClass());
        assertEquals(expected.getMessage(), actual.getMessage());
        Thread.sleep(200);
        assertTrue(sink.events("PRINCIPAL_RESOLVED").isEmpty());
    }

    @Test
    void aFailureInsideObservationNeverChangesThePrincipal() throws Exception {
        SSLSession broken = session(new X500Principal("CN=finance-app,O=Example Corp,C=EU"), new IllegalStateException("simulated observation bug"));
        SslAuthenticationContext c = ctx(broken);
        assertEquals(kafka(Lab.RULES).build(c), builder(Lab.RULES).build(c));
        assertEquals(1, rt.observationErrors.get());
        Thread.sleep(200);
        assertTrue(sink.events(null).isEmpty());
    }

    @Test
    void connectionWithoutClientCertificateIsNotReported() throws Exception {
        SSLSession anonymous = session(null, new SSLPeerUnverifiedException("peer not authenticated"));
        SslAuthenticationContext c = ctx(anonymous);
        assertEquals(KafkaPrincipal.ANONYMOUS, kafka(Lab.RULES).build(c));
        assertEquals(KafkaPrincipal.ANONYMOUS, builder(Lab.RULES).build(c));
        Thread.sleep(200);
        assertTrue(sink.events(null).isEmpty());
    }

    /** Both extensions: one connection = one validation event counting 0 + one principal event counting 1, same identifier. */
    @ParameterizedTest
    @MethodSource("protocols")
    void bothExtensionsReportOneConnectionOnceWithOneIdentifier(String protocol) throws Exception {
        Map<String, Object> cfg = lab.serverConfigs(protocol);
        cfg.put("principal.builder.class", CertificateObservabilityPrincipalBuilder.class.getName());
        Handshake h = CertificateObservabilitySslEngineFactoryTest.connect(CertificateObservabilitySslEngineFactoryTest.observing(cfg),
                lab.clientEngine(protocol, lab.finance.keys, lab.finance.cert), 45200);
        assertTrue(h.succeeded(), h.outcome());
        builder(Lab.RULES).build(ctx(h.serverSession()));

        Map<String, Object> v = sink.await("CERTIFICATE_VALIDATION_SUCCEEDED", 1, 5000).get(0);
        Map<String, Object> p = sink.await("PRINCIPAL_RESOLVED", 1, 5000).get(0);
        assertEquals(v.get("connectionId"), p.get("connectionId"));
        assertEquals(0L, v.get("count"));
        assertEquals(true, obj(v, "observation").get("principalEventExpected"));
        assertEquals(1L, p.get("count"));
        assertEquals(45200, obj(p, "source").get("port"), "port handed over from the trust manager");
        assertEquals(true, obj(p, "tls").get("handshakeObserved"));
        assertEquals(0, rt.handshakes.size(), "the hand-over entry is consumed");
    }

    /**
     * Second connection from the same client: with TLS 1.2 the JDK resumes the session (no certificate validation); with
     * TLS 1.3 it may or may not, depending on session tickets. Whatever happens, each connection is reported once, the
     * counts add up to the number of connections, and a resumed connection never carries a stale source port.
     */
    @ParameterizedTest
    @MethodSource("protocols")
    void secondConnectionIsReportedOnceAndNeverWithAStalePort(String protocol) throws Exception {
        Map<String, Object> cfg = lab.serverConfigs(protocol);
        cfg.put("principal.builder.class", CertificateObservabilityPrincipalBuilder.class.getName());
        SslEngineFactory server = CertificateObservabilitySslEngineFactoryTest.observing(cfg);
        SslEngineFactory client = lab.clientFactory(protocol, lab.finance.keys, lab.finance.cert);
        Handshake first = Handshake.run(client.createClientSslEngine("broker01.example.test", 9093, ""), server.createServerSslEngine("10.1.2.3", 45300));
        assertTrue(first.succeeded(), first.outcome());
        builder(Lab.RULES).build(ctx(first.serverSession()));
        Handshake second = Handshake.run(client.createClientSslEngine("broker01.example.test", 9093, ""), server.createServerSslEngine("10.1.2.3", 45301));
        assertTrue(second.succeeded(), second.outcome());
        builder(Lab.RULES).build(ctx(second.serverSession()));

        List<Map<String, Object>> p = sink.await("PRINCIPAL_RESOLVED", 2, 5000);
        assertEquals(2, p.size());
        Thread.sleep(200);
        int validations = sink.events("CERTIFICATE_VALIDATION_SUCCEEDED").size();
        Map<String, Object> last = p.get(1);
        if (validations == 1) {                            // resumed
            assertEquals(false, obj(last, "tls").get("handshakeObserved"), "resumed: no validation on this connection");
            assertNull(obj(last, "source").get("port"));
        } else {                                           // full handshake
            assertEquals(2, validations);
            assertEquals(true, obj(last, "tls").get("handshakeObserved"));
            assertEquals(45301, obj(last, "source").get("port"));
        }
        if (protocol.equals("TLSv1.2")) assertEquals(1, validations, "the JDK resumes TLS 1.2 sessions from its cache");
        assertNotEquals(p.get(0).get("connectionId"), last.get("connectionId"));
        long total = sink.events(null).stream().filter(e -> !"EXTENSION_HEALTH".equals(e.get("eventType"))).mapToLong(e -> ((Number) e.get("count")).longValue()).sum();
        assertEquals(2, total, "two connections, counted twice, never more");
        System.out.println("[resumption] " + protocol + ": second connection " + (validations == 1 ? "resumed" : "full handshake"));
    }

    /** A session whose peer principal is given and whose certificate access fails as specified. */
    private static SSLSession session(X500Principal peer, Exception onCertificates) {
        return (SSLSession) Proxy.newProxyInstance(SSLSession.class.getClassLoader(), new Class<?>[]{SSLSession.class}, (proxy, m, args) -> {
            switch (m.getName()) {
                case "getPeerPrincipal":
                    if (peer == null) throw new SSLPeerUnverifiedException("peer not authenticated");
                    return peer;
                case "getPeerCertificates": throw onCertificates;
                case "getProtocol": return "TLSv1.3";
                case "getCipherSuite": return "TLS_AES_128_GCM_SHA256";
                case "hashCode": return System.identityHashCode(proxy);
                case "equals": return proxy == args[0];
                case "toString": return "test-session" + Arrays.toString(new Object[0]);
                default: return null;
            }
        });
    }
}
