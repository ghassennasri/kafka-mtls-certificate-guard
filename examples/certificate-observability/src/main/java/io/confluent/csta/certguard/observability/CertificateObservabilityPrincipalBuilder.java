package io.confluent.csta.certguard.observability;

import io.confluent.csta.certguard.observability.common.ConnectionIds;
import io.confluent.csta.certguard.observability.common.HandshakeRegistry;
import io.confluent.csta.certguard.observability.common.Observation;
import io.confluent.csta.certguard.observability.common.ObservationRuntime;
import org.apache.kafka.common.Configurable;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.security.auth.AuthenticationContext;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.KafkaPrincipalBuilder;
import org.apache.kafka.common.security.auth.KafkaPrincipalSerde;
import org.apache.kafka.common.security.auth.SslAuthenticationContext;
import org.apache.kafka.common.security.authenticator.DefaultKafkaPrincipalBuilder;
import org.apache.kafka.common.security.ssl.SslPrincipalMapper;

import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Observation-only principal builder ({@code principal.builder.class}).
 *
 * <p>The principal is built by Kafka's own {@link DefaultKafkaPrincipalBuilder}, configured with the broker's
 * {@code ssl.principal.mapping.rules}, and returned unchanged: ACLs, super users and quotas see exactly the principal
 * they would see without this class. Principal serialization for KRaft request forwarding is delegated to the same
 * builder ({@link KafkaPrincipalSerde}). Exceptions of the native builder propagate unchanged.
 *
 * <p>After the native call, for TLS connections with a client certificate, it reports one {@code PRINCIPAL_RESOLVED}
 * event: the certificate chain from {@link SslAuthenticationContext#session()}, the resolved principal, the TCP source
 * address, the listener and this node. Only references are captured here; parsing and export run on the exporter
 * thread.
 *
 * <p><b>One event per connection, whatever the Kafka build.</b> Kafka creates one principal builder instance per
 * connection. Confluent Platform 7.9.x and 8.x cache the principal in the connection's authenticator, so {@link #build}
 * runs once; the Apache Kafka authenticator (and the {@code -ccs} client library) calls it on every
 * {@code principal()} call, potentially once per request. The {@code observed} flag of this per-connection instance
 * makes both cases report once, with no shared state to clean up: the flag disappears with the connection.
 *
 * <p>What this class can not do, by construction: evaluate a policy, reject a certificate, return a different or an
 * anonymous principal, check CRLs, or close connections.
 *
 * <p><b>Reference example.</b> This class illustrates how a Kafka extension point can be used for certificate
 * observability. It is not production-ready, not an officially supported Confluent feature, and not a recommendation
 * to deploy custom security extensions in production. Although it does not intentionally change any authentication
 * decision, it runs inside the broker JVM and needs security, performance, compatibility and operational validation
 * before any use.
 */
public class CertificateObservabilityPrincipalBuilder implements KafkaPrincipalBuilder, KafkaPrincipalSerde, Configurable {
    private static final Map<String, SslPrincipalMapper> MAPPERS = new ConcurrentHashMap<>();

    private DefaultKafkaPrincipalBuilder delegate;
    private ObservationRuntime rt;            // null: observation unavailable, pure delegation
    private boolean observed;                 // this connection has been reported (one instance per connection)

    /** Called by Kafka for every new connection: builds the native delegate, then joins the JVM-wide observation pipeline. */
    @Override
    public void configure(Map<String, ?> configs) {
        Object rules = configs.get("ssl.principal.mapping.rules");
        SslPrincipalMapper mapper = MAPPERS.computeIfAbsent(rules == null ? "DEFAULT" : rules.toString(), SslPrincipalMapper::fromRules);
        delegate = new DefaultKafkaPrincipalBuilder(null, mapper);
        try {
            rt = ObservationRuntime.get(configs);
            if (rt != null) rt.principalBuilderConfigured = true;
        } catch (Throwable t) {
            rt = null;
        }
    }

    /** The native principal, unchanged. Observation happens after it, isolated from it. */
    @Override
    public KafkaPrincipal build(AuthenticationContext context) {
        KafkaPrincipal principal = delegate.build(context);
        if (rt != null && context instanceof SslAuthenticationContext) {
            try {
                observe((SslAuthenticationContext) context, principal);
            } catch (Throwable t) {
                rt.observationError("principal builder", t);
            }
        }
        return principal;
    }

    private void observe(SslAuthenticationContext ctx, KafkaPrincipal principal) {
        rt.buildCalls.incrementAndGet();
        if (observed) { rt.repeatedBuildCalls.incrementAndGet(); return; }
        observed = true;
        SSLSession session = ctx.session();
        X509Certificate[] chain = peerChain(session);
        if (chain == null) return;                        // no client certificate on this connection: nothing to observe
        HandshakeRegistry.Handshake hs = rt.handshakes.take(session);
        Observation o = new Observation(Observation.Type.PRINCIPAL_RESOLVED);
        o.component = Observation.PRINCIPAL_BUILDER;
        o.chain = chain;
        o.principal = principal.toString();
        o.sourceIp = ctx.clientAddress() == null ? null : ctx.clientAddress().getHostAddress();
        o.sourcePort = hs == null ? null : hs.sourcePort;  // only known when the observing trust manager saw this handshake
        o.listener = ctx.listenerName();
        o.tlsProtocol = session.getProtocol();
        o.tlsCipher = session.getCipherSuite();
        // true: the validation of this connection's certificate was observed on this node (full handshake).
        // false: the SSL engine factory example runs here but saw no validation (resumed TLS session, or a listener it does not serve).
        // null: unknown (the SSL engine factory example is not deployed).
        o.handshakeObserved = hs != null ? Boolean.TRUE : (rt.sslEngineFactoryConfigured ? Boolean.FALSE : null);
        o.connectionId = hs != null ? hs.connectionId : ConnectionIds.next();
        o.outcome = "ACCEPTED";
        o.count = 1;
        rt.principalEvents.incrementAndGet();
        rt.submit(o);
    }

    private static X509Certificate[] peerChain(SSLSession session) {
        if (session == null) return null;
        Certificate[] peer;
        try {
            peer = session.getPeerCertificates();
        } catch (SSLPeerUnverifiedException e) {
            return null;
        }
        if (peer == null || peer.length == 0) return null;
        X509Certificate[] out = new X509Certificate[peer.length];
        for (int i = 0; i < peer.length; i++) {
            if (!(peer[i] instanceof X509Certificate)) return null;
            out[i] = (X509Certificate) peer[i];
        }
        return out;
    }

    // ---- KRaft principal forwarding: Kafka's own serde, so broker -> controller forwarding is unchanged ----

    @Override
    public byte[] serialize(KafkaPrincipal principal) throws SerializationException { return delegate.serialize(principal); }

    @Override
    public KafkaPrincipal deserialize(byte[] bytes) throws SerializationException { return delegate.deserialize(bytes); }
}
