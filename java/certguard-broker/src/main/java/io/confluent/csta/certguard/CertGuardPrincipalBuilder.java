package io.confluent.csta.certguard;

import io.confluent.csta.certguard.common.audit.ObservationEvent;
import io.confluent.csta.certguard.common.cert.CertificateMetadata;
import io.confluent.csta.certguard.common.cert.CertificateMetadataExtractor;
import io.confluent.csta.certguard.common.policy.PolicyEngine;
import io.confluent.csta.certguard.common.policy.PolicyStore;
import io.confluent.csta.certguard.common.revocation.RevocationSnapshot;
import io.confluent.csta.certguard.common.runtime.ExtensionConfig;
import io.confluent.csta.certguard.common.runtime.ObserverRuntime;
import io.confluent.csta.certguard.common.runtime.SessionRegistry;
import org.apache.kafka.common.Configurable;
import org.apache.kafka.common.errors.AuthenticationException;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.security.auth.AuthenticationContext;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.KafkaPrincipalBuilder;
import org.apache.kafka.common.security.auth.KafkaPrincipalSerde;
import org.apache.kafka.common.security.auth.SslAuthenticationContext;
import org.apache.kafka.common.security.authenticator.DefaultKafkaPrincipalBuilder;
import org.apache.kafka.common.security.ssl.SslPrincipalMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import java.io.Closeable;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Certificate Guard principal builder ({@code principal.builder.class}).
 *
 * <p>Principal mapping is delegated to Kafka's own {@link DefaultKafkaPrincipalBuilder} (with the configured
 * {@code ssl.principal.mapping.rules}), so the resulting principal is exactly the one Kafka would build without this
 * extension: ACLs and super users do not change. On top of that, for SSL connections it:
 * <ol>
 *   <li>extracts the validated peer certificate (public metadata only) and the actual TCP source address,</li>
 *   <li>evaluates the local policy (machine binding, denylist/allowlist, local CRL snapshot),</li>
 *   <li>emits an observation event the first time a TLS session is seen (and a POLICY_DECISION event whenever the
 *       decision for an existing session changes because the policy or the revocation snapshot changed),</li>
 *   <li>in ENFORCE_POLICY mode, rejects denied principals either by throwing {@link AuthenticationException}
 *       (connection closed by the SocketServer) or by returning {@link KafkaPrincipal#ANONYMOUS} (ACLs deny).</li>
 * </ol>
 *
 * <p>Kafka facts this relies on: a new builder instance is created per connection; the SSL handshake has already
 * completed when {@link #build} runs, so this is <em>not</em> a TLS-level control (see CertGuardSslEngineFactory).
 * How often {@link #build} is called depends on the Kafka build: Confluent Platform caches the principal per
 * connection (one call), Apache Kafka may call it again later. Established connections are therefore re-assessed by
 * {@link ObserverRuntime#reevaluateSessions} and terminated through the SSL engine wrapper, never by relying on a
 * second {@link #build} call.
 *
 * <p>Internal API dependency: {@code DefaultKafkaPrincipalBuilder} and {@code SslPrincipalMapper} are public classes
 * but not part of the documented public API.
 */
public class CertGuardPrincipalBuilder implements KafkaPrincipalBuilder, KafkaPrincipalSerde, Configurable, Closeable {
    private static final Logger log = LoggerFactory.getLogger(CertGuardPrincipalBuilder.class);
    private static final Map<String, SslPrincipalMapper> MAPPERS = new ConcurrentHashMap<>();

    private DefaultKafkaPrincipalBuilder delegate;
    private ObserverRuntime rt;   // null when certguard.security.mode=OFF -> pure pass-through
    private volatile PolicyStore.Status lastPolicyStatus;

    @Override
    public void configure(Map<String, ?> configs) {
        Object rules = configs.get("ssl.principal.mapping.rules");
        SslPrincipalMapper mapper = rules == null ? null : MAPPERS.computeIfAbsent(rules.toString(), SslPrincipalMapper::fromRules);
        delegate = new DefaultKafkaPrincipalBuilder(null, mapper);
        Object modeV = configs.get("certguard.security.mode"); String mode = modeV == null ? "OFF" : modeV.toString();
        rt = "OFF".equalsIgnoreCase(mode) ? null : ObserverRuntime.getOrCreate(configs);
    }

    @Override
    public KafkaPrincipal build(AuthenticationContext context) {
        KafkaPrincipal principal = delegate.build(context);
        if (rt == null || !(context instanceof SslAuthenticationContext)) return principal;
        long t0 = System.nanoTime();
        try {
            return observeAndEnforce((SslAuthenticationContext) context, principal);
        } finally {
            rt.buildCalls.incrementAndGet();
            rt.buildNanos.addAndGet(System.nanoTime() - t0);
        }
    }

    private KafkaPrincipal observeAndEnforce(SslAuthenticationContext ctx, KafkaPrincipal principal) {
        SSLSession session = ctx.session();
        String ip = ctx.clientAddress() == null ? null : ctx.clientAddress().getHostAddress();
        SessionRegistry.SessionState st = rt.sessions.get(session, ip);
        st.buildCalls.incrementAndGet();
        st.lastSeenMs = System.currentTimeMillis();
        boolean fresh = st.certificate == null;
        if (fresh) {
            if (!captureCertificate(st, session, ip, ctx.listenerName(), principal)) return principal; // no client certificate: nothing to observe
        }
        long policyVersion = rt.policyStore.current().version;
        long revocationVersion = rt.revocation.snapshot().version;
        boolean reevaluate = fresh || st.policyVersion != policyVersion || st.revocationVersion != revocationVersion
                || rt.policyStore.status() != lastPolicyStatus;
        PolicyEngine.Decision decision = null;
        boolean allowed;
        if (reevaluate) {
            PolicyEngine.Context pc = new PolicyEngine.Context();
            pc.principalName = principal.getName();
            pc.superUser = rt.config.superUsers.contains(principal.toString());
            pc.certificate = st.certificate;
            pc.sourceIp = ip;
            pc.listener = ctx.listenerName();
            decision = rt.evaluate(pc);
            String previous = st.decisionCode;
            st.decisionCode = decision.code.name();
            st.policyVersion = policyVersion;
            st.revocationVersion = revocationVersion;
            lastPolicyStatus = rt.policyStore.status();
            allowed = decision.allowed();
            if (fresh || !decision.code.name().equals(previous)) emit(st, fresh, decision, principal, ctx.listenerName(), ip);
        } else {
            rt.dedupHits.incrementAndGet();
            allowed = st.decisionCode == null || st.decisionCode.startsWith("ALLOW");
        }
        if (allowed || !rt.enforcing()) return principal;

        rt.enforcedRejections.incrementAndGet();
        String why = decision != null ? decision.toString() : st.decisionCode;
        if (rt.config.rejectStrategy == ExtensionConfig.RejectStrategy.ANONYMOUS) {
            log.warn("ENFORCE: principal {} from {} on {} downgraded to ANONYMOUS ({})", principal, ip, ctx.listenerName(), why);
            return KafkaPrincipal.ANONYMOUS;
        }
        log.warn("ENFORCE: rejecting {} from {} on {}: {}", principal, ip, ctx.listenerName(), why);
        if (rt.config.terminateRevokedConnections) { st.terminate.set(true); st.terminateReason = why; }
        throw new AuthenticationException("Certificate Guard policy rejected " + principal + " from " + ip + " on listener " + ctx.listenerName() + ": " + why);
    }

    private boolean captureCertificate(SessionRegistry.SessionState st, SSLSession session, String ip, String listener, KafkaPrincipal principal) {
        try {
            Certificate[] peer = session.getPeerCertificates();
            if (peer == null || peer.length == 0 || !(peer[0] instanceof X509Certificate)) return false;
            List<CertificateMetadata> chain = new ArrayList<>(peer.length);
            for (Certificate c : peer) if (c instanceof X509Certificate) chain.add(CertificateMetadataExtractor.extract((X509Certificate) c));
            st.chain = chain;
            st.certificate = chain.get(0);
            st.principal = principal.toString();
            st.sourceIp = ip;
            st.listener = listener;
            int port = session.getPeerPort();
            if (st.sourcePort == null && port > 0) st.sourcePort = port;
            return true;
        } catch (SSLPeerUnverifiedException e) {
            return false;
        }
    }

    private void emit(SessionRegistry.SessionState st, boolean fresh, PolicyEngine.Decision d, KafkaPrincipal principal, String listener, String ip) {
        ObservationEvent e = rt.newEvent(fresh ? ObservationEvent.Type.AUTHENTICATED : ObservationEvent.Type.POLICY_DECISION);
        e.listener = listener;
        e.principal = principal.toString();
        e.sourceIp = ip;
        e.sourcePort = st.sourcePort;
        e.certificate = st.certificate;
        e.chain = st.chain;
        e.handshakeObserved = st.handshakeObserved;
        e.tlsResumed = st.resumed;
        e.outcome = d.allowed() ? (fresh ? ObservationEvent.Outcome.ACCEPTED : ObservationEvent.Outcome.ALLOWED_POLICY)
                : (rt.enforcing() ? ObservationEvent.Outcome.DENIED_POLICY : ObservationEvent.Outcome.ALLOWED_POLICY);
        e.policyDecision = d.code.name();
        e.policyRule = d.rule;
        e.expectedIps = d.expectedIps;
        e.reason = d.reason + (d.warnings.isEmpty() ? "" : " warnings=" + d.warnings)
                + (!d.allowed() && !rt.enforcing() ? " [OBSERVE_ONLY: not enforced]" : "");
        if (!d.allowed()) {
            RevocationSnapshot.Result r = rt.revocation.snapshot().lookup(st.certificate.issuerDn, st.certificate.serialNumber);
            e.reason += " revocationLookup=" + r.lookup;
        }
        if (fresh) st.announced.set(true);
        rt.audit.offer(e);
        if (!d.allowed()) log.warn("policy decision {} for {} from {} on {} ({}) mode={}", d.code, principal, ip, listener, d.reason, rt.mode());
        else if (log.isDebugEnabled()) log.debug("policy decision {} for {} from {} on {}", d.code, principal, ip, listener);
    }

    // ---- KRaft principal forwarding: delegate to Kafka's own serde so broker -> controller forwarding is unchanged ----
    @Override
    public byte[] serialize(KafkaPrincipal principal) throws SerializationException { return delegate.serialize(principal); }

    @Override
    public KafkaPrincipal deserialize(byte[] bytes) throws SerializationException { return delegate.deserialize(bytes); }

    @Override
    public void close() { /* per-connection instance; the shared runtime lives for the JVM */ }
}
