package io.confluent.csta.certguard.common.runtime;

import io.confluent.csta.certguard.common.audit.AuditSink;
import io.confluent.csta.certguard.common.audit.ObservationEvent;
import io.confluent.csta.certguard.common.cert.CertificateMetadata;
import io.confluent.csta.certguard.common.policy.LocalPolicy;
import io.confluent.csta.certguard.common.policy.PolicyEngine;
import io.confluent.csta.certguard.common.policy.PolicyStore;
import io.confluent.csta.certguard.common.revocation.RevocationSnapshotManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.management.ObjectName;
import java.lang.management.ManagementFactory;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Process-wide singleton shared by every CertGuardPrincipalBuilder / CertGuardSslEngineFactory instance.
 * Kafka instantiates a new principal builder per connection and a new SSL engine factory per listener (and again on
 * dynamic reconfiguration), so all expensive or stateful components live here and are created exactly once.
 */
public final class ObserverRuntime implements ObserverRuntimeMBean {
    private static final Logger log = LoggerFactory.getLogger(ObserverRuntime.class);
    private static volatile ObserverRuntime instance;

    public final ExtensionConfig config;
    public final AuditSink audit;
    public final PolicyStore policyStore;
    public final RevocationSnapshotManager revocation;
    public final SessionRegistry sessions = new SessionRegistry();
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "certguard-observer-scheduler"); t.setDaemon(true); return t; });

    public final AtomicLong buildCalls = new AtomicLong();
    public final AtomicLong dedupHits = new AtomicLong();
    public final AtomicLong policyEvaluations = new AtomicLong();
    public final AtomicLong denials = new AtomicLong();
    public final AtomicLong enforcedRejections = new AtomicLong();
    public final AtomicLong tlsRejections = new AtomicLong();
    public final AtomicLong handshakesObserved = new AtomicLong();
    public final AtomicLong connectionsClosed = new AtomicLong();
    public final AtomicLong terminatedConnections = new AtomicLong();
    public final AtomicLong buildNanos = new AtomicLong();
    public final Instant startedAt = Instant.now();
    public final AtomicLong reevaluations = new AtomicLong();
    /** Coverage of the last re-evaluation of established sessions (evidence that every open session was re-assessed). */
    public volatile Map<String, Object> lastReevaluation = Map.of();

    public static ObserverRuntime getOrCreate(Map<String, ?> configs) {
        ObserverRuntime r = instance;
        if (r != null) return r;
        synchronized (ObserverRuntime.class) {
            if (instance == null) instance = new ObserverRuntime(new ExtensionConfig(configs));
            return instance;
        }
    }

    public static ObserverRuntime current() { return instance; }

    /** Test hook: forget the process-wide singleton (package-private). */
    static synchronized void resetForTests() { instance = null; }

    /**
     * Effective enforcement mode: the policy file may override the static certguard.security.mode so that a platform team
     * can move from OBSERVE_ONLY to ENFORCE_POLICY (and back) without restarting brokers. OFF is never overridden.
     */
    public ExtensionConfig.Mode mode() {
        if (config.mode == ExtensionConfig.Mode.OFF) return config.mode;
        String m = policyStore.current().mode;
        return m == null ? config.mode : ExtensionConfig.Mode.valueOf(m);
    }

    public boolean enforcing() { return mode() == ExtensionConfig.Mode.ENFORCE_POLICY; }

    private ObserverRuntime(ExtensionConfig config) {
        this.config = config;
        log.info("Certificate Guard runtime starting: {}", config.describe());
        this.audit = new AuditSink(config.queueCapacity, config.auditFile, config.collectorUrl, config.includePem, config.flushMillis, config.httpTimeoutMs);
        this.policyStore = new PolicyStore(config.policyFile, config.policyPublicKey);
        this.revocation = new RevocationSnapshotManager(config.crlSources, config.crlTimeoutMs, config.crlMaxBytes, config.crlRefreshSeconds * 1000L, config.crlClockSkewSeconds);
        if (config.policyFile != null && config.policyReloadSeconds > 0)
            scheduler.scheduleWithFixedDelay(() -> { if (policyStore.reload()) reevaluateSessions("policy v" + policyStore.current().version); }, config.policyReloadSeconds, config.policyReloadSeconds, TimeUnit.SECONDS);
        if (config.healthSeconds > 0) scheduler.scheduleWithFixedDelay(this::emitHealth, 5, config.healthSeconds, TimeUnit.SECONDS);
        if (config.heartbeatSeconds > 0) scheduler.scheduleWithFixedDelay(this::emitHeartbeats, config.heartbeatSeconds, config.heartbeatSeconds, TimeUnit.SECONDS);
        revocation.addListener(snap -> reevaluateSessions("CRL snapshot v" + snap.version));
        try {
            ManagementFactory.getPlatformMBeanServer().registerMBean(this, new ObjectName("io.confluent.csta.certguard:type=CertificateObserver"));
        } catch (Exception e) {
            log.warn("JMX registration failed: {}", e.toString());
        }
        emitHealth();
    }

    public ObservationEvent newEvent(ObservationEvent.Type type) {
        ObservationEvent e = new ObservationEvent(type);
        e.nodeId = config.nodeId; e.nodeFqdn = config.nodeFqdn; e.nodeRole = config.nodeRole;
        e.policyMode = mode().name();
        e.policyVersion = String.valueOf(policyStore.current().version);
        return e;
    }

    public PolicyEngine.Decision evaluate(PolicyEngine.Context ctx) {
        policyEvaluations.incrementAndGet();
        LocalPolicy p = policyStore.current();
        PolicyEngine.Decision d = PolicyEngine.evaluate(ctx, p, policyStore.status(), revocation.snapshot(), config.policySettings);
        if (!d.allowed()) denials.incrementAndGet();
        return d;
    }

    /**
     * Policy or revocation snapshot changed: re-evaluate every tracked (still open) TLS session. CP's SslAuthenticator
     * caches the principal per connection, so the principal builder is NOT called again for established connections;
     * this is the only place where an existing connection can be re-assessed. A changed decision is reported as a
     * POLICY_DECISION event; in ENFORCE_POLICY mode (and if certguard.revocation.terminate.connections=true) a denial marks
     * the session for termination, which the ObservingSslEngine wrapper applies on the connection's next wrap/unwrap.
     */
    public void reevaluateSessions(String trigger) {
        int changed = 0, marked = 0, tracked = 0, evaluated = 0, skippedClosed = 0, skippedIncomplete = 0;
        for (SessionRegistry.SessionState st : sessions.snapshot()) {
            CertificateMetadata c = st.certificate;
            tracked++;
            if (st.closed.get()) { skippedClosed++; continue; }
            if (c == null || st.principal == null) { skippedIncomplete++; continue; }   // handshake seen, principal not resolved yet
            evaluated++;
            PolicyEngine.Context ctx = new PolicyEngine.Context();
            ctx.principalName = st.principal.startsWith("User:") ? st.principal.substring(5) : st.principal;
            ctx.superUser = config.superUsers.contains(st.principal);
            ctx.certificate = c; ctx.sourceIp = st.sourceIp; ctx.listener = st.listener;
            PolicyEngine.Decision d = evaluate(ctx);
            String previous = st.decisionCode;
            st.decisionCode = d.code.name();
            st.policyVersion = policyStore.current().version;
            st.revocationVersion = revocation.snapshot().version;
            // A denial is enforced on an established connection when the decision becomes DENY in ENFORCE_POLICY mode, and
            // also when the decision was already DENY and the mode has just switched to ENFORCE_POLICY.
            boolean markNow = !d.allowed() && enforcing() && config.terminateRevokedConnections && st.terminate.compareAndSet(false, true);
            if (markNow) {
                st.terminateReason = d.toString();
                marked++;
                log.warn("marking established session {} ({} from {} on {}) for termination after {}: {}", st.key, st.principal, st.sourceIp, st.listener, trigger, d);
            }
            boolean decisionChanged = !d.code.name().equals(previous);
            if (!decisionChanged && !markNow) continue;
            if (decisionChanged) changed++;
            ObservationEvent e = newEvent(ObservationEvent.Type.POLICY_DECISION);
            e.listener = st.listener; e.principal = st.principal; e.sourceIp = st.sourceIp; e.sourcePort = st.sourcePort;
            e.certificate = c; e.chain = st.chain; e.handshakeObserved = st.handshakeObserved; e.tlsResumed = st.resumed;
            e.policyDecision = d.code.name(); e.policyRule = d.rule; e.expectedIps = d.expectedIps;
            e.outcome = d.allowed() ? ObservationEvent.Outcome.ALLOWED_POLICY : (enforcing() ? ObservationEvent.Outcome.DENIED_POLICY : ObservationEvent.Outcome.ALLOWED_POLICY);
            e.reason = "re-evaluated on " + trigger + ": " + d.reason + (!d.allowed() && !enforcing() ? " [OBSERVE_ONLY: not enforced]" : "")
                    + (markNow ? " [established connection terminated at its next I/O]" : "");
            audit.offer(e);
            if (!d.allowed() && !markNow) {
                log.warn("established session {} ({} from {} on {}) now denied after {}: {} (mode={})", st.key, st.principal, st.sourceIp, st.listener, trigger, d, mode());
            }
        }
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("trigger", trigger); summary.put("at", Instant.now().toString());
        summary.put("tracked", tracked); summary.put("evaluated", evaluated); summary.put("changed", changed);
        summary.put("markedForTermination", marked); summary.put("skippedClosed", skippedClosed); summary.put("skippedIncomplete", skippedIncomplete);
        lastReevaluation = summary;
        reevaluations.incrementAndGet();
        log.info("re-evaluated tracked sessions after {}: tracked={} evaluated={} changed={} markedForTermination={} skippedClosed={} skippedIncomplete={}",
                trigger, tracked, evaluated, changed, marked, skippedClosed, skippedIncomplete);
    }

    private void emitHeartbeats() {
        long now = System.currentTimeMillis();
        for (SessionRegistry.SessionState st : sessions.snapshot()) {
            if (st.certificate == null || st.closed.get() || !st.announced.get()) continue;
            if (now - st.lastSeenMs > config.heartbeatSeconds * 1000L) continue;   // nothing happened on that session recently
            if (now - st.lastHeartbeatMs < config.heartbeatSeconds * 1000L) continue;
            ObservationEvent e = newEvent(ObservationEvent.Type.HEARTBEAT);
            e.listener = st.listener; e.principal = st.principal; e.sourceIp = st.sourceIp; e.sourcePort = st.sourcePort;
            e.certificate = st.certificate; e.outcome = ObservationEvent.Outcome.ACCEPTED; e.policyDecision = st.decisionCode;
            e.count = st.buildCalls.get(); e.reason = "session still active (principal resolutions since first seen)";
            st.lastHeartbeatMs = now;
            audit.offer(e);
        }
    }

    private void emitHealth() {
        try {
            ObservationEvent e = newEvent(ObservationEvent.Type.EXTENSION_HEALTH);
            e.metrics = metrics();
            audit.offer(e);
        } catch (Throwable t) {
            log.warn("health emission failed: {}", t.toString());
        }
    }

    public Map<String, Object> metrics() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("mode", mode().name());
        m.put("modeSource", policyStore.current().mode == null ? "broker-config" : "policy-file");
        m.put("policyVersion", String.valueOf(policyStore.current().version));
        m.put("policyStatus", policyStore.status().name());
        m.put("policyLastError", policyStore.lastError());
        m.put("queueSize", audit.queueSize()); m.put("queueCapacity", audit.capacity());
        m.put("emitted", audit.emitted.get()); m.put("dropped", audit.dropped.get()); m.put("sent", audit.sent.get());
        m.put("sendFailures", audit.sendFailures.get()); m.put("fileWriteFailures", audit.fileWriteFailures.get());
        m.put("buildCalls", buildCalls.get()); m.put("dedupHits", dedupHits.get()); m.put("policyEvaluations", policyEvaluations.get());
        m.put("denials", denials.get()); m.put("enforcedRejections", enforcedRejections.get()); m.put("tlsRejections", tlsRejections.get());
        m.put("handshakesObserved", handshakesObserved.get()); m.put("connectionsClosed", connectionsClosed.get());
        m.put("terminatedConnections", terminatedConnections.get());
        long calls = buildCalls.get();
        m.put("avgBuildMicros", calls == 0 ? 0 : (buildNanos.get() / calls) / 1000.0);
        m.put("trackedSessions", sessions.size());
        int open = 0; for (SessionRegistry.SessionState st : sessions.snapshot()) if (!st.closed.get() && st.certificate != null) open++;
        m.put("openSessions", open);
        m.put("reevaluations", reevaluations.get());
        m.put("lastReevaluation", lastReevaluation);
        m.put("revocationSnapshot", revocation.snapshot().toMap());
        m.put("startedAt", startedAt.toString());
        return m;
    }

    // ---- JMX ----
    @Override public String getMode() { return mode().name(); }
    @Override public long getPolicyVersion() { return policyStore.current().version; }
    @Override public String getPolicyStatus() { return policyStore.status().name(); }
    @Override public long getEmitted() { return audit.emitted.get(); }
    @Override public long getDropped() { return audit.dropped.get(); }
    @Override public long getSendFailures() { return audit.sendFailures.get(); }
    @Override public int getQueueSize() { return audit.queueSize(); }
    @Override public long getBuildCalls() { return buildCalls.get(); }
    @Override public long getDenials() { return denials.get(); }
    @Override public long getEnforcedRejections() { return enforcedRejections.get(); }
    @Override public long getTlsRejections() { return tlsRejections.get(); }
    @Override public long getRevocationSnapshotVersion() { return revocation.snapshot().version; }
    @Override public String getRevocationSummary() { return revocation.snapshot().toMap().toString(); }
    @Override public List<String> getCrlHistory() { List<String> l = new java.util.ArrayList<>(); for (RevocationSnapshotManager.FetchRecord r : revocation.history()) l.add(r.toString()); return l; }
    @Override public void reloadPolicy() { policyStore.reload(); }
    @Override public void refreshCrl() { revocation.refreshNow(); }
}
