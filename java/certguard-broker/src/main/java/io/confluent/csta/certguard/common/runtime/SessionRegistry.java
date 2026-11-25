package io.confluent.csta.certguard.common.runtime;

import io.confluent.csta.certguard.common.cert.CertificateMetadata;

import javax.net.ssl.SSLSession;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Per-TLS-session observation state keyed by SSLSession identity (SSLSessionImpl does not override equals/hashCode).
 * Entries disappear automatically when the engine/session is garbage collected. A resumed TLS 1.2 session may share
 * the same SSLSession object across several connections from the same client; the state is therefore keyed by
 * (session, source IP) and the counts documented as "principal resolutions", not connections.
 */
public final class SessionRegistry {
    public static final class SessionState {
        public final String key;
        public final long firstSeenMs = System.currentTimeMillis();
        public volatile long lastSeenMs = firstSeenMs;
        public volatile long lastHeartbeatMs = firstSeenMs;
        public final AtomicLong buildCalls = new AtomicLong();
        public volatile CertificateMetadata certificate;
        public volatile List<CertificateMetadata> chain = Collections.emptyList();
        public volatile String principal;
        public volatile String decisionCode;
        public volatile long policyVersion = -1;
        public volatile long revocationVersion = -1;
        public volatile String sourceIp;
        public volatile Integer sourcePort;
        public volatile String listener;
        public volatile boolean handshakeObserved;
        public volatile Boolean resumed;
        public final AtomicBoolean announced = new AtomicBoolean(false);
        public final AtomicBoolean closed = new AtomicBoolean(false);
        public final AtomicBoolean terminate = new AtomicBoolean(false);
        public volatile String terminateReason;
        SessionState(String key) { this.key = key; }
    }

    private final Map<SSLSession, Map<String, SessionState>> states = Collections.synchronizedMap(new WeakHashMap<>());

    public SessionState get(SSLSession session, String sourceIp) {
        if (session == null) return new SessionState("no-session");
        synchronized (states) {
            Map<String, SessionState> perIp = states.computeIfAbsent(session, s -> new java.util.HashMap<>(2));
            return perIp.computeIfAbsent(sourceIp == null ? "?" : sourceIp, ip -> new SessionState(System.identityHashCode(session) + "@" + ip));
        }
    }

    public List<SessionState> snapshot() {
        List<SessionState> out = new ArrayList<>();
        synchronized (states) { for (Map<String, SessionState> m : states.values()) out.addAll(m.values()); }
        return out;
    }

    public int size() { synchronized (states) { return states.size(); } }
}
