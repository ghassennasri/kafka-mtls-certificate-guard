package io.confluent.csta.certguard.common.audit;

import io.confluent.csta.certguard.common.cert.CertificateMetadata;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Event emitted by the broker extension; the format is described in docs/event-schema.md. Serialised as a plain map to avoid Jackson annotations. */
public final class ObservationEvent {
    public enum Type { AUTHENTICATED, REJECTED, HEARTBEAT, POLICY_DECISION, EXTENSION_HEALTH, CONNECTION_CLOSED }
    public enum Outcome { ACCEPTED, REJECTED, DENIED_POLICY, ALLOWED_POLICY, CLOSED }

    public final String eventId = UUID.randomUUID().toString();
    public final Type type;
    public final Instant timestamp = Instant.now();
    public String nodeId;
    public String nodeFqdn;
    public String nodeRole;
    public String listener;
    public String principal;
    public String sourceIp;
    public Integer sourcePort;
    public String tlsProtocol;
    public String tlsCipher;
    public String tlsSessionId;
    public Boolean tlsResumed;
    public boolean handshakeObserved;
    public String connectionId;
    public Outcome outcome;
    public String reason;
    public String policyVersion;
    public String policyMode;
    public String policyDecision;
    public String policyRule;
    public List<String> expectedIps;
    public CertificateMetadata certificate;
    public List<CertificateMetadata> chain;
    public Map<String, Object> metrics;
    public long count = 1;

    public ObservationEvent(Type type) { this.type = type; }

    public Map<String, Object> toMap(boolean includePem) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("eventId", eventId);
        m.put("eventType", type.name());
        m.put("timestamp", timestamp.toString());
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("id", nodeId); node.put("fqdn", nodeFqdn); node.put("role", nodeRole);
        m.put("node", node);
        m.put("listener", listener);
        m.put("principal", principal);
        Map<String, Object> src = new LinkedHashMap<>();
        src.put("ip", sourceIp); src.put("port", sourcePort);
        m.put("source", src);
        Map<String, Object> tls = new LinkedHashMap<>();
        tls.put("protocol", tlsProtocol); tls.put("cipher", tlsCipher); tls.put("sessionId", tlsSessionId);
        tls.put("resumed", tlsResumed); tls.put("handshakeObserved", handshakeObserved);
        m.put("tls", tls);
        m.put("connectionId", connectionId);
        m.put("outcome", outcome == null ? null : outcome.name());
        m.put("reason", reason);
        Map<String, Object> policy = new LinkedHashMap<>();
        policy.put("version", policyVersion); policy.put("mode", policyMode); policy.put("decision", policyDecision);
        policy.put("rule", policyRule); policy.put("expectedIps", expectedIps);
        m.put("policy", policy);
        if (certificate != null) m.put("certificate", certificate.toMap(includePem));
        if (chain != null) {
            List<Map<String, Object>> c = new ArrayList<>();
            for (CertificateMetadata cm : chain) c.add(cm.toChainEntry());
            m.put("chain", c);
        }
        if (metrics != null) m.put("metrics", metrics);
        m.put("count", count);
        return m;
    }
}
