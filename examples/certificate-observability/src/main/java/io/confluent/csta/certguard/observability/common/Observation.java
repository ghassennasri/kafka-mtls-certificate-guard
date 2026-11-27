package io.confluent.csta.certguard.observability.common;

import org.apache.kafka.common.security.ssl.SslPrincipalMapper;

import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * What an extension saw, captured on the Kafka network thread with as little work as possible: references and
 * strings only. Certificate parsing, hashing and JSON happen later on the exporter thread ({@link #toEvent}).
 */
public final class Observation {
    public enum Type {
        /** The native trust manager accepted the client certificate chain. The TLS handshake may still fail afterwards. */
        CERTIFICATE_VALIDATION_SUCCEEDED,
        /** The native trust manager rejected the client certificate chain: the TLS handshake fails. */
        CERTIFICATE_VALIDATION_FAILED,
        /** The TLS handshake completed and Kafka resolved the connection's principal. */
        PRINCIPAL_RESOLVED,
        /** Periodic state of the observation pipeline on one node. */
        EXTENSION_HEALTH
    }

    public static final String PRINCIPAL_BUILDER = "principal-builder";
    public static final String SSL_ENGINE_FACTORY = "ssl-engine-factory";

    public final Type type;
    public final Instant timestamp = Instant.now();
    public String component;
    public X509Certificate[] chain;
    public String principal;
    public SslPrincipalMapper mapper;       // to report the identity a rejected or not-yet-authenticated certificate claims
    public String sourceIp;
    public Integer sourcePort;
    public String listener;
    public String tlsProtocol;
    public String tlsCipher;
    public Boolean handshakeObserved;
    public String connectionId;
    public String outcome;
    public String reason;
    public boolean principalEventExpected;
    public long count = 1;
    public Map<String, Object> metrics;

    public Observation(Type type) { this.type = type; }

    /** Key under which identical rejections are merged (same certificate, address, listener and reason). */
    String failureKey() {
        String fp = chain == null || chain.length == 0 ? "-" : CertificateFacts.fingerprint(chain[0]);
        return fp + '|' + sourceIp + '|' + listener + '|' + reason;
    }

    /** The event in the format of docs/event-schema.md, with the observation-only additions documented in the example README. */
    public Map<String, Object> toEvent(ObservabilityConfig cfg) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("eventId", UUID.randomUUID().toString());
        m.put("eventType", type.name());
        m.put("timestamp", timestamp.toString());
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("id", cfg.nodeId);
        node.put("fqdn", cfg.nodeFqdn);
        node.put("role", cfg.nodeRole);
        m.put("node", node);
        if (type == Type.EXTENSION_HEALTH) {
            m.put("metrics", metrics);
            m.put("count", 1);
            return m;
        }
        m.put("listener", listener);
        m.put("principal", principal);                  // only set by PRINCIPAL_RESOLVED: an authenticated Kafka principal
        Map<String, Object> source = new LinkedHashMap<>();
        source.put("ip", sourceIp);
        source.put("port", sourcePort);
        m.put("source", source);
        Map<String, Object> tls = new LinkedHashMap<>();
        tls.put("protocol", tlsProtocol);
        tls.put("cipher", tlsCipher);
        tls.put("handshakeObserved", handshakeObserved);
        m.put("tls", tls);
        m.put("connectionId", connectionId);
        m.put("outcome", outcome);
        m.put("reason", reason);
        Map<String, Object> policy = new LinkedHashMap<>();
        policy.put("mode", "OBSERVATION_ONLY");         // no policy exists in this example: Kafka alone decides
        m.put("policy", policy);
        Map<String, Object> obs = new LinkedHashMap<>();
        obs.put("component", component);
        obs.put("principalEventExpected", principalEventExpected);
        if (chain != null && chain.length > 0) {
            String subject = CertificateFacts.subject(chain[0]);
            obs.put("claimedSubject", subject);
            if (principal == null && mapper != null) obs.put("claimedPrincipal", claimed(subject));
            m.put("certificate", CertificateFacts.describe(chain[0], cfg.includePem));
            m.put("chain", CertificateFacts.chain(chain));
        }
        m.put("observation", obs);
        m.put("count", count);
        return m;
    }

    /** What the configured ssl.principal.mapping.rules give for the subject: a claim, not an authenticated principal. */
    private String claimed(String subject) {
        try { return "User:" + mapper.getName(subject); } catch (Exception e) { return null; }
    }
}
