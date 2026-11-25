package io.confluent.csta.certguard.inventory.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.JsonNode;

import java.time.Instant;
import java.util.List;

/** Broker observation event as defined in docs/event-schema.md. */
@JsonIgnoreProperties(ignoreUnknown = true)
public class Event {
    public String eventId;
    public String eventType;
    public Instant timestamp;
    public Node node;
    public String listener;
    public String principal;
    public Source source;
    public Tls tls;
    public String connectionId;
    public String outcome;
    public String reason;
    public Policy policy;
    public CertificateMeta certificate;
    public List<ChainElement> chain;
    public JsonNode metrics;
    public Integer count;

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Node { public String id; public String fqdn; public String role; }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Source { public String ip; public Integer port; }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Tls { public String protocol; public String cipher; public String sessionId; public Boolean resumed; public Boolean handshakeObserved; }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Policy { public String version; public String mode; public String decision; public String rule; public List<String> expectedIps; }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class ChainElement { public String subjectDn; public String issuerDn; public String serialNumber; public String fingerprintSha256; }

    public boolean isValid() {
        return eventId != null && !eventId.isBlank() && eventType != null && !eventType.isBlank() && timestamp != null;
    }

    public int effectiveCount() { return count == null || count < 1 ? 1 : count; }

    public String nodeFqdn() { return node == null ? null : node.fqdn; }

    public String sourceIp() { return source == null ? null : source.ip; }

    public boolean isAuthenticatedOrHeartbeat() {
        return "AUTHENTICATED".equals(eventType) || "HEARTBEAT".equals(eventType);
    }
}
