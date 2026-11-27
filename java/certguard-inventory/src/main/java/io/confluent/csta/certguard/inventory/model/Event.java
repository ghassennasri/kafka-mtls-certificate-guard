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
    public Observation observation;

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Node { public String id; public String fqdn; public String role; }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Source { public String ip; public Integer port; }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Tls { public String protocol; public String cipher; public String sessionId; public Boolean resumed; public Boolean handshakeObserved; }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Policy { public String version; public String mode; public String decision; public String rule; public List<String> expectedIps; }

    /** Set by the observation-only examples (examples/certificate-observability): which extension saw it, and the claimed identity. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Observation { public String component; public Boolean principalEventExpected; public String claimedPrincipal; public String claimedSubject; }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class ChainElement { public String subjectDn; public String issuerDn; public String serialNumber; public String fingerprintSha256; }

    public boolean isValid() {
        return eventId != null && !eventId.isBlank() && eventType != null && !eventType.isBlank() && timestamp != null;
    }

    /** Connections this event stands for. 0 is legitimate: a validation event whose connection a principal event reports. */
    public int effectiveCount() { return count == null || count < 0 ? 1 : count; }

    public String nodeFqdn() { return node == null ? null : node.fqdn; }

    public String sourceIp() { return source == null ? null : source.ip; }

    /**
     * The certificate was used on an accepted connection: AUTHENTICATED/HEARTBEAT (Certificate Guard), PRINCIPAL_RESOLVED
     * (observation-only principal builder), or a counted CERTIFICATE_VALIDATION_SUCCEEDED (observation-only SSL engine
     * factory deployed without the principal builder).
     */
    public boolean isUse() {
        return "AUTHENTICATED".equals(eventType) || "HEARTBEAT".equals(eventType) || "PRINCIPAL_RESOLVED".equals(eventType)
                || ("CERTIFICATE_VALIDATION_SUCCEEDED".equals(eventType) && effectiveCount() > 0);
    }

    /** Event types that count as a use in SQL (see {@link #isUse}). */
    public static final String USE_EVENT_SQL = "(event_type IN ('AUTHENTICATED','HEARTBEAT','PRINCIPAL_RESOLVED') OR (event_type = 'CERTIFICATE_VALIDATION_SUCCEEDED' AND count > 0))";

    /**
     * Principal the certificate is attributed to: the authenticated principal when there is one; for a certificate the
     * trusted CA accepted but whose principal nobody resolved (SSL engine factory example alone), the principal the
     * mapping rules give for its subject. A rejected certificate is never attributed.
     */
    public String attributedPrincipal() {
        if (principal != null) return principal;
        if ("CERTIFICATE_VALIDATION_SUCCEEDED".equals(eventType) && observation != null) return observation.claimedPrincipal;
        return null;
    }

    public String claimedPrincipal() { return observation == null ? null : observation.claimedPrincipal; }
}
