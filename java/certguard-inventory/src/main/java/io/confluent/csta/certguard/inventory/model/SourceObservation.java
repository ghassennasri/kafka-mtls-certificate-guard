package io.confluent.csta.certguard.inventory.model;

import java.time.Instant;

/** Projection of a certificate_sources row (where a certificate was presented from). */
public final class SourceObservation {
    public String fingerprint;
    public String sourceIp;
    public String nodeFqdn;
    public String listener;
    public Instant firstSeen;
    public Instant lastSeen;
    public long observationCount;

    public SourceObservation() { }

    public SourceObservation(String fingerprint, String sourceIp, String nodeFqdn, String listener, Instant lastSeen) {
        this.fingerprint = fingerprint; this.sourceIp = sourceIp; this.nodeFqdn = nodeFqdn; this.listener = listener;
        this.firstSeen = lastSeen; this.lastSeen = lastSeen; this.observationCount = 1;
    }
}
