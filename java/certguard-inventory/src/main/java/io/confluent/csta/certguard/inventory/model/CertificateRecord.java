package io.confluent.csta.certguard.inventory.model;

import java.time.Instant;

/** Projection of a certificates row used by the rule engine (kept free of JDBC so rules are unit-testable). */
public final class CertificateRecord {
    public String fingerprint;
    public String publicKeyFingerprint;
    public String principal;
    public String cn;
    public String issuerDn;
    public String serialNumber;
    public String certificateType = "UNKNOWN";
    public String lifecycleStatus = "ACTIVE";
    public Instant notBefore;
    public Instant notAfter;
    public Instant firstSeen;
    public Instant lastSeen;
    public Instant retiredAt;
    public String revocationStatus = "UNKNOWN";
    public Instant revocationDate;

    public static CertificateRecord of(String fingerprint, String principal, String cn) {
        CertificateRecord r = new CertificateRecord();
        r.fingerprint = fingerprint; r.principal = principal; r.cn = cn;
        return r;
    }

    public String rotationGroup() { return principal != null ? principal : "cn:" + cn; }

    public boolean isRetired() { return "RETIRED".equals(lifecycleStatus); }
}
