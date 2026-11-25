package io.confluent.csta.certguard.common.cert;

import java.math.BigInteger;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Public, non-sensitive description of an X.509 certificate presented to a Kafka node.
 * The SHA-256 fingerprint of the DER encoding is the primary identifier of a certificate in the inventory.
 * Nothing in this class refers to private material.
 */
public final class CertificateMetadata {
    public final String fingerprintSha256;
    public final String publicKeyFingerprintSha256;
    public final String publicKeyAlgorithm;
    public final int publicKeySize;
    public final BigInteger serialNumber;
    public final String subjectDn;
    public final String cn;
    public final List<String> sans;
    public final String issuerDn;
    public final Instant notBefore;
    public final Instant notAfter;
    public final List<String> keyUsage;
    public final List<String> extendedKeyUsage;
    public final List<String> crlDistributionPoints;
    public final List<String> ocspUrls;
    public final List<String> caIssuersUrls;
    public final String signatureAlgorithm;
    public final int version;
    public final String pem;

    CertificateMetadata(String fingerprintSha256, String publicKeyFingerprintSha256, String publicKeyAlgorithm, int publicKeySize,
                        BigInteger serialNumber, String subjectDn, String cn, List<String> sans, String issuerDn,
                        Instant notBefore, Instant notAfter, List<String> keyUsage, List<String> extendedKeyUsage,
                        List<String> crlDistributionPoints, List<String> ocspUrls, List<String> caIssuersUrls,
                        String signatureAlgorithm, int version, String pem) {
        this.fingerprintSha256 = fingerprintSha256;
        this.publicKeyFingerprintSha256 = publicKeyFingerprintSha256;
        this.publicKeyAlgorithm = publicKeyAlgorithm;
        this.publicKeySize = publicKeySize;
        this.serialNumber = serialNumber;
        this.subjectDn = subjectDn;
        this.cn = cn;
        this.sans = Collections.unmodifiableList(sans);
        this.issuerDn = issuerDn;
        this.notBefore = notBefore;
        this.notAfter = notAfter;
        this.keyUsage = Collections.unmodifiableList(keyUsage);
        this.extendedKeyUsage = Collections.unmodifiableList(extendedKeyUsage);
        this.crlDistributionPoints = Collections.unmodifiableList(crlDistributionPoints);
        this.ocspUrls = Collections.unmodifiableList(ocspUrls);
        this.caIssuersUrls = Collections.unmodifiableList(caIssuersUrls);
        this.signatureAlgorithm = signatureAlgorithm;
        this.version = version;
        this.pem = pem;
    }

    public String serialNumberHex() {
        String h = serialNumber.toString(16);
        return (h.length() % 2 == 1) ? "0" + h : h;
    }

    public boolean isExpiredAt(Instant now) { return now.isAfter(notAfter); }

    public boolean isNotYetValidAt(Instant now) { return now.isBefore(notBefore); }

    /** JSON-friendly map following docs/event-schema.md (optionally without the PEM to keep events small). */
    public Map<String, Object> toMap(boolean includePem) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("fingerprintSha256", fingerprintSha256);
        m.put("publicKeyFingerprintSha256", publicKeyFingerprintSha256);
        m.put("publicKeyAlgorithm", publicKeyAlgorithm);
        m.put("publicKeySize", publicKeySize);
        m.put("serialNumber", serialNumber.toString());
        m.put("serialNumberHex", serialNumberHex());
        m.put("subjectDn", subjectDn);
        m.put("cn", cn);
        m.put("sans", sans);
        m.put("issuerDn", issuerDn);
        m.put("notBefore", notBefore.toString());
        m.put("notAfter", notAfter.toString());
        m.put("keyUsage", keyUsage);
        m.put("extendedKeyUsage", extendedKeyUsage);
        m.put("crlDistributionPoints", crlDistributionPoints);
        m.put("ocspUrls", ocspUrls);
        m.put("caIssuersUrls", caIssuersUrls);
        m.put("signatureAlgorithm", signatureAlgorithm);
        m.put("version", version);
        if (includePem) m.put("pem", pem);
        return m;
    }

    public Map<String, Object> toChainEntry() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("subjectDn", subjectDn);
        m.put("issuerDn", issuerDn);
        m.put("serialNumber", serialNumber.toString());
        m.put("fingerprintSha256", fingerprintSha256);
        return m;
    }

    @Override
    public String toString() {
        return "cert{cn=" + cn + ", serial=" + serialNumber + ", fp=" + fingerprintSha256.substring(0, 16) + ", issuer=" + issuerDn + "}";
    }
}
