package io.confluent.csta.certguard.inventory.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.time.Instant;
import java.util.List;
import java.util.Locale;

/** Certificate metadata object from the event contract (public data only). */
@JsonIgnoreProperties(ignoreUnknown = true)
public class CertificateMeta {
    public String fingerprintSha256;
    public String publicKeyFingerprintSha256;
    public String publicKeyAlgorithm;
    public Integer publicKeySize;
    public String serialNumber;
    public String serialNumberHex;
    public String subjectDn;
    public String cn;
    public List<String> sans;
    public String issuerDn;
    public Instant notBefore;
    public Instant notAfter;
    public List<String> keyUsage;
    public List<String> extendedKeyUsage;
    public List<String> crlDistributionPoints;
    public List<String> ocspUrls;
    public List<String> caIssuersUrls;
    public String signatureAlgorithm;
    public Integer version;
    public String pem;

    public boolean isValid() { return fingerprintSha256 != null && !fingerprintSha256.isBlank(); }

    /** Fingerprints are normalised to lowercase hex without separators so the same certificate always maps to one row. */
    public String normalizedFingerprint() { return normalizeHex(fingerprintSha256); }

    public String normalizedPublicKeyFingerprint() { return normalizeHex(publicKeyFingerprintSha256); }

    public static String normalizeHex(String s) {
        if (s == null) return null;
        return s.replace(":", "").replace(" ", "").trim().toLowerCase(Locale.ROOT);
    }
}
