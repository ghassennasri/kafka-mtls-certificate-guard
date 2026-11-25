package io.confluent.csta.certguard.inventory.crl;

import io.confluent.csta.certguard.inventory.model.Dn;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.cert.CRLException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Set;

/**
 * Validates a fetched CRL independently of any Kafka/JVM revocation setting:
 * size limit, DER parsing, issuer signature, issuer DN, validity window and rollback protection.
 */
public final class CrlValidator {
    public static final String OK = "OK", SIGNATURE_INVALID = "SIGNATURE_INVALID", STALE = "STALE", TOO_LARGE = "TOO_LARGE",
            ERROR = "ERROR", ROLLBACK_REJECTED = "ROLLBACK_REJECTED", WRONG_ISSUER = "WRONG_ISSUER", NOT_YET_VALID = "NOT_YET_VALID", TIMEOUT = "TIMEOUT";
    /** Clock skew tolerated for thisUpdate slightly in the future. */
    static final long SKEW_SECONDS = 300;
    private static final String CRL_NUMBER_OID = "2.5.29.20";

    private CrlValidator() { }

    /** A CRL that passed validation; the monitor keeps the last one per issuer. */
    public static final class AcceptedCrl {
        public final X509CRL crl;
        public final byte[] der;
        public final String issuerDn;
        public final BigInteger crlNumber;
        public final Instant thisUpdate;
        public final Instant nextUpdate;
        public final int revokedCount;
        public final Instant acceptedAt;

        public AcceptedCrl(X509CRL crl, byte[] der, String issuerDn, BigInteger crlNumber, Instant thisUpdate, Instant nextUpdate, int revokedCount, Instant acceptedAt) {
            this.crl = crl; this.der = der; this.issuerDn = issuerDn; this.crlNumber = crlNumber; this.thisUpdate = thisUpdate; this.nextUpdate = nextUpdate;
            this.revokedCount = revokedCount; this.acceptedAt = acceptedAt;
        }

        public boolean isFresh(Instant now) { return nextUpdate != null && nextUpdate.isAfter(now); }

        /** Revocation entry for a serial (decimal or hex text), or null when not revoked. */
        public X509CRLEntry entryFor(String serialDecimal, String serialHex) {
            BigInteger serial = parseSerial(serialDecimal, serialHex);
            return serial == null ? null : crl.getRevokedCertificate(serial);
        }
    }

    public static final class Result {
        public final String outcome;
        public final String error;
        public final X509CRL crl;
        public final BigInteger crlNumber;
        public final Instant thisUpdate;
        public final Instant nextUpdate;
        public final Integer revokedCount;

        Result(String outcome, String error, X509CRL crl, BigInteger crlNumber, Instant thisUpdate, Instant nextUpdate, Integer revokedCount) {
            this.outcome = outcome; this.error = error; this.crl = crl; this.crlNumber = crlNumber; this.thisUpdate = thisUpdate; this.nextUpdate = nextUpdate; this.revokedCount = revokedCount;
        }

        public boolean ok() { return OK.equals(outcome); }

        static Result fail(String outcome, String error) { return new Result(outcome, error, null, null, null, null, null); }

        static Result fail(String outcome, String error, X509CRL crl, BigInteger n, Instant tu, Instant nu, Integer rc) { return new Result(outcome, error, crl, n, tu, nu, rc); }

        @Override public String toString() { return outcome + (error == null ? "" : " (" + error + ")"); }
    }

    public static Result validate(byte[] der, X509Certificate issuerCert, String expectedIssuerDn, AcceptedCrl lastAccepted, Instant now, long maxBytes) {
        if (der == null || der.length == 0) return Result.fail(ERROR, "empty CRL body");
        if (der.length > maxBytes) return Result.fail(TOO_LARGE, "CRL size " + der.length + " exceeds limit " + maxBytes);
        if (issuerCert == null) return Result.fail(ERROR, "issuer certificate not available");

        X509CRL crl;
        try {
            crl = (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(new ByteArrayInputStream(der));
        } catch (CRLException | ClassCastException e) {
            return Result.fail(ERROR, "CRL parse failed: " + e.getMessage());
        } catch (GeneralSecurityException e) {
            return Result.fail(ERROR, "CRL parse failed: " + e);
        }
        if (crl == null) return Result.fail(ERROR, "CRL parse produced nothing");

        try {
            crl.verify(issuerCert.getPublicKey());
        } catch (GeneralSecurityException e) {
            return Result.fail(SIGNATURE_INVALID, "CRL signature verification failed with issuer key: " + e.getClass().getSimpleName());
        }

        if (!Dn.equal(crl.getIssuerX500Principal(), expectedIssuerDn)) {
            return Result.fail(WRONG_ISSUER, "CRL issuer '" + crl.getIssuerX500Principal().getName() + "' does not match configured issuer '" + expectedIssuerDn + "'");
        }
        if (!crl.getIssuerX500Principal().equals(issuerCert.getSubjectX500Principal())) {
            return Result.fail(WRONG_ISSUER, "CRL issuer does not match the subject of the configured issuer certificate");
        }

        BigInteger number = crlNumber(crl);
        Instant thisUpdate = crl.getThisUpdate() == null ? null : crl.getThisUpdate().toInstant();
        Instant nextUpdate = crl.getNextUpdate() == null ? null : crl.getNextUpdate().toInstant();
        Set<? extends X509CRLEntry> entries = crl.getRevokedCertificates();
        int revoked = entries == null ? 0 : entries.size();

        if (thisUpdate == null) return Result.fail(ERROR, "CRL has no thisUpdate", crl, number, null, nextUpdate, revoked);
        if (thisUpdate.isAfter(now.plusSeconds(SKEW_SECONDS))) return Result.fail(NOT_YET_VALID, "thisUpdate " + thisUpdate + " is in the future", crl, number, thisUpdate, nextUpdate, revoked);
        if (nextUpdate == null) return Result.fail(STALE, "CRL has no nextUpdate; freshness cannot be established", crl, number, thisUpdate, null, revoked);
        if (!nextUpdate.isAfter(now)) return Result.fail(STALE, "nextUpdate " + nextUpdate + " has passed", crl, number, thisUpdate, nextUpdate, revoked);

        if (lastAccepted != null) {
            if (number != null && lastAccepted.crlNumber != null && number.compareTo(lastAccepted.crlNumber) < 0)
                return Result.fail(ROLLBACK_REJECTED, "CRL number " + number + " is lower than last accepted " + lastAccepted.crlNumber, crl, number, thisUpdate, nextUpdate, revoked);
            if (lastAccepted.thisUpdate != null && thisUpdate.isBefore(lastAccepted.thisUpdate))
                return Result.fail(ROLLBACK_REJECTED, "thisUpdate " + thisUpdate + " is older than last accepted " + lastAccepted.thisUpdate, crl, number, thisUpdate, nextUpdate, revoked);
        }
        return new Result(OK, null, crl, number, thisUpdate, nextUpdate, revoked);
    }

    /** Parses the CRLNumber extension (OCTET STRING wrapping an INTEGER); null when absent. */
    public static BigInteger crlNumber(X509CRL crl) {
        byte[] ext = crl.getExtensionValue(CRL_NUMBER_OID);
        if (ext == null) return null;
        try {
            byte[] inner = derContent(ext, 0x04);
            byte[] value = derContent(inner, 0x02);
            return new BigInteger(value);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Returns the content octets of a DER TLV with the expected tag (handles short and long length forms). */
    static byte[] derContent(byte[] tlv, int expectedTag) {
        if (tlv.length < 2 || (tlv[0] & 0xFF) != expectedTag) throw new IllegalArgumentException("unexpected DER tag");
        int len = tlv[1] & 0xFF, off = 2;
        if (len > 0x80) {
            int n = len - 0x80;
            if (n > 4 || tlv.length < 2 + n) throw new IllegalArgumentException("bad DER length");
            len = 0;
            for (int i = 0; i < n; i++) len = (len << 8) | (tlv[2 + i] & 0xFF);
            off = 2 + n;
        } else if (len == 0x80) {
            throw new IllegalArgumentException("indefinite DER length");
        }
        if (off + len > tlv.length) throw new IllegalArgumentException("truncated DER");
        byte[] out = new byte[len];
        System.arraycopy(tlv, off, out, 0, len);
        return out;
    }

    public static BigInteger parseSerial(String decimal, String hex) {
        try { if (decimal != null && !decimal.isBlank()) return new BigInteger(decimal.trim()); } catch (NumberFormatException ignored) { }
        try { if (hex != null && !hex.isBlank()) return new BigInteger(hex.replace(":", "").trim(), 16); } catch (NumberFormatException ignored) { }
        return null;
    }
}
