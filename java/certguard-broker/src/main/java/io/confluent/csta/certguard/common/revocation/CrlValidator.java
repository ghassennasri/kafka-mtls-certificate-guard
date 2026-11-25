package io.confluent.csta.certguard.common.revocation;

import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.cert.CRLReason;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Cryptographic and semantic validation of a CRL against the authority it is supposed to come from.
 * Rules: DER/PEM parseable; issuer DN equals the configured issuer; signature verifies with the issuer public key;
 * thisUpdate not in the future (skew allowed); nextUpdate present and after now (else STALE); CRL number must not go
 * backwards for the same issuer (rollback protection); the issuer certificate must be allowed to sign CRLs.
 */
public final class CrlValidator {
    private static final String OID_CRL_NUMBER = "2.5.29.20";

    public static final class ValidatedCrl {
        public final X509CRL crl;
        public final BigInteger crlNumber;
        public final Instant thisUpdate;
        public final Instant nextUpdate;
        public final boolean stale;
        public final Map<BigInteger, RevocationSnapshot.RevokedEntry> revoked;

        ValidatedCrl(X509CRL crl, BigInteger crlNumber, Instant thisUpdate, Instant nextUpdate, boolean stale, Map<BigInteger, RevocationSnapshot.RevokedEntry> revoked) {
            this.crl = crl; this.crlNumber = crlNumber; this.thisUpdate = thisUpdate; this.nextUpdate = nextUpdate; this.stale = stale; this.revoked = revoked;
        }
    }

    public static final class CrlValidationException extends Exception {
        public final String code;
        public CrlValidationException(String code, String message) { super(code + ": " + message); this.code = code; }
    }

    private CrlValidator() {}

    public static X509CRL parse(byte[] bytes) throws CrlValidationException {
        try {
            return (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(new ByteArrayInputStream(bytes));
        } catch (Exception e) {
            throw new CrlValidationException("MALFORMED", e.toString());
        }
    }

    public static ValidatedCrl validate(byte[] bytes, X509Certificate issuer, BigInteger previousCrlNumber, Instant now, long clockSkewSeconds)
            throws CrlValidationException {
        X509CRL crl = parse(bytes);
        String expected = issuer.getSubjectX500Principal().getName(X500Principal.RFC2253);
        String actual = crl.getIssuerX500Principal().getName(X500Principal.RFC2253);
        if (!expected.equals(actual)) throw new CrlValidationException("WRONG_ISSUER", "CRL issuer " + actual + " != " + expected);
        boolean[] ku = issuer.getKeyUsage();
        if (ku != null && ku.length > 6 && !ku[6]) throw new CrlValidationException("ISSUER_CANNOT_SIGN_CRL", "issuer lacks cRLSign key usage");
        try {
            crl.verify(issuer.getPublicKey());
        } catch (Exception e) {
            throw new CrlValidationException("SIGNATURE_INVALID", e.toString());
        }
        Instant thisUpdate = crl.getThisUpdate().toInstant();
        Instant nextUpdate = crl.getNextUpdate() == null ? null : crl.getNextUpdate().toInstant();
        if (thisUpdate.isAfter(now.plusSeconds(clockSkewSeconds))) throw new CrlValidationException("NOT_YET_VALID", "thisUpdate " + thisUpdate + " is in the future");
        if (nextUpdate == null) throw new CrlValidationException("NO_NEXT_UPDATE", "CRL without nextUpdate cannot be assessed for freshness");
        BigInteger number = crlNumber(crl);
        if (previousCrlNumber != null && number != null && number.compareTo(previousCrlNumber) < 0)
            throw new CrlValidationException("ROLLBACK_REJECTED", "CRL number " + number + " < previously accepted " + previousCrlNumber);
        boolean stale = !nextUpdate.isAfter(now.minusSeconds(clockSkewSeconds));
        Map<BigInteger, RevocationSnapshot.RevokedEntry> revoked = new HashMap<>();
        if (crl.getRevokedCertificates() != null) {
            for (X509CRLEntry e : crl.getRevokedCertificates()) {
                CRLReason r = e.getRevocationReason();
                revoked.put(e.getSerialNumber(), new RevocationSnapshot.RevokedEntry(e.getSerialNumber(), e.getRevocationDate().toInstant(), r == null ? "unspecified" : r.name()));
            }
        }
        return new ValidatedCrl(crl, number, thisUpdate, nextUpdate, stale, revoked);
    }

    /** CRLNumber ::= INTEGER inside an OCTET STRING */
    public static BigInteger crlNumber(X509CRL crl) {
        byte[] ext = crl.getExtensionValue(OID_CRL_NUMBER);
        if (ext == null) return null;
        // ext = OCTET STRING { INTEGER }
        int p = 2; // skip 0x04 len (single byte lengths are enough for CRL numbers)
        if ((ext[1] & 0x80) != 0) p = 2 + (ext[1] & 0x7F);
        if (ext[p] != 0x02) return null;
        int len = ext[p + 1] & 0xFF;
        byte[] v = new byte[len];
        System.arraycopy(ext, p + 2, v, 0, len);
        return new BigInteger(v);
    }
}
