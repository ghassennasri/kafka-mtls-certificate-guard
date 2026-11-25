package io.confluent.csta.certguard.inventory.crl;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.cert.CRLReason;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Uses a small test PKI generated with OpenSSL by src/test/resources/pki/gen.sh into target/test-classes/pki/fixtures. */
class CrlValidatorTest {
    static final String APP_DN = "CN=Example Test App CA,O=Example Corp,C=EU";
    static final long MAX = 1_572_864L;
    /** gen.sh issues the fixtures with a 10-year validity when the tests run, so the current time is inside it. */
    static final Instant NOW = Instant.now();

    static X509Certificate appCa, otherCa, clientRevoked, clientValid;
    static byte[] crl1, crl2, otherCrl;

    @BeforeAll
    static void load() throws Exception {
        appCa = cert("app-ca.crt"); otherCa = cert("other-ca.crt"); clientRevoked = cert("client-revoked.crt"); clientValid = cert("client-valid.crt");
        crl1 = bytes("app-ca-1.crl"); crl2 = bytes("app-ca-2.crl"); otherCrl = bytes("other-ca-1.crl");
    }

    @Test
    void validCrlIsAcceptedAndRevokedSerialIsFound() {
        CrlValidator.Result r = CrlValidator.validate(crl2, appCa, APP_DN, null, NOW, MAX);
        assertTrue(r.ok(), r.toString());
        assertEquals(BigInteger.valueOf(2), r.crlNumber);
        assertEquals(1, r.revokedCount);
        assertNotNull(r.thisUpdate);
        assertTrue(r.nextUpdate.isAfter(NOW));

        CrlValidator.AcceptedCrl accepted = new CrlValidator.AcceptedCrl(r.crl, crl2, APP_DN, r.crlNumber, r.thisUpdate, r.nextUpdate, r.revokedCount, NOW);
        X509CRLEntry e = accepted.entryFor(clientRevoked.getSerialNumber().toString(), null);
        assertNotNull(e, "serial 1001 must be revoked");
        assertEquals(CRLReason.KEY_COMPROMISE, e.getRevocationReason());
        assertEquals("1001", clientRevoked.getSerialNumber().toString());
        assertNull(accepted.entryFor(clientValid.getSerialNumber().toString(), null), "serial 1002 must not be revoked");
        // hex fallback when the decimal serial is absent
        assertNotNull(accepted.entryFor(null, "03e9"));
    }

    @Test
    void firstCrlHasNoRevocations() {
        CrlValidator.Result r = CrlValidator.validate(crl1, appCa, APP_DN, null, NOW, MAX);
        assertTrue(r.ok(), r.toString());
        assertEquals(BigInteger.ONE, r.crlNumber);
        assertEquals(0, r.revokedCount);
    }

    @Test
    void wrongConfiguredIssuerDnIsRejected() {
        CrlValidator.Result r = CrlValidator.validate(crl2, appCa, "CN=Someone Else,O=Example Corp,C=EU", null, NOW, MAX);
        assertEquals(CrlValidator.WRONG_ISSUER, r.outcome, r.toString());
    }

    @Test
    void crlSignedByAnotherCaIsRejectedAsBadSignature() {
        CrlValidator.Result r = CrlValidator.validate(otherCrl, appCa, APP_DN, null, NOW, MAX);
        assertEquals(CrlValidator.SIGNATURE_INVALID, r.outcome, r.toString());
    }

    @Test
    void tamperedSignatureIsRejected() {
        byte[] tampered = crl2.clone();
        tampered[tampered.length - 1] ^= 0x01; // last byte of the signature BIT STRING
        CrlValidator.Result r = CrlValidator.validate(tampered, appCa, APP_DN, null, NOW, MAX);
        assertEquals(CrlValidator.SIGNATURE_INVALID, r.outcome, r.toString());
    }

    @Test
    void tamperedBodyIsRejected() {
        byte[] tampered = crl2.clone();
        tampered[40] ^= 0x01; // inside the TBS part: signature no longer matches (or parsing fails)
        CrlValidator.Result r = CrlValidator.validate(tampered, appCa, APP_DN, null, NOW, MAX);
        assertFalse(r.ok(), r.toString());
        assertTrue(r.outcome.equals(CrlValidator.SIGNATURE_INVALID) || r.outcome.equals(CrlValidator.ERROR) || r.outcome.equals(CrlValidator.WRONG_ISSUER), r.toString());
    }

    @Test
    void expiredCrlIsStale() {
        Instant afterNextUpdate = NOW.plus(java.time.Duration.ofDays(3651));   // past the 10-year nextUpdate
        CrlValidator.Result r = CrlValidator.validate(crl2, appCa, APP_DN, null, afterNextUpdate, MAX);
        assertEquals(CrlValidator.STALE, r.outcome, r.toString());
        assertNotNull(r.nextUpdate, "stale result still exposes the parsed dates");
    }

    @Test
    void crlFromTheFutureIsNotYetValid() {
        CrlValidator.Result r = CrlValidator.validate(crl2, appCa, APP_DN, null, Instant.parse("2000-01-01T00:00:00Z"), MAX);
        assertEquals(CrlValidator.NOT_YET_VALID, r.outcome, r.toString());
    }

    @Test
    void oversizedCrlIsRejectedBeforeParsing() {
        CrlValidator.Result r = CrlValidator.validate(crl2, appCa, APP_DN, null, NOW, 100);
        assertEquals(CrlValidator.TOO_LARGE, r.outcome, r.toString());
    }

    @Test
    void rollbackToLowerCrlNumberIsRejected() {
        CrlValidator.Result two = CrlValidator.validate(crl2, appCa, APP_DN, null, NOW, MAX);
        CrlValidator.AcceptedCrl last = new CrlValidator.AcceptedCrl(two.crl, crl2, APP_DN, two.crlNumber, two.thisUpdate, two.nextUpdate, two.revokedCount, NOW);
        CrlValidator.Result one = CrlValidator.validate(crl1, appCa, APP_DN, last, NOW, MAX);
        assertEquals(CrlValidator.ROLLBACK_REJECTED, one.outcome, one.toString());
        // the same CRL served again is accepted (idempotent refresh)
        assertTrue(CrlValidator.validate(crl2, appCa, APP_DN, last, NOW, MAX).ok());
    }

    @Test
    void olderThisUpdateIsRejectedEvenWithoutCrlNumber() throws Exception {
        CrlValidator.Result two = CrlValidator.validate(crl2, appCa, APP_DN, null, NOW, MAX);
        CrlValidator.AcceptedCrl last = new CrlValidator.AcceptedCrl(two.crl, crl2, APP_DN, null, two.thisUpdate.plusSeconds(3600), two.nextUpdate, two.revokedCount, NOW);
        CrlValidator.Result r = CrlValidator.validate(crl2, appCa, APP_DN, last, NOW, MAX);
        assertEquals(CrlValidator.ROLLBACK_REJECTED, r.outcome, r.toString());
    }

    @Test
    void garbageIsAnError() {
        assertEquals(CrlValidator.ERROR, CrlValidator.validate(new byte[]{1, 2, 3, 4}, appCa, APP_DN, null, NOW, MAX).outcome);
        assertEquals(CrlValidator.ERROR, CrlValidator.validate(new byte[0], appCa, APP_DN, null, NOW, MAX).outcome);
        assertEquals(CrlValidator.ERROR, CrlValidator.validate(crl2, null, APP_DN, null, NOW, MAX).outcome);
    }

    @Test
    void derLongFormLengthIsParsed() {
        byte[] content = new byte[300];
        byte[] tlv = new byte[304];
        tlv[0] = 0x04; tlv[1] = (byte) 0x82; tlv[2] = 0x01; tlv[3] = 0x2C; // 300 = 0x012C
        System.arraycopy(content, 0, tlv, 4, 300);
        assertEquals(300, CrlValidator.derContent(tlv, 0x04).length);
        assertEquals(new BigInteger("1001"), CrlValidator.parseSerial("1001", null));
        assertEquals(new BigInteger("1001"), CrlValidator.parseSerial(null, "03:E9"));
        assertNull(CrlValidator.parseSerial("not-a-number", "zz"));
    }

    // ------------------------------------------------------------------ helpers

    static byte[] bytes(String name) throws IOException {
        java.nio.file.Path dir = java.nio.file.Path.of("target", "test-classes", "pki", "fixtures");
        java.nio.file.Path f = dir.resolve(name);
        if (!java.nio.file.Files.exists(f)) generateFixtures(dir);
        if (!java.nio.file.Files.exists(f)) throw new IOException("missing fixture " + name + " (run src/test/resources/pki/gen.sh)");
        return java.nio.file.Files.readAllBytes(f);
    }

    /** The test certificates and CRLs are generated when the tests run, so none is stored in the repository. */
    static synchronized void generateFixtures(java.nio.file.Path dir) throws IOException {
        java.nio.file.Path script = java.nio.file.Path.of("src", "test", "resources", "pki", "gen.sh").toAbsolutePath();
        ProcessBuilder pb = new ProcessBuilder("bash", script.toString());
        pb.environment().put("FIXTURES_OUT", dir.toAbsolutePath().toString());
        pb.redirectErrorStream(true);
        try {
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes());
            if (p.waitFor() != 0) throw new IOException("fixture generation failed: " + out);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        }
    }

    static X509Certificate cert(String name) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(bytes(name)));
    }
}
