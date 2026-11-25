package io.confluent.csta.certguard.common.policy;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Date;

/** Minimal in-memory self-signed certificate builder (DER by hand, RSA/SHA-256) for tests without BouncyCastle. */
public final class TestCerts {
    public static X509Certificate selfSigned(String dn, long serial) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        byte[] name = x500(dn);
        long now = System.currentTimeMillis();
        byte[] validity = seq(utcTime(new Date(now - 60_000)), utcTime(new Date(now + 3600_000L * 24 * 30)));
        byte[] sigAlg = seq(oid("1.2.840.113549.1.1.11"), new byte[]{0x05, 0x00});
        byte[] tbs = seq(
                ctx0(integer(BigInteger.valueOf(2))),
                integer(BigInteger.valueOf(serial)),
                sigAlg, name, validity, name,
                kp.getPublic().getEncoded());
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(kp.getPrivate());
        s.update(tbs);
        byte[] sig = s.sign();
        byte[] bitString = tlv(0x03, concat(new byte[]{0}, sig));
        byte[] cert = seq(tbs, sigAlg, bitString);
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(cert));
    }

    private static byte[] x500(String dn) throws Exception { return new javax.security.auth.x500.X500Principal(dn).getEncoded(); }
    private static byte[] utcTime(Date d) {
        java.text.SimpleDateFormat f = new java.text.SimpleDateFormat("yyMMddHHmmss'Z'");
        f.setTimeZone(java.util.TimeZone.getTimeZone("UTC"));
        return tlv(0x17, f.format(d).getBytes());
    }
    private static byte[] integer(BigInteger v) { return tlv(0x02, v.toByteArray()); }
    private static byte[] ctx0(byte[] inner) { return tlv(0xA0, inner); }
    private static byte[] seq(byte[]... parts) { return tlv(0x30, concat(parts)); }
    private static byte[] oid(String s) {
        String[] p = s.split("\\.");
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        o.write(Integer.parseInt(p[0]) * 40 + Integer.parseInt(p[1]));
        for (int i = 2; i < p.length; i++) {
            long v = Long.parseLong(p[i]);
            byte[] enc = new byte[10]; int n = 0;
            do { enc[n++] = (byte) (v & 0x7F); v >>= 7; } while (v > 0);
            for (int j = n - 1; j >= 0; j--) o.write(enc[j] | (j > 0 ? 0x80 : 0));
        }
        return tlv(0x06, o.toByteArray());
    }
    private static byte[] tlv(int tag, byte[] content) {
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        o.write(tag);
        int len = content.length;
        if (len < 128) o.write(len);
        else if (len < 256) { o.write(0x81); o.write(len); }
        else { o.write(0x82); o.write(len >> 8); o.write(len & 0xFF); }
        o.write(content, 0, content.length);
        return o.toByteArray();
    }
    private static byte[] concat(byte[]... parts) {
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        for (byte[] p : parts) o.write(p, 0, p.length);
        return o.toByteArray();
    }
}
