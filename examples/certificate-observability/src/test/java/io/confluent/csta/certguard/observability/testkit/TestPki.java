package io.confluent.csta.certguard.observability.testkit;

import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/** In-memory test PKI (RSA 2048, SHA-256, X.509 v3 encoded by hand): CAs, intermediates, leaves, PKCS12 stores. */
public final class TestPki {
    public static final String PASSWORD = "test-only-password";
    private static final SecureRandom RANDOM = new SecureRandom();

    public static final class Issued {
        public final KeyPair keys;
        public final X509Certificate cert;
        public final Issued issuer;
        Issued(KeyPair keys, X509Certificate cert, Issued issuer) { this.keys = keys; this.cert = cert; this.issuer = issuer; }
        public String dn() { return cert.getSubjectX500Principal().getName(); }
    }

    private TestPki() {}

    public static Issued ca(String dn) throws Exception {
        KeyPair kp = rsa();
        Instant now = Instant.now();
        return new Issued(kp, sign(dn, dn, kp, kp, now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(3650)), true, null), null);
    }

    public static Issued intermediate(String dn, Issued issuer, boolean markedAsCa) throws Exception {
        KeyPair kp = rsa();
        Instant now = Instant.now();
        return new Issued(kp, sign(dn, issuer.dn(), kp, issuer.keys, now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(1000)), markedAsCa, null), issuer);
    }

    public static Issued leaf(String cn, Issued issuer) throws Exception {
        Instant now = Instant.now();
        return leaf(cn, issuer, now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(365)));
    }

    public static Issued leaf(String cn, Issued issuer, Instant notBefore, Instant notAfter) throws Exception {
        KeyPair kp = rsa();
        String dn = "CN=" + cn + ",O=Example Corp,C=EU";
        return new Issued(kp, sign(dn, issuer.dn(), kp, issuer.keys, notBefore, notAfter, false, cn + ".example.test"), issuer);
    }

    /** PKCS12 keystore holding the key and the given chain (leaf first). */
    public static Path keystore(Path dir, String name, KeyPair keys, X509Certificate... chain) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("key", keys.getPrivate(), PASSWORD.toCharArray(), chain);
        return store(ks, dir.resolve(name + ".p12"));
    }

    /** PKCS12 truststore holding the given trust anchors. */
    public static Path truststore(Path dir, String name, X509Certificate... anchors) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        for (int i = 0; i < anchors.length; i++) ks.setCertificateEntry("ca" + i, anchors[i]);
        return store(ks, dir.resolve(name + ".p12"));
    }

    public static KeyStore load(Path p) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(p)) { ks.load(in, PASSWORD.toCharArray()); }
        return ks;
    }

    private static Path store(KeyStore ks, Path p) throws Exception {
        try (OutputStream out = Files.newOutputStream(p)) { ks.store(out, PASSWORD.toCharArray()); }
        return p;
    }

    private static KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }

    private static X509Certificate sign(String subject, String issuer, KeyPair subjectKeys, KeyPair issuerKeys, Instant notBefore, Instant notAfter,
                                        boolean ca, String dnsName) throws Exception {
        byte[] sigAlg = seq(oid("1.2.840.113549.1.1.11"), new byte[]{0x05, 0x00});
        List<byte[]> exts = new ArrayList<>();
        exts.add(ext("2.5.29.19", true, ca ? seq(new byte[]{0x01, 0x01, (byte) 0xFF}) : seq()));                       // basicConstraints
        exts.add(ext("2.5.29.15", true, ca ? new byte[]{0x03, 0x02, 0x01, 0x06} : new byte[]{0x03, 0x02, 0x05, (byte) 0xA0})); // keyUsage
        if (!ca) {
            exts.add(ext("2.5.29.37", false, seq(oid("1.3.6.1.5.5.7.3.1"), oid("1.3.6.1.5.5.7.3.2"))));                // EKU server+client
            if (dnsName != null) exts.add(ext("2.5.29.17", false, seq(tlv(0x82, dnsName.getBytes()))));                  // SAN DNS
        }
        byte[] tbs = seq(
                tlv(0xA0, integer(BigInteger.valueOf(2))),
                integer(new BigInteger(63, RANDOM).add(BigInteger.ONE)),
                sigAlg,
                new X500Principal(issuer).getEncoded(),
                seq(time(notBefore), time(notAfter)),
                new X500Principal(subject).getEncoded(),
                subjectKeys.getPublic().getEncoded(),
                tlv(0xA3, seq(exts.toArray(new byte[0][]))));
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(issuerKeys.getPrivate());
        s.update(tbs);
        byte[] cert = seq(tbs, sigAlg, tlv(0x03, concat(new byte[]{0}, s.sign())));
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(cert));
    }

    private static byte[] ext(String oid, boolean critical, byte[] value) {
        return critical ? seq(oid(oid), new byte[]{0x01, 0x01, (byte) 0xFF}, tlv(0x04, value)) : seq(oid(oid), tlv(0x04, value));
    }

    private static byte[] time(Instant t) {
        return tlv(0x17, DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC).format(t).getBytes());
    }

    private static byte[] integer(BigInteger v) { return tlv(0x02, v.toByteArray()); }

    private static byte[] seq(byte[]... parts) { return tlv(0x30, concat(parts)); }

    private static byte[] oid(String s) {
        String[] p = s.split("\\.");
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(Integer.parseInt(p[0]) * 40 + Integer.parseInt(p[1]));
        for (int i = 2; i < p.length; i++) {
            long v = Long.parseLong(p[i]);
            byte[] enc = new byte[10];
            int n = 0;
            do { enc[n++] = (byte) (v & 0x7F); v >>= 7; } while (v > 0);
            for (int j = n - 1; j >= 0; j--) o.write(enc[j] | (j > 0 ? 0x80 : 0));
        }
        return tlv(0x06, o.toByteArray());
    }

    private static byte[] tlv(int tag, byte[] content) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        int len = content.length;
        if (len < 0x80) o.write(len);
        else if (len < 0x100) { o.write(0x81); o.write(len); }
        else if (len < 0x10000) { o.write(0x82); o.write(len >> 8); o.write(len & 0xFF); }
        else { o.write(0x83); o.write(len >> 16); o.write((len >> 8) & 0xFF); o.write(len & 0xFF); }
        o.writeBytes(content);
        return o.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (byte[] p : parts) o.writeBytes(p);
        return o.toByteArray();
    }

    public static Certificate[] chain(Issued leaf, boolean includeIntermediates) {
        List<Certificate> out = new ArrayList<>();
        out.add(leaf.cert);
        if (includeIntermediates) for (Issued i = leaf.issuer; i != null && i.issuer != null; i = i.issuer) out.add(i.cert);
        return out.toArray(new Certificate[0]);
    }
}
