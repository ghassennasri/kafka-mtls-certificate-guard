package io.confluent.csta.certguard.observability.common;

import javax.security.auth.x500.X500Principal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Public facts about an X.509 certificate, in the "certificate" format of docs/event-schema.md, read with JDK APIs
 * only. Called on the exporter thread, never on a Kafka network thread. Nothing here touches private material.
 */
public final class CertificateFacts {
    private static final Pattern CN = Pattern.compile("(?:^|,)CN=([^,]+)");
    private static final String OID_CRL_DP = "2.5.29.31";
    private static final String OID_AIA = "1.3.6.1.5.5.7.1.1";
    private static final String OID_OCSP = "1.3.6.1.5.5.7.48.1";
    private static final String OID_CA_ISSUERS = "1.3.6.1.5.5.7.48.2";
    private static final String[] KEY_USAGE = {"digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
            "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"};
    private static final Map<String, String> EKU = Map.of("1.3.6.1.5.5.7.3.1", "serverAuth", "1.3.6.1.5.5.7.3.2", "clientAuth",
            "1.3.6.1.5.5.7.3.3", "codeSigning", "1.3.6.1.5.5.7.3.4", "emailProtection", "2.5.29.37.0", "anyExtendedKeyUsage");

    private CertificateFacts() {}

    /** SHA-256 of the DER encoding, lower-case hex: the certificate's key in the inventory. */
    public static String fingerprint(X509Certificate cert) {
        try { return hex(sha256(cert.getEncoded())); } catch (CertificateEncodingException e) { throw new IllegalArgumentException(e); }
    }

    public static String subject(X509Certificate cert) { return cert.getSubjectX500Principal().getName(X500Principal.RFC2253); }

    public static String cn(String rfc2253) {
        if (rfc2253 == null) return null;
        Matcher m = CN.matcher(rfc2253);
        return m.find() ? m.group(1) : null;
    }

    /** Full description of the leaf certificate. */
    public static Map<String, Object> describe(X509Certificate cert, boolean includePem) {
        byte[] der;
        try { der = cert.getEncoded(); } catch (CertificateEncodingException e) { throw new IllegalArgumentException(e); }
        PublicKey pk = cert.getPublicKey();
        String subject = subject(cert);
        String serialHex = cert.getSerialNumber().toString(16);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("fingerprintSha256", hex(sha256(der)));
        m.put("publicKeyFingerprintSha256", hex(sha256(pk.getEncoded())));
        m.put("publicKeyAlgorithm", pk.getAlgorithm());
        m.put("publicKeySize", keySize(pk));
        m.put("serialNumber", cert.getSerialNumber().toString());
        m.put("serialNumberHex", serialHex.length() % 2 == 1 ? "0" + serialHex : serialHex);
        m.put("subjectDn", subject);
        m.put("cn", cn(subject));
        m.put("sans", sans(cert));
        m.put("issuerDn", cert.getIssuerX500Principal().getName(X500Principal.RFC2253));
        m.put("notBefore", cert.getNotBefore().toInstant().toString());
        m.put("notAfter", cert.getNotAfter().toInstant().toString());
        m.put("keyUsage", keyUsage(cert));
        m.put("extendedKeyUsage", extendedKeyUsage(cert));
        m.put("crlDistributionPoints", crlDistributionPoints(cert));
        m.put("ocspUrls", accessUrls(cert, OID_OCSP));
        m.put("caIssuersUrls", accessUrls(cert, OID_CA_ISSUERS));
        m.put("signatureAlgorithm", cert.getSigAlgName());
        m.put("version", cert.getVersion());
        if (includePem) m.put("pem", pem(der));
        return m;
    }

    /** Short description of each certificate of the presented chain (leaf first, as the peer sent it). */
    public static List<Map<String, Object>> chain(X509Certificate[] chain) {
        List<Map<String, Object>> out = new ArrayList<>(chain.length);
        for (X509Certificate c : chain) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("subjectDn", subject(c));
            m.put("issuerDn", c.getIssuerX500Principal().getName(X500Principal.RFC2253));
            m.put("serialNumber", c.getSerialNumber().toString());
            m.put("fingerprintSha256", fingerprint(c));
            out.add(m);
        }
        return out;
    }

    static byte[] sha256(byte[] data) {
        try { return MessageDigest.getInstance("SHA-256").digest(data); } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(Character.forDigit((x >> 4) & 0xF, 16)).append(Character.forDigit(x & 0xF, 16));
        return sb.toString();
    }

    private static int keySize(PublicKey pk) {
        if (pk instanceof RSAPublicKey) return ((RSAPublicKey) pk).getModulus().bitLength();
        if (pk instanceof ECPublicKey) return ((ECPublicKey) pk).getParams().getCurve().getField().getFieldSize();
        return -1;
    }

    private static String pem(byte[] der) {
        String b64 = Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder("-----BEGIN CERTIFICATE-----\n");
        for (int i = 0; i < b64.length(); i += 64) sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
        return sb.append("-----END CERTIFICATE-----\n").toString();
    }

    private static List<String> sans(X509Certificate cert) {
        List<String> out = new ArrayList<>();
        try {
            Collection<List<?>> alt = cert.getSubjectAlternativeNames();
            if (alt == null) return out;
            for (List<?> e : alt) {
                int type = (Integer) e.get(0);
                String prefix = type == 1 ? "EMAIL:" : type == 2 ? "DNS:" : type == 6 ? "URI:" : type == 7 ? "IP:" : "OTHER(" + type + "):";
                Object v = e.get(1);
                out.add(prefix + (v instanceof byte[] ? hex((byte[]) v) : String.valueOf(v)));
            }
        } catch (CertificateParsingException e) {
            out.add("UNPARSEABLE");
        }
        return out;
    }

    private static List<String> keyUsage(X509Certificate cert) {
        List<String> out = new ArrayList<>();
        boolean[] ku = cert.getKeyUsage();
        if (ku != null) for (int i = 0; i < ku.length && i < KEY_USAGE.length; i++) if (ku[i]) out.add(KEY_USAGE[i]);
        return out;
    }

    private static List<String> extendedKeyUsage(X509Certificate cert) {
        List<String> out = new ArrayList<>();
        try {
            List<String> eku = cert.getExtendedKeyUsage();
            if (eku != null) for (String oid : eku) out.add(EKU.getOrDefault(oid, oid));
        } catch (CertificateParsingException e) {
            out.add("UNPARSEABLE");
        }
        return out;
    }

    /** URIs of the CRL distribution points (DistributionPoint [0] fullName [0] GeneralName [6]). */
    static List<String> crlDistributionPoints(X509Certificate cert) {
        List<String> out = new ArrayList<>();
        byte[] ext = cert.getExtensionValue(OID_CRL_DP);
        if (ext == null) return out;
        try {
            for (Der dp : Der.parse(Der.parse(ext, 0).content, 0).children())
                for (Der f : dp.children())
                    if (f.isContext(0)) for (Der name : f.children())
                        if (name.isContext(0)) for (Der gn : name.children())
                            if (gn.isContext(6)) out.add(new String(gn.content, StandardCharsets.US_ASCII));
        } catch (RuntimeException e) {
            out.add("UNPARSEABLE");
        }
        return out;
    }

    /** URIs of one access method of the Authority Information Access extension. */
    static List<String> accessUrls(X509Certificate cert, String methodOid) {
        List<String> out = new ArrayList<>();
        byte[] ext = cert.getExtensionValue(OID_AIA);
        if (ext == null) return out;
        try {
            for (Der ad : Der.parse(Der.parse(ext, 0).content, 0).children()) {
                List<Der> p = ad.children();
                if (p.size() == 2 && methodOid.equals(p.get(0).oid()) && p.get(1).isContext(6))
                    out.add(new String(p.get(1).content, StandardCharsets.US_ASCII));
            }
        } catch (RuntimeException e) {
            out.add("UNPARSEABLE");
        }
        return out;
    }

    /** Just enough DER to walk the two extensions above. */
    private static final class Der {
        final int tag;
        final byte[] content;
        final int end;

        private Der(int tag, byte[] content, int end) { this.tag = tag; this.content = content; this.end = end; }

        static Der parse(byte[] b, int off) {
            int tag = b[off] & 0xFF, p = off + 1, len = b[p++] & 0xFF;
            if ((len & 0x80) != 0) { int n = len & 0x7F; len = 0; for (int i = 0; i < n; i++) len = (len << 8) | (b[p++] & 0xFF); }
            byte[] c = new byte[len];
            System.arraycopy(b, p, c, 0, len);
            return new Der(tag, c, p + len);
        }

        boolean isContext(int n) { return (tag & 0xC0) == 0x80 && (tag & 0x1F) == n; }

        List<Der> children() {
            List<Der> out = new ArrayList<>();
            for (int p = 0; p < content.length; ) { Der d = parse(content, p); out.add(d); p = d.end; }
            return out;
        }

        String oid() {
            if ((tag & 0x1F) != 6) return null;
            StringBuilder sb = new StringBuilder();
            long v = 0;
            boolean first = true;
            for (byte x : content) {
                v = (v << 7) | (x & 0x7F);
                if ((x & 0x80) == 0) {
                    if (first) { sb.append(v / 40).append('.').append(v % 40); first = false; } else sb.append('.').append(v);
                    v = 0;
                }
            }
            return sb.toString();
        }
    }
}
