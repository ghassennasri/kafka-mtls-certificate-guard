package io.confluent.csta.certguard.common.cert;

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
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts {@link CertificateMetadata} from an X509Certificate using only JDK APIs (no BouncyCastle on the broker
 * classpath). CRL distribution points and Authority Information Access are decoded with a minimal DER walker.
 */
public final class CertificateMetadataExtractor {
    private static final String OID_CRL_DP = "2.5.29.31";
    private static final String OID_AIA = "1.3.6.1.5.5.7.1.1";
    private static final String OID_OCSP = "1.3.6.1.5.5.7.48.1";
    private static final String OID_CA_ISSUERS = "1.3.6.1.5.5.7.48.2";
    private static final Pattern CN_PATTERN = Pattern.compile("(?:^|,)CN=([^,]+)");
    private static final String[] KEY_USAGE_NAMES = {"digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
            "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"};
    private static final Map<String, String> EKU_NAMES = Map.of(
            "1.3.6.1.5.5.7.3.1", "serverAuth", "1.3.6.1.5.5.7.3.2", "clientAuth", "1.3.6.1.5.5.7.3.3", "codeSigning",
            "1.3.6.1.5.5.7.3.4", "emailProtection", "1.3.6.1.5.5.7.3.8", "timeStamping", "1.3.6.1.5.5.7.3.9", "OCSPSigning",
            "2.5.29.37.0", "anyExtendedKeyUsage");

    private CertificateMetadataExtractor() {}

    public static CertificateMetadata extract(X509Certificate cert) {
        try {
            byte[] der = cert.getEncoded();
            String fp = hex(sha256(der));
            PublicKey pk = cert.getPublicKey();
            String spkiFp = hex(sha256(pk.getEncoded()));
            String subject = cert.getSubjectX500Principal().getName(X500Principal.RFC2253);
            String issuer = cert.getIssuerX500Principal().getName(X500Principal.RFC2253);
            return new CertificateMetadata(fp, spkiFp, pk.getAlgorithm(), keySize(pk), cert.getSerialNumber(), subject,
                    extractCn(subject), sans(cert), issuer, cert.getNotBefore().toInstant(), cert.getNotAfter().toInstant(),
                    keyUsage(cert), extendedKeyUsage(cert), crlDistributionPoints(cert), accessUrls(cert, OID_OCSP),
                    accessUrls(cert, OID_CA_ISSUERS), cert.getSigAlgName(), cert.getVersion(), pem(der));
        } catch (CertificateEncodingException e) {
            throw new IllegalArgumentException("Cannot encode certificate", e);
        }
    }

    public static String fingerprintSha256(X509Certificate cert) {
        try { return hex(sha256(cert.getEncoded())); } catch (CertificateEncodingException e) { throw new IllegalArgumentException(e); }
    }

    public static String extractCn(String rfc2253Dn) {
        Matcher m = CN_PATTERN.matcher(rfc2253Dn);
        return m.find() ? m.group(1) : null;
    }

    static byte[] sha256(byte[] data) {
        try { return MessageDigest.getInstance("SHA-256").digest(data); } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    public static String hex(byte[] b) {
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
        StringBuilder sb = new StringBuilder("-----BEGIN CERTIFICATE-----\n");
        String b64 = Base64.getEncoder().encodeToString(der);
        for (int i = 0; i < b64.length(); i += 64) sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
        return sb.append("-----END CERTIFICATE-----\n").toString();
    }

    private static List<String> sans(X509Certificate cert) {
        List<String> out = new ArrayList<>();
        try {
            Collection<List<?>> alt = cert.getSubjectAlternativeNames();
            if (alt == null) return out;
            for (List<?> entry : alt) {
                int type = (Integer) entry.get(0);
                Object value = entry.get(1);
                String prefix;
                switch (type) {
                    case 1: prefix = "EMAIL:"; break;
                    case 2: prefix = "DNS:"; break;
                    case 6: prefix = "URI:"; break;
                    case 7: prefix = "IP:"; break;
                    default: prefix = "OTHER(" + type + "):"; break;
                }
                out.add(prefix + (value instanceof byte[] ? hex((byte[]) value) : String.valueOf(value)));
            }
        } catch (CertificateParsingException e) {
            out.add("UNPARSEABLE");
        }
        return out;
    }

    private static List<String> keyUsage(X509Certificate cert) {
        boolean[] ku = cert.getKeyUsage();
        List<String> out = new ArrayList<>();
        if (ku == null) return out;
        for (int i = 0; i < ku.length && i < KEY_USAGE_NAMES.length; i++) if (ku[i]) out.add(KEY_USAGE_NAMES[i]);
        return out;
    }

    private static List<String> extendedKeyUsage(X509Certificate cert) {
        List<String> out = new ArrayList<>();
        try {
            List<String> eku = cert.getExtendedKeyUsage();
            if (eku == null) return out;
            for (String oid : eku) out.add(EKU_NAMES.getOrDefault(oid, oid));
        } catch (CertificateParsingException e) {
            out.add("UNPARSEABLE");
        }
        return out;
    }

    /** CRLDistributionPoints ::= SEQUENCE OF DistributionPoint; DistributionPoint ::= SEQUENCE { [0] DistributionPointName { [0] GeneralNames { [6] URI } } } */
    static List<String> crlDistributionPoints(X509Certificate cert) {
        byte[] ext = cert.getExtensionValue(OID_CRL_DP);
        if (ext == null) return Collections.emptyList();
        List<String> out = new ArrayList<>();
        try {
            Der octet = Der.parse(ext, 0);              // OCTET STRING wrapping the extension
            Der seq = Der.parse(octet.content, 0);      // SEQUENCE OF DistributionPoint
            for (Der dp : seq.children()) {
                for (Der dpField : dp.children()) {
                    if (dpField.tagNumber() == 0 && dpField.isContextSpecific()) {         // distributionPoint [0]
                        for (Der dpn : dpField.children()) {
                            if (dpn.tagNumber() == 0 && dpn.isContextSpecific()) {           // fullName [0] GeneralNames
                                for (Der gn : dpn.children()) {
                                    if (gn.tagNumber() == 6 && gn.isContextSpecific()) out.add(new String(gn.content, StandardCharsets.US_ASCII));
                                }
                            }
                        }
                    }
                }
            }
        } catch (RuntimeException e) {
            out.add("UNPARSEABLE");
        }
        return out;
    }

    /** AuthorityInfoAccessSyntax ::= SEQUENCE OF AccessDescription { accessMethod OID, accessLocation GeneralName } */
    static List<String> accessUrls(X509Certificate cert, String methodOid) {
        byte[] ext = cert.getExtensionValue(OID_AIA);
        if (ext == null) return Collections.emptyList();
        List<String> out = new ArrayList<>();
        try {
            Der octet = Der.parse(ext, 0);
            Der seq = Der.parse(octet.content, 0);
            for (Der ad : seq.children()) {
                List<Der> parts = ad.children();
                if (parts.size() != 2) continue;
                if (methodOid.equals(parts.get(0).oid()) && parts.get(1).tagNumber() == 6 && parts.get(1).isContextSpecific())
                    out.add(new String(parts.get(1).content, StandardCharsets.US_ASCII));
            }
        } catch (RuntimeException e) {
            out.add("UNPARSEABLE");
        }
        return out;
    }

    /** Minimal DER TLV reader (enough for the two extensions above). */
    static final class Der {
        final int tag;
        final byte[] content;
        final int end;

        private Der(int tag, byte[] content, int end) { this.tag = tag; this.content = content; this.end = end; }

        static Der parse(byte[] buf, int off) {
            int tag = buf[off] & 0xFF;
            int p = off + 1;
            int len = buf[p++] & 0xFF;
            if ((len & 0x80) != 0) {
                int n = len & 0x7F;
                len = 0;
                for (int i = 0; i < n; i++) len = (len << 8) | (buf[p++] & 0xFF);
            }
            byte[] c = new byte[len];
            System.arraycopy(buf, p, c, 0, len);
            return new Der(tag, c, p + len);
        }

        boolean isContextSpecific() { return (tag & 0xC0) == 0x80; }
        int tagNumber() { return tag & 0x1F; }

        List<Der> children() {
            List<Der> out = new ArrayList<>();
            int p = 0;
            while (p < content.length) { Der d = parse(content, p); out.add(d); p = d.end; }
            return out;
        }

        String oid() {
            if ((tag & 0x1F) != 6) return null;
            StringBuilder sb = new StringBuilder();
            long v = 0;
            boolean first = true;
            for (byte b : content) {
                v = (v << 7) | (b & 0x7F);
                if ((b & 0x80) == 0) {
                    if (first) { sb.append(v / 40).append('.').append(v % 40); first = false; } else sb.append('.').append(v);
                    v = 0;
                }
            }
            return sb.toString();
        }
    }
}
