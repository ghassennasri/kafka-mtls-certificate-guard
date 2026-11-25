package io.confluent.csta.certguard.democlient;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One TLS connection to a Kafka SSL listener, then (with --api-versions) one Kafka ApiVersions request. The result
 * tells which layer answered:
 * <ul>
 *   <li>{@code FAILED}: the TLS handshake failed (trust, hostname, revocation); {@code rootCause} says why;</li>
 *   <li>{@code REJECTED_AFTER_HANDSHAKE}: with TLS 1.3 the client finishes its handshake before the server has
 *       checked the client certificate, so a server-side TLS rejection arrives as a fatal alert on the first read;</li>
 *   <li>{@code CLOSED_AFTER_HANDSHAKE}: TLS succeeded, then the broker closed the connection without answering, which
 *       is what a rejection by the principal builder (Certificate Guard policy) looks like;</li>
 *   <li>{@code OK}: the broker answered the request;</li>
 *   <li>{@code INDETERMINATE_AFTER_HANDSHAKE}: no answer and no close before the read timeout.</li>
 * </ul>
 */
final class TlsProbe {

    static int run(Map<String, String> a, Map<String, Object> out) throws Exception {
        String host = DemoClient.required(a, "host");
        int port = Integer.parseInt(DemoClient.required(a, "port"));
        char[] pw = Files.readString(Path.of(DemoClient.required(a, "password-file"))).trim().toCharArray();
        SSLContext ctx = context(Path.of(DemoClient.required(a, "keystore")), Path.of(DemoClient.required(a, "truststore")), pw,
                a.containsKey("force-client-cert"));

        try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket()) {
            s.connect(new InetSocketAddress(host, port), 5000);
            s.setSoTimeout(8000);
            SSLParameters p = s.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");
            p.setServerNames(List.of(new SNIHostName(host)));
            s.setSSLParameters(p);
            s.startHandshake();
            out.put("handshake", "OK");
            out.put("protocol", s.getSession().getProtocol());
            if (a.containsKey("api-versions")) {
                Map<String, Object> av = apiVersions(s);
                out.put("apiVersions", av);
                switch ((String) av.get("result")) {
                    case "RESPONSE": break;
                    case "TLS_ALERT": out.put("handshake", "REJECTED_AFTER_HANDSHAKE"); out.put("rootCause", av.get("error")); break;
                    case "CLOSED_BY_BROKER": out.put("handshake", "CLOSED_AFTER_HANDSHAKE"); break;
                    default: out.put("handshake", "INDETERMINATE_AFTER_HANDSHAKE");
                }
            }
        } catch (Exception e) {
            out.put("handshake", "FAILED");
            out.put("rootCause", DemoClient.rootCause(e));
        }
        return "OK".equals(out.get("handshake")) ? 0 : 1;
    }

    /** Sends ApiVersionsRequest v0 (API key 18) and reads the beginning of the response. */
    private static Map<String, Object> apiVersions(SSLSocket s) {
        Map<String, Object> r = new LinkedHashMap<>();
        try {
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            byte[] clientId = "certguard-demo-client".getBytes(StandardCharsets.UTF_8);
            out.writeInt(2 + 2 + 4 + 2 + clientId.length);                    // size
            out.writeShort(18); out.writeShort(0); out.writeInt(1);           // api key, version, correlation id
            out.writeShort(clientId.length); out.write(clientId);
            out.flush();
            DataInputStream in = new DataInputStream(s.getInputStream());
            in.readInt();                                                     // response size
            r.put("correlationId", in.readInt());
            r.put("errorCode", in.readShort());
            r.put("result", "RESPONSE");
        } catch (EOFException e) {
            r.put("result", "CLOSED_BY_BROKER");
        } catch (SocketTimeoutException e) {
            r.put("result", "TIMEOUT");
        } catch (SSLException e) {
            r.put("result", "TLS_ALERT"); r.put("error", e.toString());
        } catch (SocketException e) {
            r.put("result", "CLOSED_BY_BROKER"); r.put("error", e.toString());
        } catch (Exception e) {
            r.put("result", "ERROR"); r.put("error", e.toString());
        }
        return r;
    }

    private static SSLContext context(Path keystore, Path truststore, char[] pw, boolean forceClientCert) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystore)) { ks.load(in, pw); }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pw);
        KeyManager[] kms = kmf.getKeyManagers();
        if (forceClientCert)
            for (int i = 0; i < kms.length; i++)
                if (kms[i] instanceof X509ExtendedKeyManager) kms[i] = new AlwaysPresentKeyManager((X509ExtendedKeyManager) kms[i]);

        KeyStore ts = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(truststore)) { ts.load(in, pw); }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(ts);

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kms, tmf.getTrustManagers(), null);
        return ctx;
    }

    /**
     * Presents the keystore's certificate even when its issuer is not in the server's list of accepted CAs, as an
     * attacker with a stolen keystore would. The default key manager would silently send no certificate.
     */
    private static final class AlwaysPresentKeyManager extends X509ExtendedKeyManager {
        private final X509ExtendedKeyManager d;
        AlwaysPresentKeyManager(X509ExtendedKeyManager d) { this.d = d; }
        private String firstAlias() {
            for (String keyType : new String[]{"RSA", "EC"}) {
                String[] aliases = d.getClientAliases(keyType, null);
                if (aliases != null && aliases.length > 0) return aliases[0];
            }
            return null;
        }
        @Override public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) { return firstAlias(); }
        @Override public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) { return firstAlias(); }
        @Override public String[] getClientAliases(String keyType, Principal[] issuers) { return d.getClientAliases(keyType, null); }
        @Override public String[] getServerAliases(String keyType, Principal[] issuers) { return d.getServerAliases(keyType, issuers); }
        @Override public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) { return d.chooseServerAlias(keyType, issuers, socket); }
        @Override public X509Certificate[] getCertificateChain(String alias) { return d.getCertificateChain(alias); }
        @Override public PrivateKey getPrivateKey(String alias) { return d.getPrivateKey(alias); }
    }
}
