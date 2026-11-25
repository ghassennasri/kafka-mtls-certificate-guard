package io.confluent.csta.certguard.ssl;

import io.confluent.csta.certguard.common.audit.ObservationEvent;
import io.confluent.csta.certguard.common.cert.CertificateMetadata;
import io.confluent.csta.certguard.common.cert.CertificateMetadataExtractor;
import io.confluent.csta.certguard.common.revocation.RevocationSnapshot;
import io.confluent.csta.certguard.common.runtime.ObserverRuntime;
import io.confluent.csta.certguard.common.runtime.SessionRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509ExtendedTrustManager;
import java.net.Socket;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

/**
 * Wraps the JSSE PKIX trust manager. Standard validation always runs first and is never weakened; the wrapper only
 * observes the outcome (and, if enabled, adds a local-CRL-snapshot check at the TLS layer).
 * This is the only extension point where a certificate that fails validation can be seen together with its
 * peer address (SSLEngine.getPeerHost/Port are the TCP peer values Kafka passes when creating the engine).
 * It is invoked only on full handshakes: a resumed TLS session performs no certificate validation at all.
 */
final class ObservingTrustManager extends X509ExtendedTrustManager {
    private static final Logger log = LoggerFactory.getLogger(ObservingTrustManager.class);
    private final X509ExtendedTrustManager delegate;
    private final ObserverRuntime rt;
    private final String listenerName;

    ObservingTrustManager(X509ExtendedTrustManager delegate, ObserverRuntime rt, String listenerName) { this.delegate = delegate; this.rt = rt; this.listenerName = listenerName; }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
        String ip = engine.getPeerHost();
        int port = engine.getPeerPort();
        try {
            delegate.checkClientTrusted(chain, authType, engine);
        } catch (CertificateException e) {
            rejected(chain, ip, port, engine, "PKIX: " + rootMessage(e));
            throw e;
        }
        SSLSession hs = engine.getHandshakeSession();
        SessionRegistry.SessionState st = rt.sessions.get(hs, ip);
        st.handshakeObserved = true;
        st.resumed = Boolean.FALSE;
        if (st.sourcePort == null && port > 0) st.sourcePort = port;
        if (rt.config.tlsLayerRevocation) {
            CertificateMetadata leaf = CertificateMetadataExtractor.extract(chain[0]);
            RevocationSnapshot.Result r = rt.revocation.snapshot().lookup(leaf.issuerDn, leaf.serialNumber);
            if (r.lookup == RevocationSnapshot.Lookup.REVOKED && rt.enforcing()) {
                String why = "revoked per local CRL snapshot #" + r.issuer.crlNumber + " (" + r.entry.reason + " on " + r.entry.revocationDate + ")";
                rejected(chain, ip, port, engine, "LOCAL_CRL: " + why);
                throw new CertificateException("Certificate Guard CRL enforcement: certificate serial " + leaf.serialNumber + " " + why);
            }
        }
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
        try { delegate.checkClientTrusted(chain, authType, socket); }
        catch (CertificateException e) { rejected(chain, socket == null ? null : String.valueOf(socket.getInetAddress()), socket == null ? -1 : socket.getPort(), null, "PKIX: " + rootMessage(e)); throw e; }
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        try { delegate.checkClientTrusted(chain, authType); }
        catch (CertificateException e) { rejected(chain, null, -1, null, "PKIX: " + rootMessage(e)); throw e; }
    }

    @Override public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException { delegate.checkServerTrusted(chain, authType, engine); }
    @Override public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException { delegate.checkServerTrusted(chain, authType, socket); }
    @Override public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException { delegate.checkServerTrusted(chain, authType); }
    @Override public X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }

    private void rejected(X509Certificate[] chain, String ip, int port, SSLEngine engine, String reason) {
        rt.tlsRejections.incrementAndGet();
        try {
            ObservationEvent e = rt.newEvent(ObservationEvent.Type.REJECTED);
            e.outcome = ObservationEvent.Outcome.REJECTED;
            e.reason = reason;
            e.sourceIp = ip;
            e.sourcePort = port > 0 ? port : null;
            e.handshakeObserved = true;
            e.tlsResumed = Boolean.FALSE;
            e.listener = listenerName;
            List<CertificateMetadata> metas = new ArrayList<>();
            for (X509Certificate c : chain) metas.add(CertificateMetadataExtractor.extract(c));
            if (!metas.isEmpty()) { e.certificate = metas.get(0); e.chain = metas; e.principal = null; }
            rt.audit.offer(e);
            log.warn("TLS client certificate rejected from {}:{} [{}]: {}", ip, port, e.certificate, reason);
        } catch (Throwable t) {
            log.warn("could not record rejected certificate: {}", t.toString());
        }
    }

    private static String rootMessage(Throwable t) {
        Throwable c = t;
        while (c.getCause() != null && c.getCause() != c) c = c.getCause();
        return c == t ? t.getMessage() : t.getMessage() + " <- " + c.getClass().getSimpleName() + ": " + c.getMessage();
    }
}
