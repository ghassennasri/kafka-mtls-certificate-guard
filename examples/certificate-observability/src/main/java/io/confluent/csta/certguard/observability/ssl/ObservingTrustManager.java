package io.confluent.csta.certguard.observability.ssl;

import io.confluent.csta.certguard.observability.common.ConnectionIds;
import io.confluent.csta.certguard.observability.common.HandshakeRegistry;
import io.confluent.csta.certguard.observability.common.Observation;
import io.confluent.csta.certguard.observability.common.ObservationRuntime;
import org.apache.kafka.common.security.ssl.SslPrincipalMapper;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509ExtendedTrustManager;
import java.net.Socket;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

/**
 * Decorator of the native trust manager that <em>observes</em> client certificate validation.
 *
 * <p>Every method calls the native trust manager first, with the same arguments, and returns or throws exactly what
 * it returned or threw: the trust decision is the native one. After the native call, the chain and its outcome are
 * handed to the exporter. The observation code runs inside its own try/catch, so a failure there cannot change the
 * outcome. Server certificate checks (this node acting as a TLS client) are delegated without observation.
 *
 * <p>A successful validation is reported as {@code CERTIFICATE_VALIDATION_SUCCEEDED}, never as a successful handshake:
 * the handshake can still fail afterwards (for example if the client cannot prove it owns the private key).
 * Resumed TLS sessions do not validate certificates, so they produce no validation event.
 *
 * <p>Illustrative reference example, not a supported Confluent component (see the example README).
 */
final class ObservingTrustManager extends X509ExtendedTrustManager {
    private final X509ExtendedTrustManager delegate;
    private final ObservationRuntime rt;
    private final String listener;
    private final boolean principalEventExpected;
    private final SslPrincipalMapper mapper;

    ObservingTrustManager(X509ExtendedTrustManager delegate, ObservationRuntime rt, String listener, boolean principalEventExpected, SslPrincipalMapper mapper) {
        this.delegate = delegate;
        this.rt = rt;
        this.listener = listener;
        this.principalEventExpected = principalEventExpected;
        this.mapper = mapper;
    }

    // ---- client certificates: native decision, then observation ----

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
        try {
            delegate.checkClientTrusted(chain, authType, engine);
        } catch (CertificateException e) {
            observe(false, chain, engine, null, e);
            throw e;
        }
        observe(true, chain, engine, null, null);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
        try {
            delegate.checkClientTrusted(chain, authType, socket);
        } catch (CertificateException e) {
            observe(false, chain, null, socket, e);
            throw e;
        }
        observe(true, chain, null, socket, null);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        try {
            delegate.checkClientTrusted(chain, authType);
        } catch (CertificateException e) {
            observe(false, chain, null, null, e);
            throw e;
        }
        observe(true, chain, null, null, null);
    }

    // ---- server certificates and accepted issuers: pure delegation ----

    @Override public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException { delegate.checkServerTrusted(chain, authType, engine); }
    @Override public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException { delegate.checkServerTrusted(chain, authType, socket); }
    @Override public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException { delegate.checkServerTrusted(chain, authType); }
    @Override public X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }

    /** Captures references and strings only; parsing and export happen on the exporter thread. Never throws. */
    private void observe(boolean trusted, X509Certificate[] chain, SSLEngine engine, Socket socket, CertificateException failure) {
        try {
            String ip = null;
            int port = -1;
            SSLSession handshake = null;
            if (engine != null) {
                ip = engine.getPeerHost();
                port = engine.getPeerPort();
                handshake = engine.getHandshakeSession();
                // Kafka checks its own keystore against its truststore with an in-memory handshake at startup and on
                // reconfiguration (SslFactory's validator creates engines with no peer): not a connection, not reported.
                if ((ip == null || ip.isEmpty()) && port <= 0) { rt.selfChecksIgnored.incrementAndGet(); return; }
            } else if (socket != null && socket.getInetAddress() != null) {
                ip = socket.getInetAddress().getHostAddress();
                port = socket.getPort();
            }
            if (trusted) rt.validationSucceeded.incrementAndGet(); else rt.validationFailed.incrementAndGet();
            if (!trusted && !rt.admitFailure()) return;                 // failure storm: counted, not queued
            Observation o = new Observation(trusted ? Observation.Type.CERTIFICATE_VALIDATION_SUCCEEDED : Observation.Type.CERTIFICATE_VALIDATION_FAILED);
            o.component = Observation.SSL_ENGINE_FACTORY;
            o.chain = chain == null ? null : chain.clone();
            o.mapper = mapper;
            o.sourceIp = ip;
            o.sourcePort = port > 0 ? port : null;
            o.listener = listener;
            if (handshake != null) { o.tlsProtocol = handshake.getProtocol(); o.tlsCipher = handshake.getCipherSuite(); }
            o.handshakeObserved = Boolean.TRUE;
            o.connectionId = ConnectionIds.next();
            o.principalEventExpected = trusted && principalEventExpected;
            if (trusted) {
                o.outcome = "VALIDATED";
                // When the observing principal builder runs on this node, it reports the connection if, and only if, the
                // handshake completes: this event then counts for nothing, so a connection is never counted twice.
                o.count = o.principalEventExpected ? 0 : 1;
                if (o.principalEventExpected) rt.handshakes.put(handshake, new HandshakeRegistry.Handshake(o.connectionId, o.sourcePort));
            } else {
                o.outcome = "REJECTED";
                o.reason = reason(failure);
            }
            rt.submit(o);
        } catch (Throwable t) {
            rt.observationError("trust manager", t);
        }
    }

    /** The native exception's own message, with its root cause: what Kafka's logs would show. */
    static String reason(Throwable t) {
        Throwable root = t;
        while (root.getCause() != null && root.getCause() != root) root = root.getCause();
        String msg = t.getClass().getSimpleName() + ": " + t.getMessage();
        return root == t ? msg : msg + " (cause " + root.getClass().getSimpleName() + ": " + root.getMessage() + ")";
    }
}
