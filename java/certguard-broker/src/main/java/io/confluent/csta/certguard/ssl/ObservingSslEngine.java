package io.confluent.csta.certguard.ssl;

import io.confluent.csta.certguard.common.audit.ObservationEvent;
import io.confluent.csta.certguard.common.runtime.ObserverRuntime;
import io.confluent.csta.certguard.common.runtime.SessionRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.function.BiFunction;

/**
 * Delegating SSLEngine that gives the extension what Kafka's public extension points do not expose:
 * handshake completion (FINISHED), whether the session was resumed, and connection close (closeInbound/closeOutbound).
 * It can also force-close a connection whose certificate was revoked after the handshake by failing the next
 * wrap/unwrap with an SSLException, which Kafka's SslTransportLayer turns into a connection close.
 * Overhead on the hot path: one volatile read per wrap/unwrap.
 */
final class ObservingSslEngine extends SSLEngine {
    private static final Logger log = LoggerFactory.getLogger(ObservingSslEngine.class);
    private final SSLEngine d;
    private final ObserverRuntime rt;
    private final String peerIp;
    private final int peerPort;
    private final String listenerName;
    private final long createdAt = System.currentTimeMillis();
    private volatile SessionRegistry.SessionState state;
    private volatile boolean closedReported;

    ObservingSslEngine(SSLEngine delegate, ObserverRuntime rt, String peerIp, int peerPort, String listenerName) {
        super(peerIp, peerPort);
        this.d = delegate; this.rt = rt; this.peerIp = peerIp; this.peerPort = peerPort; this.listenerName = listenerName;
    }

    private void onHandshakeFinished() {
        SSLSession s = d.getSession();
        SessionRegistry.SessionState st = rt.sessions.get(s, peerIp);
        if (st.sourcePort == null) st.sourcePort = peerPort;
        if (st.listener == null) st.listener = listenerName;
        // Full handshake <=> the (observing) trust manager validated the client chain for this session before FINISHED.
        // A resumed handshake (TLS 1.2 cached session or TLS 1.3 PSK ticket) never calls the trust manager.
        if (st.resumed == null) st.resumed = !st.handshakeObserved;
        state = st;
        rt.handshakesObserved.incrementAndGet();
    }

    private void checkTerminate() throws SSLException {
        SessionRegistry.SessionState st = state;
        if (st != null && st.terminate.get() && !st.closed.get()) {
            rt.terminatedConnections.incrementAndGet();
            reportClosed("terminated: " + st.terminateReason);
            throw new SSLException("Certificate Guard: connection terminated, " + st.terminateReason);
        }
    }

    private void reportClosed(String reason) {
        SessionRegistry.SessionState st = state;
        if (closedReported) return;
        closedReported = true;
        rt.connectionsClosed.incrementAndGet();
        if (st == null || !st.closed.compareAndSet(false, true) || st.certificate == null || !st.announced.get()) return;
        ObservationEvent e = rt.newEvent(ObservationEvent.Type.CONNECTION_CLOSED);
        e.listener = st.listener; e.principal = st.principal; e.sourceIp = st.sourceIp; e.sourcePort = st.sourcePort;
        e.certificate = st.certificate; e.outcome = ObservationEvent.Outcome.CLOSED; e.reason = reason;
        e.count = st.buildCalls.get(); e.tlsResumed = st.resumed; e.handshakeObserved = st.handshakeObserved;
        rt.audit.offer(e);
    }

    private SSLEngineResult after(SSLEngineResult r) {
        if (r.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.FINISHED && state == null) onHandshakeFinished();
        if (r.getStatus() == SSLEngineResult.Status.CLOSED) reportClosed("peer closed");
        return r;
    }

    @Override public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) throws SSLException { checkTerminate(); return after(d.wrap(srcs, offset, length, dst)); }
    @Override public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) throws SSLException { checkTerminate(); return after(d.unwrap(src, dsts, offset, length)); }
    @Override public Runnable getDelegatedTask() { return d.getDelegatedTask(); }
    @Override public void closeInbound() throws SSLException { reportClosed("closeInbound"); d.closeInbound(); }
    @Override public boolean isInboundDone() { return d.isInboundDone(); }
    @Override public void closeOutbound() { reportClosed("closeOutbound"); d.closeOutbound(); }
    @Override public boolean isOutboundDone() { return d.isOutboundDone(); }
    @Override public String[] getSupportedCipherSuites() { return d.getSupportedCipherSuites(); }
    @Override public String[] getEnabledCipherSuites() { return d.getEnabledCipherSuites(); }
    @Override public void setEnabledCipherSuites(String[] suites) { d.setEnabledCipherSuites(suites); }
    @Override public String[] getSupportedProtocols() { return d.getSupportedProtocols(); }
    @Override public String[] getEnabledProtocols() { return d.getEnabledProtocols(); }
    @Override public void setEnabledProtocols(String[] protocols) { d.setEnabledProtocols(protocols); }
    @Override public SSLSession getSession() { return d.getSession(); }
    @Override public SSLSession getHandshakeSession() { return d.getHandshakeSession(); }
    @Override public void beginHandshake() throws SSLException { d.beginHandshake(); }
    @Override public SSLEngineResult.HandshakeStatus getHandshakeStatus() { return d.getHandshakeStatus(); }
    @Override public void setUseClientMode(boolean mode) { d.setUseClientMode(mode); }
    @Override public boolean getUseClientMode() { return d.getUseClientMode(); }
    @Override public void setNeedClientAuth(boolean need) { d.setNeedClientAuth(need); }
    @Override public boolean getNeedClientAuth() { return d.getNeedClientAuth(); }
    @Override public void setWantClientAuth(boolean want) { d.setWantClientAuth(want); }
    @Override public boolean getWantClientAuth() { return d.getWantClientAuth(); }
    @Override public void setEnableSessionCreation(boolean flag) { d.setEnableSessionCreation(flag); }
    @Override public boolean getEnableSessionCreation() { return d.getEnableSessionCreation(); }
    @Override public SSLParameters getSSLParameters() { return d.getSSLParameters(); }
    @Override public void setSSLParameters(SSLParameters params) { d.setSSLParameters(params); }
    @Override public String getApplicationProtocol() { return d.getApplicationProtocol(); }
    @Override public String getHandshakeApplicationProtocol() { return d.getHandshakeApplicationProtocol(); }
    @Override public void setHandshakeApplicationProtocolSelector(BiFunction<SSLEngine, List<String>, String> selector) { d.setHandshakeApplicationProtocolSelector(selector); }
    @Override public BiFunction<SSLEngine, List<String>, String> getHandshakeApplicationProtocolSelector() { return d.getHandshakeApplicationProtocolSelector(); }
    @Override public String getPeerHost() { return peerIp; }
    @Override public int getPeerPort() { return peerPort; }
}
