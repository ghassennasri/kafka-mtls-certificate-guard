package io.confluent.csta.certguard.observability.testkit;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;
import java.nio.ByteBuffer;

/** Drives a TLS handshake between two SSLEngines in memory and reports how each side ended. */
public final class Handshake {
    public final SSLEngine client;
    public final SSLEngine server;
    public Exception clientError;
    public Exception serverError;

    private Handshake(SSLEngine client, SSLEngine server) { this.client = client; this.server = server; }

    public boolean succeeded() { return clientError == null && serverError == null; }

    public SSLSession serverSession() { return server.getSession(); }

    /** First error by side, or "OK": what an application on each side would see. */
    public String outcome() {
        return "server=" + describe(serverError) + " client=" + describe(clientError);
    }

    private static String describe(Exception e) { return e == null ? "OK" : e.getClass().getName() + ": " + e.getMessage(); }

    public static Handshake run(SSLEngine client, SSLEngine server) {
        Handshake h = new Handshake(client, server);
        int pkt = Math.max(client.getSession().getPacketBufferSize(), server.getSession().getPacketBufferSize());
        int app = Math.max(client.getSession().getApplicationBufferSize(), server.getSession().getApplicationBufferSize());
        ByteBuffer cToS = ByteBuffer.allocate(pkt * 4), sToC = ByteBuffer.allocate(pkt * 4);
        ByteBuffer cApp = ByteBuffer.allocate(app * 2), sApp = ByteBuffer.allocate(app * 2);
        ByteBuffer empty = ByteBuffer.allocate(0);
        try {
            client.beginHandshake();
            server.beginHandshake();
        } catch (SSLException e) {
            h.clientError = e;
            return h;
        }
        boolean clientDone = false, serverDone = false;
        for (int i = 0; i < 200 && !(clientDone && serverDone); i++) {
            if (h.clientError == null) {
                try {
                    client.wrap(empty, cToS);
                    runTasks(client);
                    sToC.flip();
                    client.unwrap(sToC, cApp);
                    sToC.compact();
                    runTasks(client);
                } catch (SSLException e) { h.clientError = e; }
            }
            if (h.serverError == null) {
                try {
                    cToS.flip();
                    server.unwrap(cToS, sApp);
                    cToS.compact();
                    runTasks(server);
                    server.wrap(empty, sToC);
                    runTasks(server);
                } catch (SSLException e) { h.serverError = e; }
            }
            if (h.serverError != null && h.clientError == null) {
                // let the client read the server's alert, as a real client would
                try { server.wrap(empty, sToC); sToC.flip(); client.unwrap(sToC, cApp); sToC.compact(); } catch (SSLException e) { h.clientError = e; }
                break;
            }
            if (h.clientError != null) break;
            clientDone = done(client);
            serverDone = done(server);
        }
        if (!(clientDone && serverDone) && h.succeeded()) h.serverError = new SSLException("handshake did not complete");
        if (h.succeeded()) {
            // deliver post-handshake messages (TLS 1.3 session tickets) so a later connection can resume
            for (int i = 0; i < 3; i++) {
                try {
                    server.wrap(empty, sToC);
                    sToC.flip();
                    client.unwrap(sToC, cApp);
                    sToC.compact();
                    runTasks(client);
                } catch (SSLException e) { h.clientError = e; break; }
            }
        }
        return h;
    }

    private static boolean done(SSLEngine e) {
        SSLEngineResult.HandshakeStatus s = e.getHandshakeStatus();
        return s == SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING || s == SSLEngineResult.HandshakeStatus.FINISHED;
    }

    private static void runTasks(SSLEngine e) {
        for (Runnable t; (t = e.getDelegatedTask()) != null; ) t.run();
    }
}
