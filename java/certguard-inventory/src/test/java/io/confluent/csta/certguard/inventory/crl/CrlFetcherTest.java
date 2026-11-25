package io.confluent.csta.certguard.inventory.crl;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetSocketAddress;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Transport-level guarantees: size cap, no redirects, timeout, scheme allowlist. */
class CrlFetcherTest {
    static HttpServer server;
    static String base;
    static final byte[] SMALL = "small-crl".getBytes();

    @BeforeAll
    static void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/ok.crl", ex -> { ex.sendResponseHeaders(200, SMALL.length); try (OutputStream o = ex.getResponseBody()) { o.write(SMALL); } });
        server.createContext("/big.crl", ex -> { byte[] b = new byte[5000]; ex.sendResponseHeaders(200, 0); try (OutputStream o = ex.getResponseBody()) { for (int i = 0; i < 10; i++) o.write(b); } });
        server.createContext("/declared-big.crl", ex -> { ex.sendResponseHeaders(200, 50_000); try (OutputStream o = ex.getResponseBody()) { o.write(new byte[50_000]); } });
        server.createContext("/redirect.crl", ex -> { ex.getResponseHeaders().set("Location", "/ok.crl"); ex.sendResponseHeaders(302, -1); ex.close(); });
        server.createContext("/missing.crl", ex -> { ex.sendResponseHeaders(404, -1); ex.close(); });
        server.createContext("/slow.crl", ex -> { try { Thread.sleep(1500); } catch (InterruptedException ignored) { } ex.sendResponseHeaders(200, SMALL.length); try (OutputStream o = ex.getResponseBody()) { o.write(SMALL); } });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterAll
    static void stop() { server.stop(0); }

    @Test void fetchesSmallBody() {
        CrlFetcher.Response r = new CrlFetcher(2000, 10_000).fetch(base + "/ok.crl");
        assertTrue(r.ok(), String.valueOf(r.error));
        assertEquals(200, r.httpStatus);
        assertArrayEquals(SMALL, r.body);
    }

    @Test void oversizedStreamIsCut() {
        CrlFetcher.Response r = new CrlFetcher(2000, 10_000).fetch(base + "/big.crl");
        assertEquals(CrlValidator.TOO_LARGE, r.failureOutcome);
    }

    @Test void oversizedContentLengthIsRefusedUpfront() {
        CrlFetcher.Response r = new CrlFetcher(2000, 10_000).fetch(base + "/declared-big.crl");
        assertEquals(CrlValidator.TOO_LARGE, r.failureOutcome);
    }

    @Test void redirectsAreNeverFollowed() {
        CrlFetcher.Response r = new CrlFetcher(2000, 10_000).fetch(base + "/redirect.crl");
        assertFalse(r.ok());
        assertEquals(302, r.httpStatus);
        assertEquals(CrlValidator.ERROR, r.failureOutcome);
    }

    @Test void httpErrorIsReported() {
        CrlFetcher.Response r = new CrlFetcher(2000, 10_000).fetch(base + "/missing.crl");
        assertEquals(404, r.httpStatus);
        assertEquals(CrlValidator.ERROR, r.failureOutcome);
    }

    @Test void slowServerTimesOut() {
        CrlFetcher.Response r = new CrlFetcher(300, 10_000).fetch(base + "/slow.crl");
        assertEquals(CrlValidator.TIMEOUT, r.failureOutcome);
    }

    @Test void onlyHttpSchemesAreAllowed() {
        assertEquals(CrlValidator.ERROR, new CrlFetcher(300, 10_000).fetch("ldap://crl.example.test/x").failureOutcome);
        assertEquals(CrlValidator.ERROR, new CrlFetcher(300, 10_000).fetch("file:///etc/passwd").failureOutcome);
        assertEquals(CrlValidator.ERROR, new CrlFetcher(300, 10_000).fetch("not a url").failureOutcome);
    }
}
