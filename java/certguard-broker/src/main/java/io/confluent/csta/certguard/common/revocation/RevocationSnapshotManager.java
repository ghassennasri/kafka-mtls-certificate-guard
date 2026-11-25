package io.confluent.csta.certguard.common.revocation;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.security.auth.x500.X500Principal;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Asynchronously refreshes signed CRLs from configured sources and publishes immutable {@link RevocationSnapshot}s
 * through an {@link AtomicReference} (atomic swap, readers never block).
 *
 * Source syntax: {@code <issuer-cert-file>=<url>[;<issuer-cert-file>=<url>...]}. The issuer DN is read from the
 * certificate file, which is also the key used to verify the CRL signature; only these URLs are ever contacted
 * (CRL distribution points embedded in presented certificates are never followed by this component).
 */
public final class RevocationSnapshotManager implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(RevocationSnapshotManager.class);

    public static final class Source {
        public final X509Certificate issuer;
        public final String issuerDn;
        public final String url;
        Source(X509Certificate issuer, String url) {
            this.issuer = issuer; this.issuerDn = issuer.getSubjectX500Principal().getName(X500Principal.RFC2253); this.url = url;
        }
    }

    public static final class FetchRecord {
        public final Instant at; public final String issuerDn; public final String url; public final String outcome; public final String detail;
        public final BigInteger crlNumber; public final int revoked; public final long durationMs;
        FetchRecord(Instant at, String issuerDn, String url, String outcome, String detail, BigInteger crlNumber, int revoked, long durationMs) {
            this.at = at; this.issuerDn = issuerDn; this.url = url; this.outcome = outcome; this.detail = detail; this.crlNumber = crlNumber; this.revoked = revoked; this.durationMs = durationMs;
        }
        @Override public String toString() { return at + " " + outcome + " " + url + (crlNumber != null ? " crlNumber=" + crlNumber + " revoked=" + revoked : "") + (detail != null ? " " + detail : "") + " (" + durationMs + " ms)"; }
    }

    private final List<Source> sources;
    private final CrlFetcher fetcher;
    private final long refreshMillis;
    private final long clockSkewSeconds;
    private final AtomicReference<RevocationSnapshot> snapshot = new AtomicReference<>(RevocationSnapshot.EMPTY);
    private final Map<String, RevocationSnapshot.IssuerState> states = new HashMap<>();
    private final AtomicLong versions = new AtomicLong();
    private final List<FetchRecord> history = new CopyOnWriteArrayList<>();
    private final List<Consumer<RevocationSnapshot>> listeners = new CopyOnWriteArrayList<>();
    private final Thread thread;
    private volatile boolean running = true;

    public RevocationSnapshotManager(String sourceSpec, int timeoutMs, long maxBytes, long refreshMillis, long clockSkewSeconds) {
        this.sources = parseSources(sourceSpec);
        this.fetcher = new CrlFetcher(timeoutMs, maxBytes);
        this.refreshMillis = refreshMillis;
        this.clockSkewSeconds = clockSkewSeconds;
        for (Source s : sources)
            states.put(s.issuerDn, new RevocationSnapshot.IssuerState(s.issuerDn, s.url, RevocationSnapshot.SourceStatus.UNAVAILABLE, null, null, null, null, null, "not fetched yet", Collections.emptyMap()));
        publish();
        refreshNow(); // first attempt synchronously at startup (bounded by timeouts) so enforcement has data as early as possible
        this.thread = new Thread(this::loop, "certguard-crl-refresh");
        this.thread.setDaemon(true);
        if (!sources.isEmpty() && refreshMillis > 0) this.thread.start();
    }

    public RevocationSnapshot snapshot() { return snapshot.get(); }
    public List<Source> sources() { return sources; }
    public List<FetchRecord> history() { return history; }
    public void addListener(Consumer<RevocationSnapshot> l) { listeners.add(l); }

    private void loop() {
        while (running) {
            try { Thread.sleep(refreshMillis); } catch (InterruptedException e) { return; }
            try { refreshNow(); } catch (Throwable t) { log.warn("CRL refresh loop error: {}", t.toString()); }
        }
    }

    /** Fetches every source once and publishes a new snapshot if anything changed. Safe to call from tests. */
    public synchronized void refreshNow() {
        boolean changed = false;
        Instant now = Instant.now();
        for (Source s : sources) {
            RevocationSnapshot.IssuerState prev = states.get(s.issuerDn);
            long t0 = System.nanoTime();
            try {
                byte[] bytes = fetcher.fetch(s.url);
                CrlValidator.ValidatedCrl v = CrlValidator.validate(bytes, s.issuer, prev.crlNumber, now, clockSkewSeconds);
                RevocationSnapshot.SourceStatus st = v.stale ? RevocationSnapshot.SourceStatus.STALE : RevocationSnapshot.SourceStatus.FRESH;
                boolean same = prev.crlNumber != null && prev.crlNumber.equals(v.crlNumber) && prev.status == st && prev.thisUpdate != null && prev.thisUpdate.equals(v.thisUpdate);
                states.put(s.issuerDn, new RevocationSnapshot.IssuerState(s.issuerDn, s.url, st, v.crlNumber, v.thisUpdate, v.nextUpdate, now, now, null, v.revoked));
                record(new FetchRecord(now, s.issuerDn, s.url, v.stale ? "STALE" : "OK", null, v.crlNumber, v.revoked.size(), (System.nanoTime() - t0) / 1_000_000));
                if (!same) { changed = true; log.info("CRL {} accepted: crlNumber={} revoked={} nextUpdate={} status={}", s.url, v.crlNumber, v.revoked.size(), v.nextUpdate, st); }
            } catch (CrlValidator.CrlValidationException e) {
                // invalid CRL: keep the last good one, but re-evaluate its freshness
                states.put(s.issuerDn, degrade(prev, now, e.code + ": " + e.getMessage()));
                record(new FetchRecord(now, s.issuerDn, s.url, e.code, e.getMessage(), null, 0, (System.nanoTime() - t0) / 1_000_000));
                changed = true;
                log.warn("CRL {} rejected ({}); keeping previous CRL number {} status {}", s.url, e.getMessage(), prev.crlNumber, states.get(s.issuerDn).status);
            } catch (IOException e) {
                states.put(s.issuerDn, degrade(prev, now, "FETCH_FAILED: " + e.getMessage()));
                record(new FetchRecord(now, s.issuerDn, s.url, "FETCH_FAILED", e.getMessage(), null, 0, (System.nanoTime() - t0) / 1_000_000));
                changed = true;
                log.warn("CRL {} unavailable ({}); status now {}", s.url, e.getMessage(), states.get(s.issuerDn).status);
            }
        }
        if (changed) publish();
    }

    /** Keep the last good CRL data; mark STALE once its nextUpdate passed, UNAVAILABLE if we never had one. */
    private RevocationSnapshot.IssuerState degrade(RevocationSnapshot.IssuerState prev, Instant now, String error) {
        RevocationSnapshot.SourceStatus st;
        if (prev.lastSuccessfulFetch == null) st = RevocationSnapshot.SourceStatus.UNAVAILABLE;
        else if (prev.nextUpdate != null && !prev.nextUpdate.isAfter(now)) st = RevocationSnapshot.SourceStatus.STALE;
        else st = prev.status == RevocationSnapshot.SourceStatus.UNAVAILABLE ? RevocationSnapshot.SourceStatus.UNAVAILABLE : RevocationSnapshot.SourceStatus.FRESH;
        return new RevocationSnapshot.IssuerState(prev.issuerDn, prev.url, st, prev.crlNumber, prev.thisUpdate, prev.nextUpdate, prev.lastSuccessfulFetch, now, error, prev.revoked);
    }

    private void publish() {
        // freshness can expire without a fetch: recompute STALE on each publish
        Instant now = Instant.now();
        Map<String, RevocationSnapshot.IssuerState> copy = new HashMap<>();
        for (RevocationSnapshot.IssuerState st : states.values()) {
            if (st.status == RevocationSnapshot.SourceStatus.FRESH && st.nextUpdate != null && !st.nextUpdate.isAfter(now)) st = st.withStatus(RevocationSnapshot.SourceStatus.STALE);
            copy.put(st.issuerDn, st);
        }
        RevocationSnapshot s = new RevocationSnapshot(versions.incrementAndGet(), copy, now);
        snapshot.set(s);
        for (Consumer<RevocationSnapshot> l : listeners) { try { l.accept(s); } catch (Throwable t) { log.warn("snapshot listener failed: {}", t.toString()); } }
    }

    private void record(FetchRecord r) { history.add(r); if (history.size() > 200) history.remove(0); }

    static List<Source> parseSources(String spec) {
        List<Source> out = new ArrayList<>();
        if (spec == null || spec.isBlank()) return out;
        for (String part : spec.split(";")) {
            part = part.trim();
            if (part.isEmpty()) continue;
            int eq = part.indexOf('=');
            if (eq < 0) throw new IllegalArgumentException("CRL source must be <issuer-cert>=<url>: " + part);
            Path certFile = Path.of(part.substring(0, eq).trim());
            String url = part.substring(eq + 1).trim();
            try (InputStream in = Files.newInputStream(certFile)) {
                X509Certificate c = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
                out.add(new Source(c, url));
            } catch (Exception e) {
                throw new IllegalArgumentException("Cannot load issuer certificate " + certFile, e);
            }
        }
        return out;
    }

    @Override
    public void close() { running = false; thread.interrupt(); }
}
