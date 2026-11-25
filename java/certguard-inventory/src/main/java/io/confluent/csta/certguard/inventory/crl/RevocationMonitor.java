package io.confluent.csta.certguard.inventory.crl;

import io.confluent.csta.certguard.inventory.Config;
import io.confluent.csta.certguard.inventory.JsonLog;
import io.confluent.csta.certguard.inventory.Metrics;
import io.confluent.csta.certguard.inventory.db.AlertDao;
import io.confluent.csta.certguard.inventory.db.CertificateDao;
import io.confluent.csta.certguard.inventory.db.Db;
import io.confluent.csta.certguard.inventory.db.RevocationDao;
import io.confluent.csta.certguard.inventory.model.AlertCandidate;
import io.confluent.csta.certguard.inventory.model.CertificateRecord;
import io.confluent.csta.certguard.inventory.model.Dn;
import io.confluent.csta.certguard.inventory.rules.AnomalyRules;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CRLReason;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Fetches and validates the allowlisted CRLs on a schedule and projects the result onto revocation_status.
 * The CA revocation dimension is only ever derived from a CRL that passed {@link CrlValidator}; everything else is
 * UNKNOWN / CRL_UNAVAILABLE / CRL_STALE / CRL_NOT_CONFIGURED.
 */
public final class RevocationMonitor {
    private static final JsonLog LOG = JsonLog.get(RevocationMonitor.class);
    public static final String REVOKED = "REVOKED", NOT_REVOKED = "NOT_REVOKED_AS_OF_LAST_CHECK", UNKNOWN = "UNKNOWN",
            CRL_UNAVAILABLE = "CRL_UNAVAILABLE", CRL_STALE = "CRL_STALE", CRL_NOT_CONFIGURED = "CRL_NOT_CONFIGURED";

    static final class IssuerRuntime {
        final CrlEndpoint endpoint;
        final String canonicalDn;
        volatile X509Certificate issuerCert;
        volatile String issuerCertError;
        volatile CrlValidator.AcceptedCrl lastAccepted;
        volatile RevocationDao.IssuerState state = new RevocationDao.IssuerState();
        volatile Instant lastAttempt;

        IssuerRuntime(CrlEndpoint endpoint) {
            this.endpoint = endpoint;
            this.canonicalDn = Dn.canonical(endpoint.issuerDn);
            state.issuerDn = endpoint.issuerDn; state.url = endpoint.url; state.issuerCertFile = endpoint.issuerCertFile; state.status = "NEVER_FETCHED";
        }

        String source() { return "CRL:" + endpoint.url; }
    }

    private final Db db;
    private final Config cfg;
    private final Metrics metrics;
    private final CrlFetcher fetcher;
    private final RevocationDao rdao = new RevocationDao();
    private final AlertDao adao = new AlertDao();
    private final CertificateDao cdao = new CertificateDao();
    private final Map<String, IssuerRuntime> issuers = new ConcurrentHashMap<>();
    private final List<IssuerRuntime> ordered = new ArrayList<>();
    private final Set<String> allowlistedUrls = new LinkedHashSet<>();

    public RevocationMonitor(Db db, Config cfg, Metrics metrics, List<CrlEndpoint> endpoints) {
        this.db = db; this.cfg = cfg; this.metrics = metrics;
        this.fetcher = new CrlFetcher(cfg.crlTimeoutMs, cfg.crlMaxBytes);
        for (CrlEndpoint e : endpoints) {
            IssuerRuntime r = new IssuerRuntime(e);
            if (issuers.putIfAbsent(r.canonicalDn, r) == null) ordered.add(r);
            allowlistedUrls.add(e.url);
        }
    }

    public Set<String> allowlistedUrls() { return Collections.unmodifiableSet(allowlistedUrls); }

    /** Restores per-issuer state (and the last good CRL) from the DB so rollback protection survives restarts. */
    public void init() {
        try {
            Map<String, RevocationDao.IssuerState> saved = db.tx(rdao::loadIssuers);
            for (IssuerRuntime r : ordered) {
                RevocationDao.IssuerState s = null;
                for (RevocationDao.IssuerState cand : saved.values()) if (Dn.equal(cand.issuerDn, r.endpoint.issuerDn)) { s = cand; break; }
                if (s != null) {
                    s.url = r.endpoint.url; s.issuerCertFile = r.endpoint.issuerCertFile;
                    r.state = s;
                    if (s.crlDer != null) {
                        try {
                            X509CRL crl = (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(new ByteArrayInputStream(s.crlDer));
                            r.lastAccepted = new CrlValidator.AcceptedCrl(crl, s.crlDer, r.endpoint.issuerDn, CrlValidator.crlNumber(crl),
                                    crl.getThisUpdate().toInstant(), crl.getNextUpdate() == null ? null : crl.getNextUpdate().toInstant(),
                                    crl.getRevokedCertificates() == null ? 0 : crl.getRevokedCertificates().size(), s.lastSuccessAt == null ? Instant.now() : s.lastSuccessAt);
                        } catch (Exception e) {
                            LOG.warn("stored CRL could not be parsed; ignoring", "issuer", r.endpoint.issuerDn, "error", e.getMessage());
                        }
                    }
                }
                final RevocationDao.IssuerState st = r.state;
                db.run(c -> rdao.upsertIssuer(c, st));
            }
            LOG.info("revocation monitor initialised", "endpoints", ordered.size(), "allowlist", new ArrayList<>(allowlistedUrls));
        } catch (SQLException e) {
            LOG.error("revocation monitor init failed", e);
        }
    }

    /** Refreshes every configured issuer (scheduled). */
    public void refreshAll() {
        for (IssuerRuntime r : ordered) {
            try { refresh(r); }
            catch (Exception e) { LOG.error("CRL refresh failed unexpectedly", e, "issuer", r.endpoint.issuerDn); }
        }
    }

    void refresh(IssuerRuntime r) throws SQLException {
        Instant started = Instant.now();
        r.lastAttempt = started;
        if (!loadIssuerCert(r)) {
            String err = "issuer certificate unavailable: " + r.issuerCertError;
            db.run(c -> rdao.insertFetch(c, r.endpoint.url, r.endpoint.issuerDn, started, Instant.now(), null, null, CrlValidator.ERROR, null, null, null, null, err));
            handleFailure(r, CrlValidator.ERROR, err, started, true);
            return;
        }
        CrlFetcher.Response resp = fetcher.fetch(r.endpoint.url);
        Instant finished = Instant.now();
        if (!resp.ok()) {
            db.run(c -> rdao.insertFetch(c, r.endpoint.url, r.endpoint.issuerDn, started, finished, resp.httpStatus, resp.size(), resp.failureOutcome, null, null, null, null, resp.error));
            handleFailure(r, resp.failureOutcome, resp.error, finished, false);
            return;
        }
        CrlValidator.Result v = CrlValidator.validate(resp.body, r.issuerCert, r.endpoint.issuerDn, r.lastAccepted, finished, cfg.crlMaxBytes);
        db.run(c -> rdao.insertFetch(c, r.endpoint.url, r.endpoint.issuerDn, started, finished, resp.httpStatus, resp.size(), v.outcome,
                v.crlNumber == null ? null : v.crlNumber.toString(), v.thisUpdate, v.nextUpdate, v.revokedCount, v.error));
        if (v.ok()) {
            accept(r, v, resp.body, finished);
        } else {
            LOG.warn("CRL rejected", "issuer", r.endpoint.issuerDn, "url", r.endpoint.url, "outcome", v.outcome, "error", v.error,
                    "crlNumber", v.crlNumber == null ? null : v.crlNumber.toString(), "nextUpdate", v.nextUpdate == null ? null : v.nextUpdate.toString());
            handleFailure(r, v.outcome, v.error, finished, false);
        }
    }

    private boolean loadIssuerCert(IssuerRuntime r) {
        if (r.issuerCert != null) return true;
        try {
            byte[] pem = Files.readAllBytes(Path.of(r.endpoint.issuerCertFile));
            X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(pem));
            if (!Dn.equal(cert.getSubjectX500Principal(), r.endpoint.issuerDn)) {
                r.issuerCertError = "subject '" + cert.getSubjectX500Principal().getName() + "' of " + r.endpoint.issuerCertFile + " does not match configured issuerDn";
                return false;
            }
            r.issuerCert = cert;
            r.issuerCertError = null;
            LOG.info("issuer certificate loaded", "issuer", r.endpoint.issuerDn, "file", r.endpoint.issuerCertFile);
            return true;
        } catch (IOException | java.security.cert.CertificateException | RuntimeException e) {
            r.issuerCertError = e.getClass().getSimpleName() + ": " + e.getMessage();
            return false;
        }
    }

    private void accept(IssuerRuntime r, CrlValidator.Result v, byte[] der, Instant now) throws SQLException {
        CrlValidator.AcceptedCrl accepted = new CrlValidator.AcceptedCrl(v.crl, der, r.endpoint.issuerDn, v.crlNumber, v.thisUpdate, v.nextUpdate, v.revokedCount == null ? 0 : v.revokedCount, now);
        boolean changed = r.lastAccepted == null || !java.util.Arrays.equals(r.lastAccepted.der, der);
        r.lastAccepted = accepted;
        metrics.lastCrlRefreshAt.set(now);
        RevocationDao.IssuerState s = r.state;
        s.status = "FRESH"; s.lastSuccessAt = now; s.lastOutcome = CrlValidator.OK; s.lastError = null;
        s.crlNumber = v.crlNumber == null ? null : v.crlNumber.toString(); s.thisUpdate = v.thisUpdate; s.nextUpdate = v.nextUpdate; s.revokedCount = accepted.revokedCount; s.crlDer = der;
        int[] counts = new int[3];
        db.run(c -> {
            rdao.upsertIssuer(c, s);
            for (String[] cert : certificatesOf(c, r)) {
                String fp = cert[0];
                X509CRLEntry entry = accepted.entryFor(cert[1], cert[2]);
                RevocationDao.Change ch;
                if (entry != null) {
                    Instant revDate = entry.getRevocationDate() == null ? null : entry.getRevocationDate().toInstant();
                    CRLReason reason = entry.getRevocationReason();
                    ch = rdao.apply(c, fp, REVOKED, r.source(), revDate, reason == null ? "unspecified" : reason.name(), s.crlNumber, v.thisUpdate, v.nextUpdate, now);
                    counts[0]++;
                    raiseRevokedUsedIfNeeded(c, fp, revDate, ch.changed ? now : null);
                } else {
                    ch = rdao.apply(c, fp, NOT_REVOKED, r.source(), null, null, s.crlNumber, v.thisUpdate, v.nextUpdate, now);
                    counts[1]++;
                    if (ch.changed && REVOKED.equals(ch.oldStatus)) adao.resolveKey(c, AlertCandidate.REVOKED_CERT_USED + ":" + fp, "certificate no longer listed in CRL");
                }
                if (ch.changed) counts[2]++;
            }
            adao.resolveKey(c, AlertCandidate.CRL_UNAVAILABLE + ":" + r.canonicalDn, "CRL fetched and validated");
            adao.resolveKey(c, AlertCandidate.CRL_STALE + ":" + r.canonicalDn, "fresh CRL fetched and validated");
        });
        if (changed || counts[2] > 0) {
            LOG.info("CRL accepted", "issuer", r.endpoint.issuerDn, "crlNumber", s.crlNumber, "thisUpdate", String.valueOf(v.thisUpdate), "nextUpdate", String.valueOf(v.nextUpdate),
                    "revokedEntries", accepted.revokedCount, "certsRevoked", counts[0], "certsNotRevoked", counts[1], "statusChanges", counts[2]);
        } else {
            LOG.debug("CRL unchanged", "issuer", r.endpoint.issuerDn, "crlNumber", s.crlNumber);
        }
    }

    private void handleFailure(IssuerRuntime r, String outcome, String error, Instant now, boolean misconfigured) throws SQLException {
        metrics.lastCrlFailureAt.set(now);
        RevocationDao.IssuerState s = r.state;
        s.lastFailureAt = now; s.lastError = error; s.lastOutcome = outcome;
        CrlValidator.AcceptedCrl last = r.lastAccepted;
        boolean neverGood = last == null;
        boolean stale = !neverGood && last.nextUpdate != null && !last.nextUpdate.plusSeconds(cfg.crlStaleGraceSeconds).isAfter(now);
        String newStatus = neverGood ? CRL_UNAVAILABLE : (stale ? CRL_STALE : null);
        s.status = misconfigured && neverGood ? "MISCONFIGURED" : (neverGood ? "UNAVAILABLE" : (stale ? "STALE" : "FRESH"));
        db.run(c -> {
            rdao.upsertIssuer(c, s);
            if (newStatus != null) {
                for (String[] cert : certificatesOf(c, r)) {
                    if (REVOKED.equals(cert[3])) continue; // a revocation seen in a validated CRL is never downgraded by a later fetch failure
                    rdao.apply(c, cert[0], newStatus, r.source(), null, null, null, null, null, now);
                }
            }
            AlertCandidate a;
            if (neverGood) {
                a = new AlertCandidate(AlertCandidate.CRL_UNAVAILABLE, AlertCandidate.HIGH, AlertCandidate.CRL_UNAVAILABLE + ":" + r.canonicalDn, null, null, null)
                        .detail("issuer_dn", r.endpoint.issuerDn).detail("url", r.endpoint.url).detail("outcome", outcome).detail("error", error).detail("last_success_at", null);
            } else if (stale) {
                a = new AlertCandidate(AlertCandidate.CRL_STALE, AlertCandidate.HIGH, AlertCandidate.CRL_STALE + ":" + r.canonicalDn, null, null, null)
                        .detail("issuer_dn", r.endpoint.issuerDn).detail("url", r.endpoint.url).detail("outcome", outcome).detail("error", error)
                        .detail("last_good_next_update", String.valueOf(last.nextUpdate)).detail("last_success_at", String.valueOf(s.lastSuccessAt));
            } else {
                a = new AlertCandidate(AlertCandidate.CRL_UNAVAILABLE, AlertCandidate.WARNING, AlertCandidate.CRL_UNAVAILABLE + ":" + r.canonicalDn, null, null, null)
                        .detail("issuer_dn", r.endpoint.issuerDn).detail("url", r.endpoint.url).detail("outcome", outcome).detail("error", error)
                        .detail("note", "last validated CRL is still within its validity window").detail("last_good_next_update", String.valueOf(last.nextUpdate)).detail("last_success_at", String.valueOf(s.lastSuccessAt));
            }
            adao.raise(c, a);
        });
        LOG.warn("CRL refresh failed", "issuer", r.endpoint.issuerDn, "url", r.endpoint.url, "outcome", outcome, "error", error, "issuerStatus", s.status, "certificateStatus", newStatus);
    }

    private void raiseRevokedUsedIfNeeded(Connection c, String fp, Instant revocationDate, Instant statusChangedAt) throws SQLException {
        Instant after = revocationDate;
        Instant used = cdao.lastUseAfter(c, fp, after);
        if (used == null && statusChangedAt != null) used = cdao.lastUseAfter(c, fp, statusChangedAt);
        if (used == null) return;
        CertificateRecord rec = cdao.loadRecord(c, fp);
        if (rec == null) return;
        rec.revocationDate = revocationDate;
        adao.ensure(c, AnomalyRules.revokedCertificateUsed(rec, used, null, null).detail("detected_by", "crl-refresh"));
    }

    private List<String[]> certificatesOf(Connection c, IssuerRuntime r) throws SQLException {
        List<String[]> out = new ArrayList<>();
        for (Map.Entry<String, List<String[]>> e : rdao.certificatesByIssuer(c).entrySet()) {
            if (Dn.equal(e.getKey(), r.endpoint.issuerDn)) out.addAll(e.getValue());
        }
        return out;
    }

    /**
     * Initial revocation status for a newly discovered certificate (called by the ingest writer inside its transaction),
     * using the last validated in-memory CRL when it is fresh so new certificates do not wait for the next refresh.
     */
    public void evaluateNew(Connection c, String fingerprint, String issuerDn, String serialDecimal, String serialHex, Instant now) throws SQLException {
        IssuerRuntime r = issuerDn == null ? null : issuers.get(Dn.canonical(issuerDn));
        if (r == null) { rdao.ensureStatus(c, fingerprint, CRL_NOT_CONFIGURED, null); return; }
        CrlValidator.AcceptedCrl last = r.lastAccepted;
        if (last != null && last.isFresh(now)) {
            X509CRLEntry entry = last.entryFor(serialDecimal, serialHex);
            String crlNumber = last.crlNumber == null ? null : last.crlNumber.toString();
            if (entry != null) {
                CRLReason reason = entry.getRevocationReason();
                rdao.apply(c, fingerprint, REVOKED, r.source(), entry.getRevocationDate() == null ? null : entry.getRevocationDate().toInstant(),
                        reason == null ? "unspecified" : reason.name(), crlNumber, last.thisUpdate, last.nextUpdate, now);
            } else {
                rdao.apply(c, fingerprint, NOT_REVOKED, r.source(), null, null, crlNumber, last.thisUpdate, last.nextUpdate, now);
            }
            return;
        }
        String st = r.state.status;
        String status = "UNAVAILABLE".equals(st) || "MISCONFIGURED".equals(st) ? CRL_UNAVAILABLE : ("STALE".equals(st) ? CRL_STALE : UNKNOWN);
        rdao.ensureStatus(c, fingerprint, status, status.equals(UNKNOWN) ? null : r.source());
    }

    /** Per-issuer state for the API. */
    public List<Map<String, Object>> status(Connection c) throws SQLException {
        Map<String, Map<String, Long>> counts = rdao.statusCountsByIssuer(c);
        List<Map<String, Object>> out = new ArrayList<>();
        Set<String> covered = new LinkedHashSet<>();
        Instant now = Instant.now();
        for (IssuerRuntime r : ordered) {
            Map<String, Object> m = new LinkedHashMap<>();
            RevocationDao.IssuerState s = r.state;
            m.put("issuerDn", r.endpoint.issuerDn);
            m.put("url", r.endpoint.url);
            m.put("issuerCertFile", r.endpoint.issuerCertFile);
            m.put("issuerCertLoaded", r.issuerCert != null);
            m.put("issuerCertError", r.issuerCertError);
            m.put("status", s.status);
            m.put("lastAttemptAt", r.lastAttempt == null ? null : r.lastAttempt.toString());
            m.put("lastSuccessAt", s.lastSuccessAt == null ? null : s.lastSuccessAt.toString());
            m.put("lastSuccessAgeSeconds", s.lastSuccessAt == null ? null : now.getEpochSecond() - s.lastSuccessAt.getEpochSecond());
            m.put("lastFailureAt", s.lastFailureAt == null ? null : s.lastFailureAt.toString());
            m.put("lastOutcome", s.lastOutcome);
            m.put("lastError", s.lastError);
            m.put("crlNumber", s.crlNumber);
            m.put("thisUpdate", s.thisUpdate == null ? null : s.thisUpdate.toString());
            m.put("nextUpdate", s.nextUpdate == null ? null : s.nextUpdate.toString());
            m.put("revokedEntries", s.revokedCount);
            m.put("crlFresh", r.lastAccepted != null && r.lastAccepted.isFresh(now));
            Map<String, Long> cnt = new LinkedHashMap<>();
            for (Map.Entry<String, Map<String, Long>> e : counts.entrySet()) if (Dn.equal(e.getKey(), r.endpoint.issuerDn)) { covered.add(e.getKey()); e.getValue().forEach((k, v) -> cnt.merge(k, v, Long::sum)); }
            m.put("certificateStatusCounts", cnt);
            m.put("recentFetches", rdao.recentFetches(c, r.endpoint.issuerDn, 5));
            out.add(m);
        }
        for (Map.Entry<String, Map<String, Long>> e : counts.entrySet()) {
            if (covered.contains(e.getKey())) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("issuerDn", e.getKey());
            m.put("url", null);
            m.put("status", "NOT_CONFIGURED");
            m.put("certificateStatusCounts", e.getValue());
            out.add(m);
        }
        return out;
    }

    /** Seconds since the last successful refresh per issuer (-1 when never). */
    public Map<String, Double> ageGauges() {
        Map<String, Double> m = new LinkedHashMap<>();
        long now = Instant.now().getEpochSecond();
        for (IssuerRuntime r : ordered) m.put(r.endpoint.issuerDn, r.state.lastSuccessAt == null ? -1d : (double) (now - r.state.lastSuccessAt.getEpochSecond()));
        return m;
    }

    public Map<String, String> issuerStatuses() {
        Map<String, String> m = new LinkedHashMap<>();
        for (IssuerRuntime r : ordered) m.put(r.endpoint.issuerDn, r.state.status);
        return m;
    }
}
