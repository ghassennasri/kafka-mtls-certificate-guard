package io.confluent.csta.certguard.common.revocation;

import java.math.BigInteger;
import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Immutable, point-in-time view of the revocation information known locally. Built asynchronously by
 * {@link RevocationSnapshotManager}; consulted synchronously (map lookups only) on Kafka network threads.
 */
public final class RevocationSnapshot {
    public enum SourceStatus { FRESH, STALE, UNAVAILABLE }

    public static final class RevokedEntry {
        public final BigInteger serial;
        public final Instant revocationDate;
        public final String reason;

        public RevokedEntry(BigInteger serial, Instant revocationDate, String reason) {
            this.serial = serial; this.revocationDate = revocationDate; this.reason = reason;
        }
    }

    /** State of one configured CRL source (one issuing CA). */
    public static final class IssuerState {
        public final String issuerDn;
        public final String url;
        public final SourceStatus status;
        public final BigInteger crlNumber;
        public final Instant thisUpdate;
        public final Instant nextUpdate;
        public final Instant lastSuccessfulFetch;
        public final Instant lastAttempt;
        public final String lastError;
        public final Map<BigInteger, RevokedEntry> revoked;

        public IssuerState(String issuerDn, String url, SourceStatus status, BigInteger crlNumber, Instant thisUpdate, Instant nextUpdate,
                           Instant lastSuccessfulFetch, Instant lastAttempt, String lastError, Map<BigInteger, RevokedEntry> revoked) {
            this.issuerDn = issuerDn; this.url = url; this.status = status; this.crlNumber = crlNumber; this.thisUpdate = thisUpdate;
            this.nextUpdate = nextUpdate; this.lastSuccessfulFetch = lastSuccessfulFetch; this.lastAttempt = lastAttempt;
            this.lastError = lastError; this.revoked = Collections.unmodifiableMap(revoked);
        }

        public IssuerState withStatus(SourceStatus s) {
            return new IssuerState(issuerDn, url, s, crlNumber, thisUpdate, nextUpdate, lastSuccessfulFetch, lastAttempt, lastError, revoked);
        }

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("issuerDn", issuerDn); m.put("url", url); m.put("status", status.name());
            m.put("crlNumber", crlNumber == null ? null : crlNumber.toString());
            m.put("thisUpdate", thisUpdate == null ? null : thisUpdate.toString());
            m.put("nextUpdate", nextUpdate == null ? null : nextUpdate.toString());
            m.put("lastSuccessfulFetch", lastSuccessfulFetch == null ? null : lastSuccessfulFetch.toString());
            m.put("lastAttempt", lastAttempt == null ? null : lastAttempt.toString());
            m.put("lastError", lastError); m.put("revokedCount", revoked.size());
            return m;
        }
    }

    public enum Lookup { REVOKED, NOT_REVOKED, STALE, UNAVAILABLE, NOT_CONFIGURED }

    public static final class Result {
        public final Lookup lookup;
        public final RevokedEntry entry;
        public final IssuerState issuer;
        Result(Lookup lookup, RevokedEntry entry, IssuerState issuer) { this.lookup = lookup; this.entry = entry; this.issuer = issuer; }
    }

    public static final RevocationSnapshot EMPTY = new RevocationSnapshot(0, Collections.emptyMap(), Instant.EPOCH);

    public final long version;
    public final Map<String, IssuerState> issuers;
    public final Instant builtAt;

    public RevocationSnapshot(long version, Map<String, IssuerState> issuers, Instant builtAt) {
        this.version = version; this.issuers = Collections.unmodifiableMap(new HashMap<>(issuers)); this.builtAt = builtAt;
    }

    /** O(1) lookup; safe on network threads. */
    public Result lookup(String issuerDn, BigInteger serial) {
        IssuerState st = issuers.get(issuerDn);
        if (st == null) return new Result(Lookup.NOT_CONFIGURED, null, null);
        if (st.status == SourceStatus.UNAVAILABLE) return new Result(Lookup.UNAVAILABLE, null, st);
        RevokedEntry e = st.revoked.get(serial);
        if (e != null) return new Result(Lookup.REVOKED, e, st);
        return new Result(st.status == SourceStatus.STALE ? Lookup.STALE : Lookup.NOT_REVOKED, null, st);
    }

    public Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("version", version); m.put("builtAt", builtAt.toString());
        Map<String, Object> is = new LinkedHashMap<>();
        for (IssuerState s : issuers.values()) is.put(s.issuerDn, s.toMap());
        m.put("issuers", is);
        return m;
    }
}
