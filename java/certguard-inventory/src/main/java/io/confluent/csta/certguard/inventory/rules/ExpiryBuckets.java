package io.confluent.csta.certguard.inventory.rules;

import io.confluent.csta.certguard.inventory.model.AlertCandidate;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Expiry bucketing and alert windows (kept identical to the CASE expression in v_certificate_inventory). */
public final class ExpiryBuckets {
    public static final List<Integer> ALERT_WINDOWS_DAYS = List.of(1, 7, 15, 30, 60);

    private ExpiryBuckets() { }

    /** Whole days remaining, floored (negative once expired). */
    public static long remainingDays(Instant notAfter, Instant now) {
        return Math.floorDiv(Duration.between(now, notAfter).getSeconds(), 86_400L);
    }

    public static String bucket(Instant notAfter, Instant now) {
        if (notAfter == null) return "UNKNOWN";
        long secs = Duration.between(now, notAfter).getSeconds();
        if (secs <= 0) return "EXPIRED";
        if (secs <= 1 * 86_400L) return "1_DAY";
        if (secs <= 7 * 86_400L) return "7_DAYS";
        if (secs <= 15 * 86_400L) return "15_DAYS";
        if (secs <= 30 * 86_400L) return "30_DAYS";
        if (secs <= 60 * 86_400L) return "60_DAYS";
        if (secs <= 90 * 86_400L) return "90_DAYS";
        return "OVER_90_DAYS";
    }

    public static boolean isExpired(Instant notAfter, Instant now) { return notAfter != null && !notAfter.isAfter(now); }

    /** Alert windows (days) the certificate currently falls into: every window >= the remaining lifetime. Empty when expired. */
    public static List<Integer> windowsHit(Instant notAfter, Instant now) {
        List<Integer> out = new ArrayList<>();
        if (notAfter == null || isExpired(notAfter, now)) return out;
        long secs = Duration.between(now, notAfter).getSeconds();
        for (int w : ALERT_WINDOWS_DAYS) if (secs <= w * 86_400L) out.add(w);
        return out;
    }

    public static String severityForWindow(int windowDays) {
        if (windowDays <= 1) return AlertCandidate.HIGH;
        if (windowDays <= 7) return AlertCandidate.WARNING;
        return AlertCandidate.INFO;
    }

    public static String expiringKey(String fingerprint, int windowDays) { return AlertCandidate.CERT_EXPIRING + ":" + fingerprint + ":" + windowDays; }

    public static String expiredKey(String fingerprint) { return AlertCandidate.CERT_EXPIRED + ":" + fingerprint; }
}
