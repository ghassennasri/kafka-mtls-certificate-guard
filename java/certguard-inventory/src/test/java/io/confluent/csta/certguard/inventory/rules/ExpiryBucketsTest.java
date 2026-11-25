package io.confluent.csta.certguard.inventory.rules;

import io.confluent.csta.certguard.inventory.model.AlertCandidate;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExpiryBucketsTest {
    static final Instant NOW = Instant.parse("2026-11-24T12:00:00Z");

    static Instant plusDays(double d) { return NOW.plusSeconds((long) (d * 86_400)); }

    @Test
    void bucketsFollowTheViewCaseExpression() {
        assertEquals("EXPIRED", ExpiryBuckets.bucket(NOW.minusSeconds(1), NOW));
        assertEquals("EXPIRED", ExpiryBuckets.bucket(NOW, NOW));
        assertEquals("1_DAY", ExpiryBuckets.bucket(plusDays(0.5), NOW));
        assertEquals("1_DAY", ExpiryBuckets.bucket(plusDays(1), NOW));
        assertEquals("7_DAYS", ExpiryBuckets.bucket(plusDays(3), NOW));
        assertEquals("15_DAYS", ExpiryBuckets.bucket(plusDays(10), NOW));
        assertEquals("30_DAYS", ExpiryBuckets.bucket(plusDays(29.9), NOW));
        assertEquals("60_DAYS", ExpiryBuckets.bucket(plusDays(45), NOW));
        assertEquals("90_DAYS", ExpiryBuckets.bucket(plusDays(90), NOW));
        assertEquals("OVER_90_DAYS", ExpiryBuckets.bucket(plusDays(91), NOW));
        assertEquals("UNKNOWN", ExpiryBuckets.bucket(null, NOW));
    }

    @Test
    void remainingDaysIsFloored() {
        assertEquals(3, ExpiryBuckets.remainingDays(plusDays(3.9), NOW));
        assertEquals(0, ExpiryBuckets.remainingDays(plusDays(0.2), NOW));
        assertEquals(-1, ExpiryBuckets.remainingDays(NOW.minusSeconds(1), NOW));
        assertEquals(-3, ExpiryBuckets.remainingDays(plusDays(-2.5), NOW));
    }

    @Test
    void windowsHitAreCumulative() {
        assertEquals(List.of(7, 15, 30, 60), ExpiryBuckets.windowsHit(plusDays(3), NOW));
        assertEquals(List.of(1, 7, 15, 30, 60), ExpiryBuckets.windowsHit(plusDays(0.1), NOW));
        assertEquals(List.of(60), ExpiryBuckets.windowsHit(plusDays(59), NOW));
        assertTrue(ExpiryBuckets.windowsHit(plusDays(61), NOW).isEmpty());
        assertTrue(ExpiryBuckets.windowsHit(NOW.minusSeconds(5), NOW).isEmpty(), "expired certificates get CERT_EXPIRED, not CERT_EXPIRING");
        assertTrue(ExpiryBuckets.isExpired(NOW, NOW));
        assertFalse(ExpiryBuckets.isExpired(NOW.plusSeconds(1), NOW));
    }

    @Test
    void severityAndKeys() {
        assertEquals(AlertCandidate.HIGH, ExpiryBuckets.severityForWindow(1));
        assertEquals(AlertCandidate.WARNING, ExpiryBuckets.severityForWindow(7));
        assertEquals(AlertCandidate.INFO, ExpiryBuckets.severityForWindow(30));
        assertEquals("CERT_EXPIRING:abc:7", ExpiryBuckets.expiringKey("abc", 7));
        assertEquals("CERT_EXPIRED:abc", ExpiryBuckets.expiredKey("abc"));
    }
}
