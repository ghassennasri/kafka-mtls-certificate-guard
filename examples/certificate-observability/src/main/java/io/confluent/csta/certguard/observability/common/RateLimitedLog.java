package io.confluent.csta.certguard.observability.common;

import org.slf4j.Logger;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/** Logs a given kind of problem at most once per interval, with the number of occurrences suppressed in between. */
public final class RateLimitedLog {
    private final Logger log;
    private final long intervalMs;
    private final ConcurrentHashMap<String, long[]> last = new ConcurrentHashMap<>();   // key -> {lastLoggedMs, suppressed}
    private final AtomicLong suppressedTotal = new AtomicLong();

    public RateLimitedLog(Logger log, long intervalMs) { this.log = log; this.intervalMs = intervalMs; }

    public void warn(String key, String format, Object... args) {
        long now = System.currentTimeMillis();
        long[] s = last.computeIfAbsent(key, k -> new long[]{0, 0});
        long suppressed;
        synchronized (s) {
            if (now - s[0] < intervalMs) { s[1]++; suppressedTotal.incrementAndGet(); return; }
            suppressed = s[1];
            s[0] = now;
            s[1] = 0;
        }
        if (suppressed > 0) log.warn(format + " (" + suppressed + " similar messages suppressed)", args);
        else log.warn(format, args);
    }

    public long suppressedTotal() { return suppressedTotal.get(); }
}
