package io.confluent.csta.certguard.observability.common;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Cheap identifiers for the events of one TLS connection: a random per-JVM prefix and a counter (no SecureRandom call
 * on the network thread). The validation event and the principal event of the same connection share the identifier.
 */
public final class ConnectionIds {
    private static final String BOOT = UUID.randomUUID().toString().substring(0, 13);
    private static final AtomicLong SEQ = new AtomicLong();

    private ConnectionIds() {}

    public static String next() { return BOOT + "-" + SEQ.incrementAndGet(); }
}
