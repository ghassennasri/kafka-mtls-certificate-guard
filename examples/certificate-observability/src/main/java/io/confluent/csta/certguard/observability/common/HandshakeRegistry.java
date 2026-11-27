package io.confluent.csta.certguard.observability.common;

import javax.net.ssl.SSLSession;
import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Hands the connection identifier and source port seen by the trust manager over to the principal builder of the same
 * connection, when both extensions are deployed. Keyed by SSLSession <em>identity</em> (the handshake session object
 * becomes the connection's session at the end of a full handshake), weakly, so an entry disappears with its session.
 * The principal builder removes the entry it uses; the size is capped, entries beyond the cap are not recorded
 * (the principal event then simply carries its own identifier).
 */
public final class HandshakeRegistry {
    public static final class Handshake {
        public final String connectionId;
        public final Integer sourcePort;
        public Handshake(String connectionId, Integer sourcePort) { this.connectionId = connectionId; this.sourcePort = sourcePort; }
    }

    private static final class Key extends WeakReference<SSLSession> {
        private final int hash;
        Key(SSLSession s, ReferenceQueue<SSLSession> q) { super(s, q); hash = System.identityHashCode(s); }
        @Override public int hashCode() { return hash; }
        @Override public boolean equals(Object o) { return o instanceof Key && ((Key) o).get() != null && ((Key) o).get() == get(); }
    }

    private final Map<Key, Handshake> map = new HashMap<>();
    private final ReferenceQueue<SSLSession> collected = new ReferenceQueue<>();
    private final int maxEntries;
    public final AtomicLong overflow = new AtomicLong();

    public HandshakeRegistry(int maxEntries) { this.maxEntries = maxEntries; }

    public void put(SSLSession session, Handshake h) {
        if (session == null) return;
        synchronized (map) {
            expunge();
            if (map.size() >= maxEntries) { overflow.incrementAndGet(); return; }
            map.put(new Key(session, collected), h);
        }
    }

    /** Returns and forgets the handshake recorded for this session, or null (resumed session, other node, or not recorded). */
    public Handshake take(SSLSession session) {
        if (session == null) return null;
        synchronized (map) {
            expunge();
            return map.remove(new Key(session, null));
        }
    }

    public int size() { synchronized (map) { expunge(); return map.size(); } }

    private void expunge() {
        for (Object k; (k = collected.poll()) != null; ) map.remove(k);
    }
}
