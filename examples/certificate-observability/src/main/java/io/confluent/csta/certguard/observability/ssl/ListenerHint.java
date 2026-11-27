package io.confluent.csta.certguard.observability.ssl;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds the listener an SSL engine factory serves. Kafka does not tell an SSL engine factory its listener, so each
 * listener carries a hint, {@code listener.name.<l>.certguard.observability.listener.name=<NAME>}.
 *
 * <p>Kafka passes every original broker setting to each listener's factory, including the hints of all listeners, but
 * it consumes the current listener's own {@code listener.name.<l>.ssl.truststore.location} (or keystore) into the
 * effective {@code ssl.*} value. The current listener is therefore the hinted listener whose prefixed store setting is
 * absent. When that does not single out one listener (for example, identical settings on all listeners), the result is
 * null and events carry no listener rather than a guessed one.
 */
final class ListenerHint {
    static final String KEY = "certguard.observability.listener.name";
    private static final Pattern HINT = Pattern.compile("^listener\\.name\\.([a-z0-9_-]+)\\." + Pattern.quote(KEY) + "$");

    private ListenerHint() {}

    static String detect(Map<String, ?> configs) {
        Object direct = configs.get(KEY);
        if (direct != null) return direct.toString();
        Map<String, String> hints = new LinkedHashMap<>();
        for (Map.Entry<String, ?> e : configs.entrySet()) {
            Matcher m = HINT.matcher(e.getKey());
            if (m.matches() && e.getValue() != null) hints.put(m.group(1), e.getValue().toString());
        }
        if (hints.isEmpty()) return null;
        if (hints.size() == 1) return hints.values().iterator().next();
        List<String> consumed = new ArrayList<>();
        for (String l : hints.keySet())
            if (configs.get("listener.name." + l + ".ssl.truststore.location") == null && configs.get("listener.name." + l + ".ssl.keystore.location") == null)
                consumed.add(l);
        if (consumed.size() == 1) return hints.get(consumed.get(0));
        Object ts = configs.get("ssl.truststore.location");
        String match = null;
        for (String l : hints.keySet()) {
            Object v = configs.get("listener.name." + l + ".ssl.truststore.location");
            if (ts != null && v != null && ts.toString().equals(v.toString())) {
                if (match != null) return null;   // several listeners share this truststore: ambiguous
                match = hints.get(l);
            }
        }
        return match;
    }
}
