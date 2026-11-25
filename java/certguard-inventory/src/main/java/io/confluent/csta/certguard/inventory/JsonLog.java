package io.confluent.csta.certguard.inventory;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.PrintStream;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/** Minimal structured (one JSON object per line) logger writing to stdout. */
public final class JsonLog {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final PrintStream OUT = System.out;
    private static volatile int threshold = 20; // INFO

    private final String logger;

    private JsonLog(String logger) { this.logger = logger; }

    public static JsonLog get(Class<?> c) { return new JsonLog(c.getSimpleName()); }

    public static void setLevel(String level) { threshold = levelValue(level); }

    private static int levelValue(String level) {
        switch (level == null ? "INFO" : level.toUpperCase()) {
            case "DEBUG": return 10;
            case "WARN": return 30;
            case "ERROR": return 40;
            default: return 20;
        }
    }

    public void debug(String msg, Object... kv) { log("DEBUG", msg, null, kv); }
    public void info(String msg, Object... kv) { log("INFO", msg, null, kv); }
    public void warn(String msg, Object... kv) { log("WARN", msg, null, kv); }
    public void error(String msg, Throwable t, Object... kv) { log("ERROR", msg, t, kv); }

    private void log(String level, String msg, Throwable t, Object... kv) {
        if (levelValue(level) < threshold) return;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ts", Instant.now().toString());
        m.put("level", level);
        m.put("logger", logger);
        m.put("thread", Thread.currentThread().getName());
        m.put("msg", msg);
        for (int i = 0; i + 1 < kv.length; i += 2) m.put(String.valueOf(kv[i]), kv[i + 1]);
        if (t != null) {
            m.put("error", t.getClass().getName() + ": " + t.getMessage());
            StackTraceElement[] st = t.getStackTrace();
            if (st.length > 0) m.put("at", st[0].toString());
        }
        try { OUT.println(MAPPER.writeValueAsString(m)); }
        catch (JsonProcessingException e) { OUT.println("{\"level\":\"ERROR\",\"msg\":\"log serialization failed\"}"); }
    }
}
