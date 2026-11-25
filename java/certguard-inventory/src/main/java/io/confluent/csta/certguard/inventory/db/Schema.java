package io.confluent.csta.certguard.inventory.db;

import io.confluent.csta.certguard.inventory.JsonLog;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/** Applies the schema scripts embedded in the jar (src/main/resources/sql); every statement is re-runnable. */
public final class Schema {
    private static final JsonLog LOG = JsonLog.get(Schema.class);
    private static final String[] SCRIPTS = {"sql/001_schema.sql"};

    private Schema() { }

    public static void apply(Db db, int recentWindowSeconds) throws SQLException, IOException {
        for (String script : SCRIPTS) {
            String sql = read(script);
            db.run(c -> {
                try (Statement st = c.createStatement()) {
                    for (String stmt : split(sql)) st.execute(stmt);
                }
            });
            LOG.info("schema applied", "script", script);
        }
        db.run(c -> {
            try (var ps = c.prepareStatement("INSERT INTO collector_settings(key,value,updated_at) VALUES ('recent_window_seconds',?,now()) " +
                    "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()")) {
                ps.setString(1, Integer.toString(recentWindowSeconds));
                ps.executeUpdate();
            }
        });
    }

    private static String read(String resource) throws IOException {
        try (InputStream in = Schema.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) throw new IOException("schema resource not found: " + resource);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /** Splits on ';' outside quotes/dollar-quotes/comments so statements can be executed one by one. */
    static List<String> split(String sql) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inSingle = false, inLineComment = false, inDollar = false;
        for (int i = 0; i < sql.length(); i++) {
            char ch = sql.charAt(i);
            if (inLineComment) { if (ch == '\n') { inLineComment = false; cur.append(ch); } continue; }
            if (!inSingle && !inDollar && ch == '-' && i + 1 < sql.length() && sql.charAt(i + 1) == '-') { inLineComment = true; i++; continue; }
            if (!inSingle && ch == '$' && i + 1 < sql.length() && sql.charAt(i + 1) == '$') { inDollar = !inDollar; cur.append("$$"); i++; continue; }
            if (!inDollar && ch == '\'') inSingle = !inSingle;
            if (ch == ';' && !inSingle && !inDollar) {
                String s = cur.toString().trim();
                if (!s.isEmpty()) out.add(s);
                cur.setLength(0);
                continue;
            }
            cur.append(ch);
        }
        String tail = cur.toString().trim();
        if (!tail.isEmpty()) out.add(tail);
        return out;
    }
}
