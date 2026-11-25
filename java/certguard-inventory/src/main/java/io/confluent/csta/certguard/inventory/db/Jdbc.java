package io.confluent.csta.certguard.inventory.db;

import com.fasterxml.jackson.core.JsonProcessingException;
import io.confluent.csta.certguard.inventory.Json;

import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Small JDBC helpers: nullable binds, text[]/inet handling, row-to-map mapping. */
public final class Jdbc {
    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final Pattern IPV6 = Pattern.compile("^[0-9a-fA-F:.]+$");

    private Jdbc() { }

    public static void setInstant(PreparedStatement ps, int i, Instant v) throws SQLException {
        if (v == null) ps.setNull(i, Types.TIMESTAMP_WITH_TIMEZONE); else ps.setTimestamp(i, Timestamp.from(v));
    }

    public static void setInt(PreparedStatement ps, int i, Integer v) throws SQLException {
        if (v == null) ps.setNull(i, Types.INTEGER); else ps.setInt(i, v);
    }

    public static void setBool(PreparedStatement ps, int i, Boolean v) throws SQLException {
        if (v == null) ps.setNull(i, Types.BOOLEAN); else ps.setBoolean(i, v);
    }

    public static void setTextArray(Connection c, PreparedStatement ps, int i, Collection<String> v) throws SQLException {
        Array a = c.createArrayOf("text", v == null ? new String[0] : v.toArray(new String[0]));
        ps.setArray(i, a);
    }

    /** Binds a jsonb parameter (use '?::jsonb' in the SQL). */
    public static void setJson(PreparedStatement ps, int i, Object v) throws SQLException {
        if (v == null) { ps.setNull(i, Types.VARCHAR); return; }
        try { ps.setString(i, v instanceof String ? (String) v : Json.MAPPER.writeValueAsString(v)); }
        catch (JsonProcessingException e) { throw new SQLException("json serialization failed", e); }
    }

    public static Instant getInstant(ResultSet rs, String col) throws SQLException {
        Timestamp t = rs.getTimestamp(col);
        return t == null ? null : t.toInstant();
    }

    public static Instant getInstant(ResultSet rs, int col) throws SQLException {
        Timestamp t = rs.getTimestamp(col);
        return t == null ? null : t.toInstant();
    }

    public static List<String> getTextArray(ResultSet rs, String col) throws SQLException {
        Array a = rs.getArray(col);
        List<String> out = new ArrayList<>();
        if (a == null) return out;
        Object[] arr = (Object[]) a.getArray();
        for (Object o : arr) out.add(o == null ? null : o.toString());
        return out;
    }

    /** Returns the IP literal if it is syntactically an IP address (never triggers DNS), else null. */
    public static String ipOrNull(String s) {
        if (s == null) return null;
        String t = s.trim();
        if (t.isEmpty()) return null;
        int pct = t.indexOf('%');
        if (pct > 0) t = t.substring(0, pct);
        if (IPV4.matcher(t).matches()) {
            for (String p : t.split("\\.")) if (Integer.parseInt(p) > 255) return null;
            return t;
        }
        if (t.contains(":") && IPV6.matcher(t).matches()) {
            // A string with ":" is parsed as an IPv6 literal, never resolved through DNS; invalid ones throw.
            try { java.net.InetAddress.getByName(t); return t; } catch (java.net.UnknownHostException e) { return null; }
        }
        return null;
    }

    /** Strips an optional /mask from an inet text value. */
    public static String hostOf(String inet) {
        if (inet == null) return null;
        int slash = inet.indexOf('/');
        return slash > 0 ? inet.substring(0, slash) : inet;
    }

    public static List<Map<String, Object>> rows(ResultSet rs) throws SQLException {
        ResultSetMetaData md = rs.getMetaData();
        int n = md.getColumnCount();
        List<Map<String, Object>> out = new ArrayList<>();
        while (rs.next()) {
            Map<String, Object> row = new LinkedHashMap<>();
            for (int i = 1; i <= n; i++) row.put(md.getColumnLabel(i), value(rs, i, md.getColumnType(i), md.getColumnTypeName(i)));
            out.add(row);
        }
        return out;
    }

    private static Object value(ResultSet rs, int i, int type, String typeName) throws SQLException {
        switch (type) {
            case Types.TIMESTAMP:
            case Types.TIMESTAMP_WITH_TIMEZONE: {
                Timestamp t = rs.getTimestamp(i);
                return t == null ? null : t.toInstant().toString();
            }
            case Types.ARRAY: {
                Array a = rs.getArray(i);
                if (a == null) return null;
                Object[] arr = (Object[]) a.getArray();
                List<Object> l = new ArrayList<>(arr.length);
                for (Object o : arr) l.add(o == null ? null : o.toString());
                return l;
            }
            case Types.OTHER: {
                Object o = rs.getObject(i);
                if (o == null) return null;
                if ("jsonb".equals(typeName) || "json".equals(typeName)) {
                    try { return Json.MAPPER.readTree(o.toString()); } catch (JsonProcessingException e) { return o.toString(); }
                }
                return o.toString();
            }
            case Types.BIGINT: { long v = rs.getLong(i); return rs.wasNull() ? null : v; }
            case Types.INTEGER:
            case Types.SMALLINT: { int v = rs.getInt(i); return rs.wasNull() ? null : v; }
            case Types.DOUBLE:
            case Types.FLOAT:
            case Types.REAL:
            case Types.NUMERIC:
            case Types.DECIMAL: { double v = rs.getDouble(i); return rs.wasNull() ? null : v; }
            case Types.BOOLEAN:
            case Types.BIT: { boolean v = rs.getBoolean(i); return rs.wasNull() ? null : v; }
            default: {
                Object o = rs.getObject(i);
                return o == null ? null : (o instanceof Number || o instanceof Boolean ? o : o.toString());
            }
        }
    }
}
