package io.confluent.csta.certguard.inventory.api;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.confluent.csta.certguard.inventory.Config;
import io.confluent.csta.certguard.inventory.EventWriter;
import io.confluent.csta.certguard.inventory.Json;
import io.confluent.csta.certguard.inventory.JsonLog;
import io.confluent.csta.certguard.inventory.Metrics;
import io.confluent.csta.certguard.inventory.crl.RevocationMonitor;
import io.confluent.csta.certguard.inventory.db.AlertDao;
import io.confluent.csta.certguard.inventory.db.CertificateDao;
import io.confluent.csta.certguard.inventory.db.Db;
import io.confluent.csta.certguard.inventory.db.IdentityDao;
import io.confluent.csta.certguard.inventory.model.CertificateMeta;
import io.confluent.csta.certguard.inventory.model.Event;
import io.confluent.csta.certguard.inventory.model.Identity;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Plain JDK HTTP server exposing ingest, read API, health and Prometheus metrics. */
public final class HttpApi {
    private static final JsonLog LOG = JsonLog.get(HttpApi.class);
    private static final Pattern CERT_DETAIL = Pattern.compile("^/api/v1/certificates/([0-9a-fA-F:]+)$");
    private static final Pattern CERT_RETIRE = Pattern.compile("^/api/v1/certificates/([0-9a-fA-F:]+)/retire$");
    private static final Pattern IDENTITY = Pattern.compile("^/api/v1/identities/([^/]+)$");
    private static final Pattern IDENTITY_CERTS = Pattern.compile("^/api/v1/identities/([^/]+)/certificates$");
    private static final Pattern ALERT_RESOLVE = Pattern.compile("^/api/v1/alerts/(\\d+)/resolve$");

    private final Config cfg;
    private final Db db;
    private final Metrics metrics;
    private final EventWriter writer;
    private final RevocationMonitor revocation;
    private final Runnable onIdentityChange;
    private final CertificateDao cdao = new CertificateDao();
    private final IdentityDao idao = new IdentityDao();
    private final AlertDao adao = new AlertDao();
    private HttpServer server;
    private ExecutorService executor;

    public HttpApi(Config cfg, Db db, Metrics metrics, EventWriter writer, RevocationMonitor revocation, Runnable onIdentityChange) {
        this.cfg = cfg; this.db = db; this.metrics = metrics; this.writer = writer; this.revocation = revocation; this.onIdentityChange = onIdentityChange;
    }

    public void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(cfg.httpBind, cfg.httpPort), 256);
        executor = Executors.newFixedThreadPool(cfg.httpThreads, r -> { Thread t = new Thread(r, "http"); t.setDaemon(true); return t; });
        server.setExecutor(executor);
        server.createContext("/", this::dispatch);
        server.start();
        LOG.info("http server started", "bind", cfg.httpBind, "port", cfg.httpPort);
    }

    public void stop() {
        if (server != null) server.stop(1);
        if (executor != null) { executor.shutdown(); try { executor.awaitTermination(2, TimeUnit.SECONDS); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); } }
    }

    // ------------------------------------------------------------------ routing

    private void dispatch(HttpExchange ex) throws IOException {
        long t0 = System.nanoTime();
        String method = ex.getRequestMethod();
        String path = ex.getRequestURI().getPath();
        int status = 500;
        try {
            status = route(ex, method, path);
        } catch (BadRequest e) {
            status = sendJson(ex, 400, Map.of("error", e.getMessage()));
        } catch (SQLException e) {
            LOG.error("request failed (db)", e, "method", method, "path", path);
            status = sendJson(ex, 503, Map.of("error", "database error", "detail", String.valueOf(e.getMessage())));
        } catch (Exception e) {
            LOG.error("request failed", e, "method", method, "path", path);
            status = sendJson(ex, 500, Map.of("error", "internal error", "detail", String.valueOf(e.getMessage())));
        } finally {
            ex.close();
            if (!path.equals("/healthz") && !path.equals("/metrics"))
                LOG.debug("http", "method", method, "path", path, "status", status, "ms", (System.nanoTime() - t0) / 1_000_000);
        }
    }

    private int route(HttpExchange ex, String method, String path) throws Exception {
        Map<String, String> q = query(ex);
        if (path.equals("/healthz")) return health(ex);
        if (path.equals("/metrics")) return metrics(ex);
        if (path.equals("/api/v1/events") && method.equals("POST")) return ingest(ex);
        if (path.equals("/api/v1/health")) return healthDetail(ex);
        if (path.equals("/api/v1/config") && method.equals("GET")) return sendJson(ex, 200, cfg.effectiveValues());
        if (path.equals("/api/v1/certificates") && method.equals("GET")) return sendJson(ex, 200, db.query(c -> cdao.inventory(c, filter(q))));
        if (path.equals("/api/v1/certificates.csv") && method.equals("GET")) return csv(ex, db.query(c -> cdao.inventory(c, filter(q))));
        Matcher m;
        if ((m = CERT_DETAIL.matcher(path)).matches() && method.equals("GET")) {
            String fp = CertificateMeta.normalizeHex(m.group(1));
            Map<String, Object> d = db.query(c -> cdao.detail(c, fp));
            return d == null ? sendJson(ex, 404, Map.of("error", "unknown fingerprint")) : sendJson(ex, 200, d);
        }
        if ((m = CERT_RETIRE.matcher(path)).matches() && method.equals("POST")) {
            String fp = CertificateMeta.normalizeHex(m.group(1));
            boolean ok = db.tx(c -> cdao.retire(c, fp));
            return ok ? sendJson(ex, 200, Map.of("fingerprint", fp, "lifecycleStatus", "RETIRED")) : sendJson(ex, 404, Map.of("error", "unknown fingerprint"));
        }
        if (path.equals("/api/v1/alerts") && method.equals("GET")) {
            String status = q.getOrDefault("status", "OPEN");
            if (status.equalsIgnoreCase("ALL")) status = null;
            final String st = status;
            return sendJson(ex, 200, db.query(c -> adao.list(c, st, q.get("type"), q.get("fingerprint"), intParam(q, "limit", 500))));
        }
        if ((m = ALERT_RESOLVE.matcher(path)).matches() && method.equals("POST")) {
            long id = Long.parseLong(m.group(1));
            JsonNode body = readJson(ex);
            String reason = body != null && body.hasNonNull("reason") ? body.get("reason").asText() : "resolved via API";
            boolean ok = db.tx(c -> adao.resolveById(c, id, reason));
            return ok ? sendJson(ex, 200, Map.of("id", id, "status", "RESOLVED")) : sendJson(ex, 404, Map.of("error", "no open alert with that id"));
        }
        if (path.equals("/api/v1/identities") && method.equals("GET")) return sendJson(ex, 200, db.query(idao::listForApi));
        if (path.equals("/api/v1/identities") && method.equals("POST")) {
            Identity id = Json.MAPPER.treeToValue(requireJson(ex), Identity.class);
            validateIdentity(id);
            db.run(c -> idao.upsert(c, id));
            onIdentityChange.run();
            return sendJson(ex, 200, Map.of("principal", id.principal, "status", "ACTIVE"));
        }
        if ((m = IDENTITY_CERTS.matcher(path)).matches() && method.equals("POST")) {
            String principal = decode(m.group(1));
            JsonNode body = requireJson(ex);
            String fp = text(body, "fingerprint");
            if (fp == null) throw new BadRequest("fingerprint is required");
            String status = body.hasNonNull("status") ? body.get("status").asText() : "REGISTERED";
            Instant overlap = body.hasNonNull("overlapUntil") ? Instant.parse(body.get("overlapUntil").asText()) : null;
            boolean exists = db.query(c -> idao.get(c, principal) != null);
            if (!exists) return sendJson(ex, 404, Map.of("error", "unknown principal"));
            db.run(c -> { idao.registerCertificate(c, principal, fp, status, overlap); idao.rederiveCertificateTypes(c, principal); });
            onIdentityChange.run();
            return sendJson(ex, 200, Map.of("principal", principal, "fingerprint", CertificateMeta.normalizeHex(fp), "status", "RETIRED".equalsIgnoreCase(status) ? "RETIRED" : "REGISTERED"));
        }
        if ((m = IDENTITY.matcher(path)).matches() && method.equals("DELETE")) {
            String principal = decode(m.group(1));
            boolean ok = db.tx(c -> idao.offboard(c, principal));
            if (ok) onIdentityChange.run();
            return ok ? sendJson(ex, 200, Map.of("principal", principal, "status", "OFFBOARDED")) : sendJson(ex, 404, Map.of("error", "unknown principal"));
        }
        if ((m = IDENTITY.matcher(path)).matches() && method.equals("GET")) {
            String principal = decode(m.group(1));
            Identity id = db.query(c -> idao.get(c, principal));
            return id == null ? sendJson(ex, 404, Map.of("error", "unknown principal")) : sendJson(ex, 200, id);
        }
        if (path.equals("/api/v1/revocation") && method.equals("GET")) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("issuers", db.query(revocation::status));
            out.put("allowlistedUrls", revocation.allowlistedUrls());
            return sendJson(ex, 200, out);
        }
        if (path.equals("/api/v1/revocation/refresh") && method.equals("POST")) {
            revocation.refreshAll();
            return sendJson(ex, 200, Map.of("issuers", db.query(revocation::status)));
        }
        if (path.equals("/api/v1/observations") && method.equals("GET")) {
            String fp = q.get("fingerprint") == null ? null : CertificateMeta.normalizeHex(q.get("fingerprint"));
            return sendJson(ex, 200, db.query(c -> cdao.observations(c, fp, q.get("principal"), q.get("event_type"), intParam(q, "limit", 200))));
        }
        return sendJson(ex, 404, Map.of("error", "not found", "path", path));
    }

    // ------------------------------------------------------------------ handlers

    private int ingest(HttpExchange ex) throws IOException {
        if (!writer.isAlive()) return sendJson(ex, 503, Map.of("error", "event writer stopped; see the service log"));
        byte[] body = readBody(ex);
        if (body == null) { metrics.requestsRejected.incrementAndGet(); return sendJson(ex, 413, Map.of("error", "body exceeds " + cfg.maxBodyBytes + " bytes")); }
        List<Event> events;
        try {
            JsonNode root = Json.MAPPER.readTree(body);
            if (root == null || root.isNull()) throw new BadRequest("empty body");
            if (root.isObject()) events = List.of(Json.MAPPER.treeToValue(root, Event.class));
            else events = Json.MAPPER.convertValue(root, new TypeReference<List<Event>>() { });
        } catch (BadRequest e) {
            throw e;
        } catch (Exception e) {
            metrics.requestsRejected.incrementAndGet();
            return sendJson(ex, 400, Map.of("error", "invalid JSON", "detail", String.valueOf(e.getMessage())));
        }
        int accepted = 0, invalid = 0, dropped = 0;
        for (Event e : events) {
            metrics.eventsReceived.incrementAndGet();
            if (e == null || !e.isValid()) { invalid++; metrics.eventsInvalid.incrementAndGet(); continue; }
            if (writer.offer(e)) accepted++; else dropped++;
        }
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("accepted", accepted); resp.put("invalid", invalid); resp.put("dropped", dropped); resp.put("queueSize", writer.queueSize());
        return sendJson(ex, 202, resp);   // dropped > 0: queue full; brokers still have every event in their local audit file
    }

    private int health(HttpExchange ex) throws IOException {
        boolean dbOk = db.ping();
        boolean ok = dbOk && writer.isAlive();
        return sendJson(ex, ok ? 200 : 503, Map.of("status", ok ? "ok" : "degraded", "db", dbOk, "writer", writer.isAlive(), "queueSize", writer.queueSize()));
    }

    private int healthDetail(HttpExchange ex) throws IOException {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("status", db.isHealthy() && writer.isAlive() ? "ok" : "degraded");
        m.put("startedAt", metrics.startedAt.toString());
        m.put("dbOk", db.isHealthy());
        m.put("writerAlive", writer.isAlive());
        m.put("queueSize", writer.queueSize());
        m.put("queueCapacity", writer.queueCapacity());
        m.put("eventsReceived", metrics.eventsReceived.get());
        m.put("eventsPersisted", metrics.eventsPersisted.get());
        m.put("eventsDuplicate", metrics.eventsDuplicate.get());
        m.put("eventsInvalid", metrics.eventsInvalid.get());
        m.put("eventsDropped", metrics.eventsDropped.get());
        m.put("batchesFailed", metrics.batchesFailed.get());
        m.put("lastIngestAt", String.valueOf(metrics.lastIngestAt.get()));
        m.put("lastCrlRefreshAt", String.valueOf(metrics.lastCrlRefreshAt.get()));
        m.put("lastCrlFailureAt", String.valueOf(metrics.lastCrlFailureAt.get()));
        m.put("crlIssuers", revocation.issuerStatuses());
        return sendJson(ex, 200, m);
    }

    private int metrics(HttpExchange ex) throws IOException {
        StringBuilder sb = new StringBuilder(4096);
        counter(sb, "collector_events_received_total", "Events received on /api/v1/events", metrics.eventsReceived.get());
        counter(sb, "collector_events_persisted_total", "Events stored in PostgreSQL", metrics.eventsPersisted.get());
        counter(sb, "collector_events_duplicate_total", "Events ignored because the eventId was already stored", metrics.eventsDuplicate.get());
        counter(sb, "collector_events_invalid_total", "Events rejected for missing eventId/eventType/timestamp", metrics.eventsInvalid.get());
        counter(sb, "collector_events_dropped_total", "Events dropped because the ingest queue was full", metrics.eventsDropped.get());
        counter(sb, "collector_batches_failed_total", "Batch persistence attempts that failed (retried)", metrics.batchesFailed.get());
        counter(sb, "collector_requests_rejected_total", "Ingest requests rejected (too large / invalid JSON)", metrics.requestsRejected.get());
        gauge(sb, "collector_ingest_queue_size", "Events waiting in the in-memory queue", writer.queueSize());
        gauge(sb, "collector_ingest_queue_capacity", "Ingest queue capacity", writer.queueCapacity());
        gauge(sb, "collector_db_ok", "1 when the last database interaction succeeded", db.isHealthy() ? 1 : 0);
        gauge(sb, "collector_writer_alive", "1 when the writer thread is alive", writer.isAlive() ? 1 : 0);
        gauge(sb, "collector_up", "Collector process is up", 1);
        gauge(sb, "collector_uptime_seconds", "Seconds since start", Instant.now().getEpochSecond() - metrics.startedAt.getEpochSecond());
        Instant li = metrics.lastIngestAt.get();
        gauge(sb, "collector_last_ingest_age_seconds", "Seconds since the last persisted batch (-1 when none)", li == null ? -1 : Instant.now().getEpochSecond() - li.getEpochSecond());
        for (Map.Entry<String, Double> e : metrics.simpleGauges().entrySet()) gauge(sb, e.getKey(), "", e.getValue());
        Map<String, String> labelName = Map.of("collector_certificates_by_type", "type", "collector_certificates_by_revocation_status", "status",
                "collector_certificates_by_expiry_bucket", "bucket", "collector_certificates_by_lifecycle", "status", "collector_certificates_by_rotation_status", "status",
                "collector_alerts_open", "type", "collector_crl_last_success_age_seconds", "issuer");
        for (Map.Entry<String, ? extends Map<String, Double>> e : metrics.labelledGauges().entrySet()) {
            String label = labelName.getOrDefault(e.getKey(), "label");
            sb.append("# TYPE ").append(e.getKey()).append(" gauge\n");
            for (Map.Entry<String, Double> v : e.getValue().entrySet())
                sb.append(e.getKey()).append('{').append(label).append("=\"").append(escapeLabel(v.getKey())).append("\"} ").append(fmt(v.getValue())).append('\n');
        }
        byte[] out = sb.toString().getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
        ex.sendResponseHeaders(200, out.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(out); }
        return 200;
    }

    private int csv(HttpExchange ex, List<Map<String, Object>> rows) throws IOException {
        StringBuilder sb = new StringBuilder();
        List<String> cols = rows.isEmpty() ? CSV_DEFAULT_COLUMNS : new ArrayList<>(rows.get(0).keySet());
        sb.append(String.join(",", cols)).append("\r\n");
        for (Map<String, Object> r : rows) {
            for (int i = 0; i < cols.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(csvCell(r.get(cols.get(i))));
            }
            sb.append("\r\n");
        }
        byte[] out = sb.toString().getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/csv; charset=utf-8");
        ex.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"certificate-inventory.csv\"");
        ex.sendResponseHeaders(200, out.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(out); }
        return 200;
    }

    private static final List<String> CSV_DEFAULT_COLUMNS = List.of("principal", "cn", "tenant", "owner", "certificate_type", "issuer_dn", "serial_number", "fingerprint_sha256",
            "public_key_fingerprint_sha256", "not_before", "not_after", "remaining_days", "expiry_bucket", "revocation_status", "lifecycle_status", "last_policy_decision", "rotation_status",
            "first_seen", "last_seen", "observed_ips", "observed_brokers", "listeners", "last_outcome", "active_recently");

    static String csvCell(Object v) {
        if (v == null) return "";
        String s = v instanceof List ? String.join("; ", ((List<?>) v).stream().map(String::valueOf).toList()) : String.valueOf(v);
        if (s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r")) return '"' + s.replace("\"", "\"\"") + '"';
        return s;
    }

    // ------------------------------------------------------------------ helpers

    private CertificateDao.InventoryFilter filter(Map<String, String> q) {
        CertificateDao.InventoryFilter f = new CertificateDao.InventoryFilter();
        f.principal = q.get("principal"); f.cn = q.get("cn"); f.tenant = q.get("tenant"); f.issuer = q.get("issuer"); f.node = q.get("node"); f.listener = q.get("listener");
        f.sourceIp = q.get("source_ip"); f.revocationStatus = q.get("revocation_status"); f.expiryBucket = q.get("expiry_bucket"); f.lifecycleStatus = q.get("lifecycle_status");
        f.certificateType = q.get("certificate_type");
        if (q.containsKey("expiring_within_days")) f.expiringWithinDays = intParam(q, "expiring_within_days", 30);
        f.limit = intParam(q, "limit", 10_000);
        return f;
    }

    private static void validateIdentity(Identity id) {
        if (id.principal == null || id.principal.isBlank()) throw new BadRequest("principal is required");
        if (id.identityType == null || !List.of("APPLICATION", "BROKER", "CONTROLLER", "ADMIN").contains(id.identityType)) throw new BadRequest("identityType must be APPLICATION | BROKER | CONTROLLER | ADMIN");
        if (id.cn == null && id.principal.startsWith("User:")) id.cn = id.principal.substring(5);
    }

    private byte[] readBody(HttpExchange ex) throws IOException {
        String cl = ex.getRequestHeaders().getFirst("Content-Length");
        if (cl != null) { try { if (Long.parseLong(cl) > cfg.maxBodyBytes) return null; } catch (NumberFormatException ignored) { } }
        try (InputStream in = ex.getRequestBody()) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > cfg.maxBodyBytes) return null;
            }
            return out.toByteArray();
        }
    }

    private JsonNode readJson(HttpExchange ex) throws IOException {
        byte[] b = readBody(ex);
        if (b == null) throw new BadRequest("body too large");
        if (b.length == 0) return null;
        try { return Json.MAPPER.readTree(b); } catch (IOException e) { throw new BadRequest("invalid JSON: " + e.getMessage()); }
    }

    private JsonNode requireJson(HttpExchange ex) throws IOException {
        JsonNode n = readJson(ex);
        if (n == null || !n.isObject()) throw new BadRequest("JSON object body required");
        return n;
    }

    private static String text(JsonNode n, String field) { return n.hasNonNull(field) ? n.get(field).asText() : null; }

    private static int intParam(Map<String, String> q, String name, int def) {
        String v = q.get(name);
        if (v == null) return def;
        try { return Integer.parseInt(v); } catch (NumberFormatException e) { throw new BadRequest(name + " must be an integer"); }
    }

    private static Map<String, String> query(HttpExchange ex) {
        Map<String, String> m = new LinkedHashMap<>();
        String raw = ex.getRequestURI().getRawQuery();
        if (raw == null || raw.isEmpty()) return m;
        for (String part : raw.split("&")) {
            int eq = part.indexOf('=');
            String k = decode(eq < 0 ? part : part.substring(0, eq));
            String v = eq < 0 ? "" : decode(part.substring(eq + 1));
            if (!v.isEmpty()) m.put(k, v);
        }
        return m;
    }

    private static String decode(String s) { return URLDecoder.decode(s, StandardCharsets.UTF_8); }

    private static int sendJson(HttpExchange ex, int status, Object body) throws IOException {
        byte[] out = Json.MAPPER.writeValueAsBytes(body);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, out.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(out); }
        return status;
    }

    private static void counter(StringBuilder sb, String name, String help, long v) { sb.append("# HELP ").append(name).append(' ').append(help).append("\n# TYPE ").append(name).append(" counter\n").append(name).append(' ').append(v).append('\n'); }
    private static void gauge(StringBuilder sb, String name, String help, double v) { if (!help.isEmpty()) sb.append("# HELP ").append(name).append(' ').append(help).append('\n'); sb.append("# TYPE ").append(name).append(" gauge\n").append(name).append(' ').append(fmt(v)).append('\n'); }
    private static String fmt(double v) { return v == Math.rint(v) && Math.abs(v) < 1e15 ? Long.toString((long) v) : Double.toString(v); }
    private static String escapeLabel(String s) { return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n"); }

    static final class BadRequest extends RuntimeException { BadRequest(String m) { super(m); } }
}
