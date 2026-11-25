package io.confluent.csta.certguard.inventory.db;

import io.confluent.csta.certguard.inventory.Metrics;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Map;

/** collector_health (single row) and collector_metrics snapshots. */
public final class HealthDao {

    public void writeHealth(Connection c, Metrics m, int queueSize, int queueCapacity, boolean dbOk, boolean writerAlive, String version) throws SQLException {
        String sql = "INSERT INTO collector_health(id, updated_at, started_at, last_ingest_at, queue_size, queue_capacity, received_total, persisted_total, duplicate_total, invalid_total, dropped_total, db_ok, writer_alive, last_crl_refresh_at, last_crl_failure_at, version) " +
                "VALUES (1, now(), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET updated_at=now(), started_at=EXCLUDED.started_at, last_ingest_at=EXCLUDED.last_ingest_at, queue_size=EXCLUDED.queue_size, " +
                " queue_capacity=EXCLUDED.queue_capacity, received_total=EXCLUDED.received_total, persisted_total=EXCLUDED.persisted_total, duplicate_total=EXCLUDED.duplicate_total, invalid_total=EXCLUDED.invalid_total, dropped_total=EXCLUDED.dropped_total, " +
                " db_ok=EXCLUDED.db_ok, writer_alive=EXCLUDED.writer_alive, last_crl_refresh_at=EXCLUDED.last_crl_refresh_at, last_crl_failure_at=EXCLUDED.last_crl_failure_at, version=EXCLUDED.version";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            Jdbc.setInstant(ps, 1, m.startedAt);
            Jdbc.setInstant(ps, 2, m.lastIngestAt.get());
            ps.setInt(3, queueSize);
            ps.setInt(4, queueCapacity);
            ps.setLong(5, m.eventsReceived.get());
            ps.setLong(6, m.eventsPersisted.get());
            ps.setLong(7, m.eventsDuplicate.get());
            ps.setLong(8, m.eventsInvalid.get());
            ps.setLong(9, m.eventsDropped.get());
            ps.setBoolean(10, dbOk);
            ps.setBoolean(11, writerAlive);
            Jdbc.setInstant(ps, 12, m.lastCrlRefreshAt.get());
            Jdbc.setInstant(ps, 13, m.lastCrlFailureAt.get());
            ps.setString(14, version);
            ps.executeUpdate();
        }
    }

    public void writeMetrics(Connection c, Map<String, Double> values) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("INSERT INTO collector_metrics(key, value, updated_at) VALUES (?,?,now()) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()")) {
            for (Map.Entry<String, Double> e : values.entrySet()) {
                ps.setString(1, e.getKey());
                ps.setDouble(2, e.getValue());
                ps.addBatch();
            }
            ps.executeBatch();
        }
    }
}
