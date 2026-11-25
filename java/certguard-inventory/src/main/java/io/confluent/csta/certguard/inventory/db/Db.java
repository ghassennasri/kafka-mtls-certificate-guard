package io.confluent.csta.certguard.inventory.db;

import io.confluent.csta.certguard.inventory.JsonLog;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Properties;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Tiny blocking JDBC connection pool (no external pool dependency; the service needs only a few connections). */
public final class Db implements AutoCloseable {
    private static final JsonLog LOG = JsonLog.get(Db.class);

    private final String url;
    private final Properties props = new Properties();
    private final ArrayBlockingQueue<Connection> idle;
    private final Semaphore permits;
    private final AtomicBoolean healthy = new AtomicBoolean(false);
    private volatile boolean closed;

    public Db(String url, String user, String password, int size) {
        this.url = url;
        props.setProperty("user", user);
        props.setProperty("password", password);
        props.setProperty("ApplicationName", "certguard-inventory");
        props.setProperty("connectTimeout", "5");
        props.setProperty("socketTimeout", "60");
        props.setProperty("tcpKeepAlive", "true");
        this.idle = new ArrayBlockingQueue<>(size);
        this.permits = new Semaphore(size, true);
    }

    public boolean isHealthy() { return healthy.get(); }

    @FunctionalInterface public interface SqlFunction<T> { T apply(Connection c) throws SQLException; }
    @FunctionalInterface public interface SqlConsumer { void accept(Connection c) throws SQLException; }

    /** Runs the function in a transaction (commit on success, rollback on exception). */
    public <T> T tx(SqlFunction<T> fn) throws SQLException {
        Connection c = borrow();
        boolean ok = false;
        try {
            c.setAutoCommit(false);
            T r = fn.apply(c);
            c.commit();
            ok = true;
            healthy.set(true);
            return r;
        } catch (SQLException e) {
            try { c.rollback(); } catch (SQLException ignored) { }
            if (isConnectionFailure(e)) healthy.set(false);
            throw e;
        } catch (RuntimeException e) {
            try { c.rollback(); } catch (SQLException ignored) { }   // never return a half-done transaction to the pool
            throw e;
        } finally {
            release(c, ok || !isBroken(c));
        }
    }

    public void run(SqlConsumer fn) throws SQLException { tx(c -> { fn.accept(c); return null; }); }

    /** Auto-commit single statement helper. */
    public <T> T query(SqlFunction<T> fn) throws SQLException {
        Connection c = borrow();
        boolean ok = false;
        try {
            c.setAutoCommit(true);
            T r = fn.apply(c);
            ok = true;
            healthy.set(true);
            return r;
        } catch (SQLException e) {
            if (isConnectionFailure(e)) healthy.set(false);
            throw e;
        } finally {
            release(c, ok || !isBroken(c));
        }
    }

    public boolean ping() {
        try { return query(c -> { try (var st = c.createStatement(); var rs = st.executeQuery("SELECT 1")) { return rs.next(); } }); }
        catch (SQLException e) { healthy.set(false); return false; }
    }

    private Connection borrow() throws SQLException {
        if (closed) throw new SQLException("pool closed");
        try {
            if (!permits.tryAcquire(30, TimeUnit.SECONDS)) throw new SQLException("timeout waiting for a pooled connection");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SQLException("interrupted while waiting for a connection");
        }
        try {
            Connection c = idle.poll();
            while (c != null && isBroken(c)) { closeQuietly(c); c = idle.poll(); }
            if (c == null) c = DriverManager.getConnection(url, props);
            return c;
        } catch (SQLException e) {
            permits.release();
            healthy.set(false);
            throw e;
        }
    }

    private void release(Connection c, boolean reusable) {
        try {
            if (reusable && !closed) {
                try { if (!c.getAutoCommit()) c.setAutoCommit(true); } catch (SQLException e) { reusable = false; }
            }
            if (!reusable || closed || !idle.offer(c)) closeQuietly(c);
        } finally {
            permits.release();
        }
    }

    private static boolean isBroken(Connection c) {
        try { return c.isClosed() || !c.isValid(2); } catch (SQLException e) { return true; }
    }

    private static boolean isConnectionFailure(SQLException e) {
        String s = e.getSQLState();
        return s == null || s.startsWith("08") || s.startsWith("57P") || s.equals("53300");
    }

    private static void closeQuietly(Connection c) { try { c.close(); } catch (SQLException ignored) { } }

    @Override public void close() {
        closed = true;
        Connection c;
        while ((c = idle.poll()) != null) closeQuietly(c);
        LOG.info("db pool closed");
    }
}
