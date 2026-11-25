package io.confluent.csta.certguard.inventory.db;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Source addresses are stored as PostgreSQL inet: a value PostgreSQL would reject must become null, not fail the batch. */
class JdbcTest {

    @Test
    void validAddressesAreKept() {
        assertEquals("172.28.0.11", Jdbc.ipOrNull("172.28.0.11"));
        assertEquals("::1", Jdbc.ipOrNull("::1"));
        assertEquals("2001:db8::1", Jdbc.ipOrNull("2001:db8::1"));
        assertEquals("fe80::1", Jdbc.ipOrNull("fe80::1%eth0"));
    }

    @Test
    void malformedAddressesBecomeNull() {
        assertNull(Jdbc.ipOrNull("1:2"));
        assertNull(Jdbc.ipOrNull(":::"));
        assertNull(Jdbc.ipOrNull("300.1.1.1"));
        assertNull(Jdbc.ipOrNull("broker01.example.test"));
        assertNull(Jdbc.ipOrNull(""));
        assertNull(Jdbc.ipOrNull(null));
    }
}
