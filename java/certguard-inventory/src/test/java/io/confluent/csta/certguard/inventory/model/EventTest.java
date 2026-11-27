package io.confluent.csta.certguard.inventory.model;

import io.confluent.csta.certguard.inventory.Json;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** How the inventory reads the events of the observation-only examples next to Certificate Guard's own. */
class EventTest {
    static Event parse(String json) throws Exception { return Json.MAPPER.readValue(json, Event.class); }

    static String event(String type, String principal, Integer count, String claimed) {
        return "{\"eventId\":\"e1\",\"eventType\":\"" + type + "\",\"timestamp\":\"2026-11-26T10:00:00Z\""
                + (principal == null ? "" : ",\"principal\":\"" + principal + "\"")
                + (count == null ? "" : ",\"count\":" + count)
                + (claimed == null ? "" : ",\"observation\":{\"component\":\"ssl-engine-factory\",\"claimedPrincipal\":\"" + claimed + "\"}")
                + "}";
    }

    @Test
    void principalResolvedIsAUseOfItsAuthenticatedPrincipal() throws Exception {
        Event e = parse(event("PRINCIPAL_RESOLVED", "User:finance-app", 1, null));
        assertTrue(e.isUse());
        assertEquals("User:finance-app", e.attributedPrincipal());
        assertEquals(1, e.effectiveCount());
    }

    @Test
    void validationReportedByThePrincipalEventCountsForNothing() throws Exception {
        Event e = parse(event("CERTIFICATE_VALIDATION_SUCCEEDED", null, 0, "User:finance-app"));
        assertFalse(e.isUse(), "the principal event reports the connection if the handshake completes");
        assertEquals(0, e.effectiveCount());
        assertEquals("User:finance-app", e.attributedPrincipal(), "accepted by a trusted CA: attributed to the identity it claims");
    }

    @Test
    void validationAloneIsAUse() throws Exception {
        assertTrue(parse(event("CERTIFICATE_VALIDATION_SUCCEEDED", null, 1, "User:hr-app")).isUse());
    }

    @Test
    void rejectedCertificateIsNeverAttributed() throws Exception {
        Event e = parse(event("CERTIFICATE_VALIDATION_FAILED", null, 3, "User:broker01.example.test"));
        assertFalse(e.isUse());
        assertNull(e.attributedPrincipal());
        assertEquals("User:broker01.example.test", e.claimedPrincipal());
        assertEquals(3, e.effectiveCount());
    }

    @Test
    void certificateGuardEventsAreUnchanged() throws Exception {
        Event e = parse(event("AUTHENTICATED", "User:hr-app", null, null));
        assertTrue(e.isUse());
        assertEquals(1, e.effectiveCount());
        assertFalse(parse(event("REJECTED", null, null, null)).isUse());
    }
}
