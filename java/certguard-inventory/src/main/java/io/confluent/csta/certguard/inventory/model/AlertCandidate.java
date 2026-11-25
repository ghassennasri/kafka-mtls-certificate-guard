package io.confluent.csta.certguard.inventory.model;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** An alert condition detected by a rule; persisted idempotently by alert key. */
public final class AlertCandidate {
    public static final String PRIVILEGED_CERT_UNEXPECTED_IP = "PRIVILEGED_CERT_UNEXPECTED_IP";
    public static final String REVOKED_CERT_USED = "REVOKED_CERT_USED";
    public static final String OLD_CERT_REUSE = "OLD_CERT_REUSE";
    public static final String DUPLICATE_CN_UNREGISTERED = "DUPLICATE_CN_UNREGISTERED";
    public static final String UNKNOWN_IDENTITY = "UNKNOWN_IDENTITY";
    public static final String RESERVED_IDENTITY_MISUSE = "RESERVED_IDENTITY_MISUSE";
    public static final String PUBLIC_KEY_REUSE = "PUBLIC_KEY_REUSE";
    public static final String CRL_UNAVAILABLE = "CRL_UNAVAILABLE";
    public static final String CRL_STALE = "CRL_STALE";
    public static final String CERT_EXPIRED = "CERT_EXPIRED";
    public static final String CERT_EXPIRING = "CERT_EXPIRING";
    public static final String REJECTED_AUTHENTICATION = "REJECTED_AUTHENTICATION";
    public static final String CRLDP_NOT_ALLOWLISTED = "CRLDP_NOT_ALLOWLISTED";

    public static final String CRITICAL = "CRITICAL", HIGH = "HIGH", WARNING = "WARNING", INFO = "INFO";

    public final String type;
    public final String severity;
    public final String key;
    public final String fingerprint;
    public final String principal;
    public final String sourceIp;
    public final Map<String, Object> details = new LinkedHashMap<>();

    public AlertCandidate(String type, String severity, String key, String fingerprint, String principal, String sourceIp) {
        this.type = Objects.requireNonNull(type);
        this.severity = Objects.requireNonNull(severity);
        this.key = Objects.requireNonNull(key);
        this.fingerprint = fingerprint;
        this.principal = principal;
        this.sourceIp = sourceIp;
    }

    public AlertCandidate detail(String k, Object v) { if (v != null) details.put(k, v); return this; }

    @Override public String toString() { return type + "[" + key + "]"; }
}
