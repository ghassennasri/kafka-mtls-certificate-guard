package io.confluent.csta.certguard.inventory.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/** Logical identity from the registry (API payload and DB row share this shape). */
@JsonIgnoreProperties(ignoreUnknown = true)
public class Identity {
    public static final Set<String> PRIVILEGED_TYPES = Set.of("BROKER", "CONTROLLER", "ADMIN");

    public String principal;
    public String cn;
    public String tenant;
    public String owner;
    public String identityType;
    public List<String> expectedIps = new ArrayList<>();
    public boolean reserved;
    public String expectedIssuerDn;
    public String status = "ACTIVE";
    public Instant registeredAt;
    public Instant updatedAt;
    public Instant offboardedAt;
    public List<RegisteredCertificate> certificates = new ArrayList<>();

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class RegisteredCertificate {
        public String fingerprint;
        public String status = "REGISTERED";
        public Instant registeredAt;
        public Instant retiredAt;
        public Instant overlapUntil;
    }

    public boolean isPrivileged() { return identityType != null && PRIVILEGED_TYPES.contains(identityType); }
}
