package io.confluent.csta.certguard.common.policy;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Immutable snapshot of the local certificate security policy maintained by the Kafka platform team
 * (format described in docs/configuration.md). Parsed from YAML or JSON.
 *
 * <pre>
 * version: 3
 * privileged-identities:
 *   broker01.example.test:
 *     allowed-ips: [172.30.0.11]
 *     allowed-listeners: [INTERNAL, CONTROLLER, ADMIN]
 *     approved-certificates: [sha256-hex, ...]      # optional allowlist for this principal
 * application-identities:
 *   finance-app:
 *     approved-certificates: [sha256-hex, ...]      # allowlist mode for a sensitive application principal
 * denylist:
 *   certificate-fingerprints: [sha256-hex]
 *   public-key-fingerprints: [sha256-hex]
 *   issuer-serials: [{issuer: "CN=...", serial: "1001"}]
 * </pre>
 */
public final class LocalPolicy {
    public static final LocalPolicy EMPTY = new LocalPolicy(0, Collections.emptyMap(), Collections.emptyMap(),
            Collections.emptySet(), Collections.emptySet(), Collections.emptySet(), "empty", null);

    public static final class PrivilegedIdentity {
        public final String principal;
        public final Set<String> allowedIps;
        public final Set<String> allowedListeners;
        public final Set<String> approvedCertificates; // empty = any trusted certificate of this principal

        PrivilegedIdentity(String principal, Set<String> allowedIps, Set<String> allowedListeners, Set<String> approvedCertificates) {
            this.principal = principal;
            this.allowedIps = Collections.unmodifiableSet(allowedIps);
            this.allowedListeners = Collections.unmodifiableSet(allowedListeners);
            this.approvedCertificates = Collections.unmodifiableSet(approvedCertificates);
        }
    }

    public static final class ApplicationIdentity {
        public final String principal;
        public final Set<String> approvedCertificates;

        ApplicationIdentity(String principal, Set<String> approvedCertificates) {
            this.principal = principal;
            this.approvedCertificates = Collections.unmodifiableSet(approvedCertificates);
        }
    }

    public final long version;
    public final Map<String, PrivilegedIdentity> privilegedIdentities;
    public final Map<String, ApplicationIdentity> applicationIdentities;
    public final Set<String> deniedFingerprints;
    public final Set<String> deniedPublicKeys;
    public final Set<String> deniedIssuerSerials; // "issuerDn|serialDecimal"
    public final String source;
    /** Optional runtime override of certguard.security.mode (OBSERVE_ONLY | ENFORCE_POLICY); null = use the static broker config. */
    public final String mode;

    LocalPolicy(long version, Map<String, PrivilegedIdentity> privilegedIdentities, Map<String, ApplicationIdentity> applicationIdentities,
                Set<String> deniedFingerprints, Set<String> deniedPublicKeys, Set<String> deniedIssuerSerials, String source, String mode) {
        this.version = version;
        this.mode = mode;
        this.privilegedIdentities = Collections.unmodifiableMap(privilegedIdentities);
        this.applicationIdentities = Collections.unmodifiableMap(applicationIdentities);
        this.deniedFingerprints = Collections.unmodifiableSet(deniedFingerprints);
        this.deniedPublicKeys = Collections.unmodifiableSet(deniedPublicKeys);
        this.deniedIssuerSerials = Collections.unmodifiableSet(deniedIssuerSerials);
        this.source = source;
    }

    public static String issuerSerialKey(String issuerDn, String serialDecimal) { return issuerDn + "|" + serialDecimal; }

    public static LocalPolicy fromJson(JsonNode root, String source) {
        long version = root.path("version").asLong(0);
        String mode = root.hasNonNull("mode") ? root.get("mode").asText().trim().toUpperCase(Locale.ROOT) : null;
        if (mode != null && !mode.equals("OBSERVE_ONLY") && !mode.equals("ENFORCE_POLICY"))
            throw new IllegalArgumentException("invalid mode '" + mode + "' (expected OBSERVE_ONLY or ENFORCE_POLICY)");
        Map<String, PrivilegedIdentity> priv = new HashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = root.path("privileged-identities").fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            priv.put(e.getKey(), new PrivilegedIdentity(e.getKey(), strings(e.getValue().path("allowed-ips"), false),
                    upper(e.getValue().path("allowed-listeners")), strings(e.getValue().path("approved-certificates"), true)));
        }
        Map<String, ApplicationIdentity> apps = new HashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = root.path("application-identities").fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            apps.put(e.getKey(), new ApplicationIdentity(e.getKey(), strings(e.getValue().path("approved-certificates"), true)));
        }
        JsonNode deny = root.path("denylist");
        Set<String> issuerSerials = new HashSet<>();
        for (JsonNode n : deny.path("issuer-serials")) issuerSerials.add(issuerSerialKey(n.path("issuer").asText(), n.path("serial").asText()));
        return new LocalPolicy(version, priv, apps, strings(deny.path("certificate-fingerprints"), true),
                strings(deny.path("public-key-fingerprints"), true), issuerSerials, source, mode);
    }

    private static Set<String> upper(JsonNode arr) {
        Set<String> out = new HashSet<>();
        for (JsonNode n : arr) out.add(n.asText().trim().toUpperCase(Locale.ROOT));
        return out;
    }

    private static Set<String> strings(JsonNode arr, boolean lowerCase) {
        Set<String> out = new HashSet<>();
        for (JsonNode n : arr) {
            String s = n.asText().trim().replace(":", "");
            out.add(lowerCase ? s.toLowerCase(Locale.ROOT) : s);
        }
        return out;
    }

    public List<String> summary() {
        List<String> l = new ArrayList<>();
        l.add("version=" + version);
        l.add("mode=" + (mode == null ? "(broker config)" : mode));
        l.add("privileged=" + privilegedIdentities.size());
        l.add("applications=" + applicationIdentities.size());
        l.add("deniedFingerprints=" + deniedFingerprints.size());
        l.add("deniedPublicKeys=" + deniedPublicKeys.size());
        l.add("deniedIssuerSerials=" + deniedIssuerSerials.size());
        return l;
    }
}
