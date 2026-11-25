package io.confluent.csta.certguard.common.runtime;

import io.confluent.csta.certguard.common.policy.PolicyEngine;

import java.net.InetAddress;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Typed view of the {@code certguard.*} properties passed through the broker configuration
 * (Docker: {@code KAFKA_CERTGUARD_SECURITY_MODE} -> {@code certguard.security.mode}). Unknown Kafka properties are forwarded
 * to channel builders by {@code ChannelBuilders.channelBuilderConfigs}, which is how a custom principal builder or
 * SSL engine factory receives them.
 */
public final class ExtensionConfig {
    public enum Mode { OFF, OBSERVE_ONLY, ENFORCE_POLICY }
    public enum RejectStrategy { EXCEPTION, ANONYMOUS }

    public final Mode mode;
    public final String nodeId;
    public final String nodeFqdn;
    public final String nodeRole;
    public final Set<String> superUsers;
    public final String principalMappingRules;

    public final String collectorUrl;
    public final Path auditFile;
    public final int queueCapacity;
    public final long flushMillis;
    public final long heartbeatSeconds;
    public final long healthSeconds;
    public final boolean includePem;
    public final long httpTimeoutMs;

    public final Path policyFile;
    public final Path policyPublicKey;
    public final long policyReloadSeconds;
    public final RejectStrategy rejectStrategy;
    public final PolicyEngine.Settings policySettings;

    public final String crlSources;
    public final int crlTimeoutMs;
    public final long crlMaxBytes;
    public final long crlRefreshSeconds;
    public final long crlClockSkewSeconds;
    public final boolean tlsLayerRevocation;
    public final boolean terminateRevokedConnections;
    public final boolean disableServerSessionCache;

    public final Map<String, String> effective = new LinkedHashMap<>();

    public ExtensionConfig(Map<String, ?> configs) {
        mode = Mode.valueOf(str(configs, "certguard.security.mode", "OFF").toUpperCase(Locale.ROOT));
        nodeId = str(configs, "node.id", "?");
        nodeFqdn = str(configs, "certguard.node.fqdn", defaultFqdn());
        Object roles = configs.get("process.roles");
        nodeRole = str(configs, "certguard.node.role", roles == null ? "unknown" : (roles.toString().contains("controller") ? (roles.toString().contains("broker") ? "combined" : "controller") : "broker"));
        Object su = configs.get("super.users");
        superUsers = su == null ? Set.of() : Arrays.stream(su.toString().split(";")).map(String::trim).filter(x -> !x.isEmpty()).collect(Collectors.toSet());
        principalMappingRules = str(configs, "ssl.principal.mapping.rules", "DEFAULT");

        collectorUrl = str(configs, "certguard.observer.collector.url", "");
        String af = str(configs, "certguard.observer.audit.file", "/var/log/certguard/certificate-audit.jsonl");
        auditFile = af.isBlank() ? null : Path.of(af);
        queueCapacity = (int) lng(configs, "certguard.observer.queue.capacity", 10000);
        flushMillis = lng(configs, "certguard.observer.flush.ms", 1000);
        heartbeatSeconds = lng(configs, "certguard.observer.heartbeat.seconds", 60);
        healthSeconds = lng(configs, "certguard.observer.health.seconds", 15);
        includePem = bool(configs, "certguard.observer.include.pem", true);
        httpTimeoutMs = lng(configs, "certguard.observer.http.timeout.ms", 2000);

        String pf = str(configs, "certguard.policy.file", "");
        policyFile = pf.isBlank() ? null : Path.of(pf);
        String pk = str(configs, "certguard.policy.signature.public.key", "");
        policyPublicKey = pk.isBlank() ? null : Path.of(pk);
        policyReloadSeconds = lng(configs, "certguard.policy.reload.seconds", 5);
        rejectStrategy = RejectStrategy.valueOf(str(configs, "certguard.policy.reject.strategy", "EXCEPTION").toUpperCase(Locale.ROOT));
        policySettings = new PolicyEngine.Settings();
        policySettings.machineBinding = bool(configs, "certguard.policy.machine.binding", true);
        policySettings.revocationChecks = bool(configs, "certguard.policy.revocation.checks", true);
        policySettings.failClosedWhenPolicyUnavailable = bool(configs, "certguard.policy.fail.closed", true);
        policySettings.crlStaleAction = PolicyEngine.DegradedAction.valueOf(str(configs, "certguard.revocation.stale.action", "ALLOW_WARN").toUpperCase(Locale.ROOT));
        policySettings.crlUnavailableAction = PolicyEngine.DegradedAction.valueOf(str(configs, "certguard.revocation.unavailable.action", "ALLOW_WARN").toUpperCase(Locale.ROOT));
        String bl = str(configs, "certguard.policy.binding.listeners", "");
        policySettings.bindingListeners = bl.isBlank() ? Set.of() : new HashSet<>(Arrays.asList(bl.toUpperCase(Locale.ROOT).split("\\s*,\\s*")));

        crlSources = str(configs, "certguard.revocation.crl.sources", "");
        crlTimeoutMs = (int) lng(configs, "certguard.revocation.timeout.ms", 3000);
        crlMaxBytes = lng(configs, "certguard.revocation.max.bytes", 1_572_864);
        crlRefreshSeconds = lng(configs, "certguard.revocation.refresh.seconds", 10);
        crlClockSkewSeconds = lng(configs, "certguard.revocation.clock.skew.seconds", 60);
        tlsLayerRevocation = bool(configs, "certguard.revocation.tls.enforce", false);
        terminateRevokedConnections = bool(configs, "certguard.revocation.terminate.connections", false);
        disableServerSessionCache = bool(configs, "certguard.tls.disable.session.cache", false);

        for (Map.Entry<String, ?> e : configs.entrySet())
            if (e.getKey().startsWith("certguard.")) effective.put(e.getKey(), String.valueOf(e.getValue()));
    }

    public boolean enabled() { return mode != Mode.OFF; }
    public boolean enforcing() { return mode == Mode.ENFORCE_POLICY; }

    private static String defaultFqdn() {
        try { return InetAddress.getLocalHost().getCanonicalHostName(); } catch (Exception e) { return "unknown"; }
    }

    static String str(Map<String, ?> c, String k, String d) { Object v = c.get(k); return v == null ? d : v.toString(); }
    static long lng(Map<String, ?> c, String k, long d) { Object v = c.get(k); return v == null || v.toString().isBlank() ? d : Long.parseLong(v.toString().trim()); }
    static boolean bool(Map<String, ?> c, String k, boolean d) { Object v = c.get(k); return v == null || v.toString().isBlank() ? d : Boolean.parseBoolean(v.toString().trim()); }

    public List<String> describe() {
        return List.of("mode=" + mode, "node=" + nodeId + "/" + nodeFqdn + "/" + nodeRole, "superUsers=" + superUsers.size(),
                "collector=" + collectorUrl, "audit=" + auditFile, "policy=" + policyFile + " (sig=" + (policyPublicKey != null) + ")",
                "reject=" + rejectStrategy, "crlSources=" + (crlSources.isBlank() ? "none" : crlSources), "tlsLayerRevocation=" + tlsLayerRevocation,
                "terminateRevoked=" + terminateRevokedConnections, "bindingListeners=" + policySettings.bindingListeners);
    }
}
