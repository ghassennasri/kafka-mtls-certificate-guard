package io.confluent.csta.certguard.common.policy;

import io.confluent.csta.certguard.common.cert.CertificateMetadata;
import io.confluent.csta.certguard.common.revocation.RevocationSnapshot;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Pure, side-effect free policy evaluation. Evaluated on every principal resolution (cheap map lookups only).
 * The decision is advisory in OBSERVE_ONLY mode and binding in ENFORCE_POLICY mode (decided by the caller).
 *
 * Evaluation order (first failing rule wins):
 *  1. validity window of the leaf certificate (resumed TLS sessions never re-check expiry: we do)
 *  2. local denylist: certificate fingerprint, public-key fingerprint, issuer+serial
 *  3. local CRL snapshot: REVOKED, or STALE / UNAVAILABLE handled per configured action
 *  4. privileged identities (super users or any identity listed in the policy): must have a binding entry whose
 *     allowed IPs and allowed listeners match; optional per-identity certificate allowlist
 *  5. application allowlist (only for principals explicitly listed under application-identities)
 */
public final class PolicyEngine {
    public enum Code {
        ALLOW, ALLOW_UNLISTED_APPLICATION,
        DENY_EXPIRED, DENY_NOT_YET_VALID,
        DENY_DENYLIST_FINGERPRINT, DENY_DENYLIST_PUBLIC_KEY, DENY_DENYLIST_ISSUER_SERIAL,
        DENY_REVOKED_CRL, DENY_CRL_STALE, DENY_CRL_UNAVAILABLE, WARN_CRL_STALE, WARN_CRL_UNAVAILABLE, WARN_CRL_NOT_CONFIGURED,
        DENY_POLICY_UNAVAILABLE, DENY_PRIVILEGED_UNBOUND, DENY_UNEXPECTED_IP, DENY_UNEXPECTED_LISTENER,
        DENY_CERT_NOT_APPROVED
    }

    public enum DegradedAction { ALLOW_WARN, DENY }

    public static final class Settings {
        public DegradedAction crlStaleAction = DegradedAction.ALLOW_WARN;
        public DegradedAction crlUnavailableAction = DegradedAction.ALLOW_WARN;
        public boolean revocationChecks = true;
        public boolean machineBinding = true;
        public boolean failClosedWhenPolicyUnavailable = true;
        /** Listeners on which machine binding is applied (empty = all). Lets operators start on non-quorum listeners. */
        public Set<String> bindingListeners = Set.of();
    }

    public static final class Context {
        public String principalName;      // without the "User:" prefix
        public boolean superUser;
        public CertificateMetadata certificate;
        public String sourceIp;
        public String listener;
        public Instant now = Instant.now();
    }

    public static final class Decision {
        public final Code code;
        public final String rule;
        public final String reason;
        public final List<String> expectedIps;
        public final List<Code> warnings;
        Decision(Code code, String rule, String reason, List<String> expectedIps, List<Code> warnings) {
            this.code = code; this.rule = rule; this.reason = reason; this.expectedIps = expectedIps; this.warnings = warnings;
        }
        public boolean allowed() { return code == Code.ALLOW || code == Code.ALLOW_UNLISTED_APPLICATION; }
        @Override public String toString() { return code + (rule != null ? "[" + rule + "]" : "") + (reason != null ? ": " + reason : ""); }
    }

    private PolicyEngine() {}

    public static Decision evaluate(Context ctx, LocalPolicy policy, PolicyStore.Status policyStatus, RevocationSnapshot revocation, Settings s) {
        CertificateMetadata c = ctx.certificate;
        List<Code> warnings = new ArrayList<>();
        // 1. validity
        if (c.isExpiredAt(ctx.now)) return deny(Code.DENY_EXPIRED, "validity", "certificate expired at " + c.notAfter, warnings);
        if (c.isNotYetValidAt(ctx.now)) return deny(Code.DENY_NOT_YET_VALID, "validity", "certificate not valid before " + c.notBefore, warnings);
        // 2. denylist
        if (policy.deniedFingerprints.contains(c.fingerprintSha256)) return deny(Code.DENY_DENYLIST_FINGERPRINT, "denylist", "certificate fingerprint is denylisted", warnings);
        if (policy.deniedPublicKeys.contains(c.publicKeyFingerprintSha256)) return deny(Code.DENY_DENYLIST_PUBLIC_KEY, "denylist", "public key is denylisted", warnings);
        if (policy.deniedIssuerSerials.contains(LocalPolicy.issuerSerialKey(c.issuerDn, c.serialNumber.toString())))
            return deny(Code.DENY_DENYLIST_ISSUER_SERIAL, "denylist", "issuer+serial is denylisted", warnings);
        // 3. CRL snapshot
        if (s.revocationChecks) {
            RevocationSnapshot.Result r = revocation.lookup(c.issuerDn, c.serialNumber);
            switch (r.lookup) {
                case REVOKED:
                    return deny(Code.DENY_REVOKED_CRL, "local-crl", "serial " + c.serialNumber + " revoked on " + r.entry.revocationDate + " (" + r.entry.reason + ") per CRL #" + r.issuer.crlNumber, warnings);
                case STALE:
                    if (s.crlStaleAction == DegradedAction.DENY) return deny(Code.DENY_CRL_STALE, "local-crl", "CRL stale since " + r.issuer.nextUpdate, warnings);
                    warnings.add(Code.WARN_CRL_STALE); break;
                case UNAVAILABLE:
                    if (s.crlUnavailableAction == DegradedAction.DENY) return deny(Code.DENY_CRL_UNAVAILABLE, "local-crl", "no CRL available: " + r.issuer.lastError, warnings);
                    warnings.add(Code.WARN_CRL_UNAVAILABLE); break;
                case NOT_CONFIGURED:
                    warnings.add(Code.WARN_CRL_NOT_CONFIGURED); break;
                default: break;
            }
        }
        // 4. privileged identities
        LocalPolicy.PrivilegedIdentity pi = policy.privilegedIdentities.get(ctx.principalName);
        boolean privileged = ctx.superUser || pi != null;
        boolean bindingApplies = s.machineBinding && (s.bindingListeners.isEmpty() || (ctx.listener != null && s.bindingListeners.contains(ctx.listener.toUpperCase(java.util.Locale.ROOT))));
        if (privileged && bindingApplies) {
            // Fail closed only when no policy was ever loaded. After a bad update (invalid, unsigned, older version,
            // deleted file) the last valid policy stays in force: refusing every privileged identity would cut the
            // cluster's own connections because of a typo.
            if (policy == LocalPolicy.EMPTY && policyStatus != PolicyStore.Status.LOADED && s.failClosedWhenPolicyUnavailable)
                return deny(Code.DENY_POLICY_UNAVAILABLE, "machine-binding", "no policy loaded (status " + policyStatus + "); privileged identities fail closed", warnings);
            if (pi == null) return deny(Code.DENY_PRIVILEGED_UNBOUND, "machine-binding", "super user without a machine-binding entry", warnings);
            if (!pi.allowedIps.contains(ctx.sourceIp))
                return new Decision(Code.DENY_UNEXPECTED_IP, "machine-binding", "source " + ctx.sourceIp + " not in allowed IPs " + pi.allowedIps, new ArrayList<>(pi.allowedIps), warnings);
            if (!pi.allowedListeners.isEmpty() && (ctx.listener == null || !pi.allowedListeners.contains(ctx.listener.toUpperCase(java.util.Locale.ROOT))))
                return new Decision(Code.DENY_UNEXPECTED_LISTENER, "machine-binding", "listener " + ctx.listener + " not in " + pi.allowedListeners, new ArrayList<>(pi.allowedIps), warnings);
            if (!pi.approvedCertificates.isEmpty() && !pi.approvedCertificates.contains(c.fingerprintSha256))
                return new Decision(Code.DENY_CERT_NOT_APPROVED, "allowlist", "certificate not approved for privileged identity", new ArrayList<>(pi.allowedIps), warnings);
            return new Decision(Code.ALLOW, "machine-binding", "privileged identity from expected IP/listener", new ArrayList<>(pi.allowedIps), warnings);
        }
        // 5. application allowlist
        LocalPolicy.ApplicationIdentity ai = policy.applicationIdentities.get(ctx.principalName);
        if (ai != null) {
            if (!ai.approvedCertificates.contains(c.fingerprintSha256))
                return deny(Code.DENY_CERT_NOT_APPROVED, "allowlist", "certificate fingerprint not registered for " + ctx.principalName, warnings);
            return new Decision(Code.ALLOW, "allowlist", "approved certificate", null, warnings);
        }
        return new Decision(Code.ALLOW_UNLISTED_APPLICATION, null, "no local rule for this principal; standard ACLs apply", null, warnings);
    }

    private static Decision deny(Code code, String rule, String reason, List<Code> warnings) { return new Decision(code, rule, reason, null, warnings); }
}
