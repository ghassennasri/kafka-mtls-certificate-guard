package io.confluent.csta.certguard.common.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Loads the local policy file atomically and keeps an immutable snapshot. Reload rules:
 * <ul>
 *   <li>the file is re-read only when its modification time or size (or those of its signature) change;</li>
 *   <li>if a public key is configured, {@code <file>.sig} must contain a valid Ed25519 signature of the file bytes,
 *       otherwise the new content is rejected (unauthorised modification);</li>
 *   <li>a version lower than the current one is rejected (rollback protection);</li>
 *   <li>on any error, including a deleted file, the previous snapshot stays in force and {@link #status()} reports
 *       the problem.</li>
 * </ul>
 * Until a first valid file is loaded, the policy is {@link LocalPolicy#EMPTY}; the policy engine then refuses
 * privileged identities in enforce mode (fail closed).
 */
public final class PolicyStore {
    public enum Status { LOADED, MISSING, INVALID, SIGNATURE_INVALID, ROLLBACK_REJECTED, NOT_CONFIGURED }

    private static final Logger log = LoggerFactory.getLogger(PolicyStore.class);
    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());
    private static final ObjectMapper JSON = new ObjectMapper();

    private final Path file;
    private final PublicKey signatureKey;
    private final AtomicReference<LocalPolicy> current = new AtomicReference<>(LocalPolicy.EMPTY);
    private volatile Status status = Status.NOT_CONFIGURED;
    private volatile String lastError = null;
    private volatile String lastStamp;   // size and mtime of the policy file (and of its signature) at the last check
    private volatile long reloads = 0;

    public PolicyStore(Path file, Path publicKeyPem) {
        this.file = file;
        this.signatureKey = publicKeyPem == null ? null : loadEd25519PublicKey(publicKeyPem);
        reload();
    }

    public LocalPolicy current() { return current.get(); }
    public Status status() { return status; }
    public String lastError() { return lastError; }
    public long reloads() { return reloads; }
    public boolean signatureRequired() { return signatureKey != null; }

    /** Returns true when a new policy snapshot was installed. Never throws. */
    public synchronized boolean reload() {
        if (file == null) { status = Status.NOT_CONFIGURED; return false; }
        try {
            if (!Files.exists(file)) {
                if (status != Status.MISSING) log.error("policy file {} is missing (policy v{} stays in force)", file, current.get().version);
                status = Status.MISSING; lastError = "file not found"; lastStamp = null;
                return false;
            }
            String stamp = stamp();
            if (stamp.equals(lastStamp)) return false;
            byte[] bytes = Files.readAllBytes(file);
            if (signatureKey != null && !verifySignature(bytes)) {
                status = Status.SIGNATURE_INVALID; lastError = "signature verification failed for " + file + ".sig";
                log.error("policy file {} rejected: {} (previous policy v{} stays in force)", file, lastError, current.get().version);
                lastStamp = stamp;
                return false;
            }
            String text = new String(bytes, StandardCharsets.UTF_8);
            JsonNode root = text.trim().startsWith("{") ? JSON.readTree(text) : YAML.readTree(text);
            LocalPolicy parsed = LocalPolicy.fromJson(root, file.toString());
            LocalPolicy prev = current.get();
            if (parsed.version < prev.version) {
                status = Status.ROLLBACK_REJECTED; lastError = "version " + parsed.version + " < current " + prev.version;
                log.error("policy file {} rejected: rollback ({})", file, lastError);
                lastStamp = stamp;
                return false;
            }
            current.set(parsed);
            status = Status.LOADED; lastError = null; lastStamp = stamp; reloads++;
            log.info("policy loaded from {}: {}{}", file, parsed.summary(), signatureKey != null ? " (signature verified)" : "");
            return true;
        } catch (Exception e) {
            status = Status.INVALID; lastError = e.toString();
            log.error("policy file {} invalid: {} (previous policy v{} stays in force)", file, e.toString(), current.get().version);
            try { lastStamp = stamp(); } catch (IOException ignored) { }
            return false;
        }
    }

    /** Changes to the signature file count too: it is usually written just after the policy file. */
    private String stamp() throws IOException {
        String s = Files.size(file) + "@" + Files.getLastModifiedTime(file).toMillis();
        if (signatureKey != null) {
            Path sig = file.resolveSibling(file.getFileName() + ".sig");
            s += Files.exists(sig) ? "|" + Files.size(sig) + "@" + Files.getLastModifiedTime(sig).toMillis() : "|none";
        }
        return s;
    }

    private boolean verifySignature(byte[] content) {
        try {
            Path sigFile = file.resolveSibling(file.getFileName() + ".sig");
            if (!Files.exists(sigFile)) return false;
            byte[] sig = Base64.getMimeDecoder().decode(Files.readAllBytes(sigFile));
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(signatureKey);
            s.update(content);
            return s.verify(sig);
        } catch (Exception e) {
            log.warn("signature check error: {}", e.toString());
            return false;
        }
    }

    static PublicKey loadEd25519PublicKey(Path pem) {
        try {
            String s = new String(Files.readAllBytes(pem), StandardCharsets.US_ASCII)
                    .replaceAll("-----(BEGIN|END) PUBLIC KEY-----", "").replaceAll("\\s", "");
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(s)));
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot load Ed25519 public key from " + pem, e);
        }
    }
}
