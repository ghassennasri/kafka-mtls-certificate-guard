package io.confluent.csta.certguard.common.policy;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Integrity rules of the policy file: signature, rollback protection, last good policy kept on error. */
class PolicyStoreTest {

    private static final String POLICY_V1 = "version: 1\nprivileged-identities:\n  broker01.example.test:\n"
            + "    allowed-ips: [172.28.0.11]\n    allowed-listeners: [INTERNAL]\n";
    private static final String POLICY_V2 = POLICY_V1.replace("version: 1", "version: 2") + "# second version\n";

    private static void sign(Path policy, PrivateKey key) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(key);
        s.update(Files.readAllBytes(policy));
        Files.writeString(policy.resolveSibling(policy.getFileName() + ".sig"), Base64.getEncoder().encodeToString(s.sign()));
    }

    private static Path publicKeyPem(Path dir, KeyPair kp) throws Exception {
        Path pem = dir.resolve("policy-signing.pub");
        Files.writeString(pem, "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(kp.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----\n");
        return pem;
    }

    @Test
    void signedPolicyIsLoadedAndTamperedPolicyIsRejected() throws Exception {
        Path dir = Files.createTempDirectory("certguard-sig");
        Path policy = dir.resolve("policy.yaml");
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Files.writeString(policy, POLICY_V1);
        sign(policy, kp.getPrivate());

        PolicyStore store = new PolicyStore(policy, publicKeyPem(dir, kp));
        assertEquals(PolicyStore.Status.LOADED, store.status());
        assertEquals(1, store.current().version);

        // a change without a new signature is refused; the last verified policy stays in force
        Files.writeString(policy, POLICY_V2);
        store.reload();
        assertEquals(PolicyStore.Status.SIGNATURE_INVALID, store.status());
        assertEquals(1, store.current().version);

        // signed by the platform team: accepted
        sign(policy, kp.getPrivate());
        store.reload();
        assertEquals(PolicyStore.Status.LOADED, store.status());
        assertEquals(2, store.current().version);
    }

    @Test
    void signatureFromAnotherKeyIsRejected() throws Exception {
        Path dir = Files.createTempDirectory("certguard-sig");
        Path policy = dir.resolve("policy.yaml");
        KeyPair trusted = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair other = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Files.writeString(policy, POLICY_V1);
        sign(policy, other.getPrivate());

        PolicyStore store = new PolicyStore(policy, publicKeyPem(dir, trusted));
        assertEquals(PolicyStore.Status.SIGNATURE_INVALID, store.status());
        assertEquals(0, store.current().version, "nothing verified yet: the empty policy is in force");
    }

    @Test
    void lowerVersionIsRejectedAndPreviousPolicyKept() throws Exception {
        Path dir = Files.createTempDirectory("certguard-rollback");
        Path policy = dir.resolve("policy.yaml");
        Files.writeString(policy, POLICY_V2);
        PolicyStore store = new PolicyStore(policy, null);
        assertEquals(2, store.current().version);

        Files.writeString(policy, POLICY_V1 + "# an older copy restored by mistake\n");
        store.reload();
        assertEquals(PolicyStore.Status.ROLLBACK_REJECTED, store.status());
        assertEquals(2, store.current().version);
    }

    @Test
    void deletedFileKeepsPreviousPolicy() throws Exception {
        Path dir = Files.createTempDirectory("certguard-deleted");
        Path policy = dir.resolve("policy.yaml");
        Files.writeString(policy, POLICY_V1);
        PolicyStore store = new PolicyStore(policy, null);
        Files.delete(policy);
        store.reload();
        assertEquals(PolicyStore.Status.MISSING, store.status());
        assertEquals(1, store.current().version);
    }

    @Test
    void invalidFileKeepsPreviousPolicy() throws Exception {
        Path dir = Files.createTempDirectory("certguard-invalid");
        Path policy = dir.resolve("policy.yaml");
        Files.writeString(policy, POLICY_V1);
        PolicyStore store = new PolicyStore(policy, null);

        Files.writeString(policy, "version: [not a number\n");
        store.reload();
        assertEquals(PolicyStore.Status.INVALID, store.status());
        assertEquals(1, store.current().version);
    }
}
