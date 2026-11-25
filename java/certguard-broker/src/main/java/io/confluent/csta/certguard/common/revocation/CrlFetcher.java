package io.confluent.csta.certguard.common.revocation;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Bounded HTTP(S)/file retrieval of a CRL from an explicitly configured, allow-listed location.
 * No redirects, hard byte limit, connect/read timeouts. Never called from Kafka network threads.
 */
public final class CrlFetcher {
    private final int timeoutMs;
    private final long maxBytes;

    public CrlFetcher(int timeoutMs, long maxBytes) { this.timeoutMs = timeoutMs; this.maxBytes = maxBytes; }

    public byte[] fetch(String location) throws IOException {
        URI uri = URI.create(location);
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        if (scheme.equals("file")) {
            Path p = Path.of(uri);
            if (Files.size(p) > maxBytes) throw new IOException("CRL file exceeds " + maxBytes + " bytes");
            return Files.readAllBytes(p);
        }
        if (!scheme.equals("http") && !scheme.equals("https")) throw new IOException("unsupported CRL scheme: " + scheme);
        HttpURLConnection c = (HttpURLConnection) new URL(location).openConnection();
        c.setInstanceFollowRedirects(false);
        c.setConnectTimeout(timeoutMs);
        c.setReadTimeout(timeoutMs);
        c.setRequestProperty("Accept", "application/pkix-crl, */*");
        c.setRequestProperty("User-Agent", "certguard-crl-client");
        int status = c.getResponseCode();
        if (status != 200) throw new IOException("HTTP " + status + " from " + location);
        long declared = c.getContentLengthLong();
        if (declared > maxBytes) throw new IOException("CRL content-length " + declared + " exceeds " + maxBytes);
        try (InputStream in = c.getInputStream()) {
            byte[] buf = new byte[8192];
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > maxBytes) throw new IOException("CRL body exceeds " + maxBytes + " bytes (truncated download rejected)");
            }
            return out.toByteArray();
        } finally {
            c.disconnect();
        }
    }
}
