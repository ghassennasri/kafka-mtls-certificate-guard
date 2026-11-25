package io.confluent.csta.certguard.inventory.crl;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.util.Locale;

/** Fetches an allowlisted CRL URL: http/https only, no redirects, bounded time and size. */
public final class CrlFetcher {
    private final int timeoutMs;
    private final long maxBytes;

    public CrlFetcher(int timeoutMs, long maxBytes) { this.timeoutMs = timeoutMs; this.maxBytes = maxBytes; }

    public static final class Response {
        public final Integer httpStatus;
        public final byte[] body;
        public final String failureOutcome; // null on success, else TIMEOUT | TOO_LARGE | ERROR
        public final String error;

        Response(Integer httpStatus, byte[] body, String failureOutcome, String error) { this.httpStatus = httpStatus; this.body = body; this.failureOutcome = failureOutcome; this.error = error; }

        public boolean ok() { return failureOutcome == null; }
        public int size() { return body == null ? 0 : body.length; }
    }

    public Response fetch(String url) {
        URI uri;
        try { uri = new URI(url); } catch (URISyntaxException e) { return new Response(null, null, CrlValidator.ERROR, "invalid URL"); }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) return new Response(null, null, CrlValidator.ERROR, "scheme not allowed: " + scheme);

        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(url).openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setRequestProperty("Accept", "application/pkix-crl, application/x-pkcs7-crl, */*");
            conn.setRequestProperty("User-Agent", "certguard-inventory");
            conn.setUseCaches(false);
            int status = conn.getResponseCode();
            if (status >= 300 && status < 400) return new Response(status, null, CrlValidator.ERROR, "redirect refused (HTTP " + status + ")");
            if (status != 200) return new Response(status, null, CrlValidator.ERROR, "HTTP " + status);
            long declared = conn.getContentLengthLong();
            if (declared > maxBytes) return new Response(status, null, CrlValidator.TOO_LARGE, "Content-Length " + declared + " exceeds limit " + maxBytes);
            try (InputStream in = conn.getInputStream()) {
                byte[] buf = new byte[8192];
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    if (out.size() > maxBytes) return new Response(status, null, CrlValidator.TOO_LARGE, "body exceeds limit " + maxBytes);
                }
                return new Response(status, out.toByteArray(), null, null);
            }
        } catch (SocketTimeoutException e) {
            return new Response(null, null, CrlValidator.TIMEOUT, "timeout after " + timeoutMs + " ms");
        } catch (IOException e) {
            return new Response(null, null, CrlValidator.ERROR, e.getClass().getSimpleName() + ": " + e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
    }
}
