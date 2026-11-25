package io.confluent.csta.certguard.inventory.crl;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.core.type.TypeReference;
import io.confluent.csta.certguard.inventory.Json;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** One allowlisted CRL endpoint: the only kind of URL the collector ever fetches. */
@JsonIgnoreProperties(ignoreUnknown = true)
public class CrlEndpoint {
    public String issuerDn;
    public String url;
    public String issuerCertFile;

    public CrlEndpoint() { }

    public CrlEndpoint(String issuerDn, String url, String issuerCertFile) { this.issuerDn = issuerDn; this.url = url; this.issuerCertFile = issuerCertFile; }

    public static List<CrlEndpoint> load(Path file) throws IOException {
        List<CrlEndpoint> list = Json.MAPPER.readValue(Files.readAllBytes(file), new TypeReference<List<CrlEndpoint>>() { });
        List<CrlEndpoint> out = new ArrayList<>();
        for (CrlEndpoint e : list) {
            if (e.issuerDn == null || e.issuerDn.isBlank() || e.url == null || e.url.isBlank() || e.issuerCertFile == null || e.issuerCertFile.isBlank())
                throw new IOException("invalid CRL endpoint entry (issuerDn, url and issuerCertFile are required): " + Json.MAPPER.writeValueAsString(e));
            out.add(e);
        }
        return out;
    }

    @Override public String toString() { return issuerDn + " <- " + url; }
}
