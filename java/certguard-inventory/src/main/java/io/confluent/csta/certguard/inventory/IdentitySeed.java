package io.confluent.csta.certguard.inventory;

import com.fasterxml.jackson.core.type.TypeReference;
import io.confluent.csta.certguard.inventory.db.Db;
import io.confluent.csta.certguard.inventory.db.IdentityDao;
import io.confluent.csta.certguard.inventory.model.Identity;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.List;

/** Optional identity registry seed file (JSON array of identity upsert payloads), re-applied when its mtime changes. */
public final class IdentitySeed {
    private static final JsonLog LOG = JsonLog.get(IdentitySeed.class);
    private final Db db;
    private final Path file;
    private final IdentityDao idao = new IdentityDao();
    private FileTime applied;

    public IdentitySeed(Db db, Path file) { this.db = db; this.file = file; }

    public void applyIfChanged() {
        if (file == null || !Files.exists(file)) return;
        try {
            FileTime mtime = Files.getLastModifiedTime(file);
            if (applied != null && applied.equals(mtime)) return;
            List<Identity> ids = Json.MAPPER.readValue(Files.readAllBytes(file), new TypeReference<List<Identity>>() { });
            int[] n = new int[1];
            db.run(c -> {
                for (Identity i : ids) {
                    if (i.principal == null || i.identityType == null) { LOG.warn("seed identity skipped (principal and identityType required)", "principal", i.principal); continue; }
                    idao.upsert(c, i);
                    n[0]++;
                }
            });
            applied = mtime;
            LOG.info("identity seed applied", "file", file.toString(), "identities", n[0]);
        } catch (Exception e) {
            LOG.error("identity seed failed", e, "file", file.toString());
        }
    }
}
