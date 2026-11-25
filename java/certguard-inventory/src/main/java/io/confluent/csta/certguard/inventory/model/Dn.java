package io.confluent.csta.certguard.inventory.model;

import javax.security.auth.x500.X500Principal;

/** Distinguished-name comparison that tolerates RDN spacing/case differences (RFC 4517 canonical form). */
public final class Dn {
    private Dn() { }

    public static boolean equal(String a, String b) {
        if (a == null || b == null) return false;
        if (a.equals(b)) return true;
        try {
            return new X500Principal(a).getName(X500Principal.CANONICAL).equals(new X500Principal(b).getName(X500Principal.CANONICAL));
        } catch (IllegalArgumentException e) {
            return a.trim().equalsIgnoreCase(b.trim());
        }
    }

    public static boolean equal(X500Principal p, String dn) {
        if (p == null || dn == null) return false;
        try { return p.getName(X500Principal.CANONICAL).equals(new X500Principal(dn).getName(X500Principal.CANONICAL)); }
        catch (IllegalArgumentException e) { return p.getName().equalsIgnoreCase(dn.trim()); }
    }

    public static String canonical(String dn) {
        if (dn == null) return null;
        try { return new X500Principal(dn).getName(X500Principal.CANONICAL); } catch (IllegalArgumentException e) { return dn.trim().toLowerCase(); }
    }
}
