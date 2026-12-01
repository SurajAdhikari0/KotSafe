package com.kotsafe.security.model;
import java.io.File;
import java.io.IOException;
final class InstalledApkIdentity {
    static boolean matches(File candidate, String base, String[] splits) {
        if (candidate == null) return false;
        try {
            File canonical = candidate.getCanonicalFile();
            if (base != null && canonical.equals(new File(base).getCanonicalFile())) return true;
            if (splits != null) for (String split : splits) {
                if (split != null && canonical.equals(new File(split).getCanonicalFile())) return true;
            }
        } catch (IOException | SecurityException ignored) {
            // An unverifiable identity must be scanned normally.
        }
        return false;
    }
}
