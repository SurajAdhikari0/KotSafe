package com.kotsafe.security.model;

import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.os.Build;
import java.util.*;

/** Only compare matching installations. No permission names or APK paths are exported. */
final class PackageSnapshot {
    private static final int LIMIT = 1024;
    private final StringBuilder data = new StringBuilder();
    private boolean overflow;

    @SuppressWarnings("deprecation")
    void record(PackageInfo info, String hash) {
        if (info == null || info.applicationInfo == null || info.firstInstallTime <= 0
                || hash == null || !hash.matches("[A-Fa-f0-9]{64}")) return;
        Signature[] signatures = Build.VERSION.SDK_INT >= 28
                ? (info.signingInfo == null ? null : info.signingInfo.getApkContentsSigners()) : info.signatures;
        if (signatures == null || signatures.length == 0) return;
        SortedSet<String> signers = new TreeSet<>();
        for (Signature signer : signatures) signers.add(AppIntegrityEngine.digest(signer.toCharsString()));
        String identity = info.packageName + "|" + info.applicationInfo.uid + "|" + info.firstInstallTime + "|" + signers;
        append(identity,hash,info.requestedPermissions);
    }

    void append(String identity,String hash,String[] permissions) {
        if (data.length() >= LIMIT * 192) { overflow = true; return; }
        SortedSet<String> names = new TreeSet<>();
        if (permissions != null) Collections.addAll(names,permissions);
        data.append(AppIntegrityEngine.digest(identity)).append(hash.toLowerCase(Locale.ROOT))
                .append(AppIntegrityEngine.digest(names.toString()));
    }

    String encode() { return overflow || data.length()==0 ? null : data.toString(); }

    private static Map<String,String> parse(String data) {
        if (data == null || data.isEmpty() || data.length()%192 != 0 || data.length() > LIMIT*192
                || !data.matches("[0-9a-f]+")) return null;
        Map<String,String> records = new HashMap<>();
        for (int i=0; i<data.length(); i+=192)
            if (records.put(data.substring(i,i+64),data.substring(i+64,i+192)) != null) return null;
        return records;
    }

    static String changes(String before,String after) {
        Map<String,String> old = parse(before), now = parse(after);
        if (old == null || now == null) return "\n\nApp changes unavailable for these scans.";
        int compared=0, hashes=0, permissions=0;
        for (Map.Entry<String,String> entry : now.entrySet()) {
            String previous = old.get(entry.getKey());
            if (previous == null) continue;
            compared++;
            String current = entry.getValue();
            if (!previous.regionMatches(0,current,0,64)) hashes++;
            if (!previous.regionMatches(64,current,64,64)) permissions++;
        }
        if (compared == 0) return "\n\nNo matching installations to compare.";
        return "\n\nMatching installations " + compared + "\nBase APK hashes changed " + hashes
                + " · Requested permission sets changed " + permissions;
    }
}
