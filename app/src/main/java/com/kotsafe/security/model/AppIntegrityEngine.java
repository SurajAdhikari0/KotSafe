package com.kotsafe.security.model;

import android.content.Context;
import android.content.pm.*;
import android.os.Build;
import java.security.MessageDigest;
import java.util.*;
import org.json.JSONObject;

/** Observations only. An installer name or a signer digest alone is not a trust decision. */
public final class AppIntegrityEngine {
    private AppIntegrityEngine() {}

    public static String digest(String text) {
        return digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static String digest(byte[] data) {
        try {
            byte[] bytes = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder out = new StringBuilder();
            for (byte b : bytes) out.append(Integer.toHexString((b & 255) | 256).substring(1));
            return out.toString();
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    public static String binding(JSONObject app) {
        return digest(app.optString("signers_sha256") + "|" + app.optString("version")
                + "|" + app.optString("updated_ms") + "|" + app.optString("uid"));
    }

    static String installation(String pkg, JSONObject app) {
        if (pkg == null || pkg.isEmpty() || !"observed".equals(app.optString("identity"))
                || app.optInt("uid",-1) < 0 || app.optLong("installed_ms",0) <= 0
                || app.optLong("updated_ms",0) < app.optLong("installed_ms",0)
                || !app.has("version") || app.optJSONArray("signers_sha256") == null
                || app.optJSONArray("signers_sha256").length() == 0) return null;
        return digest(pkg + "|" + app.optLong("installed_ms") + "|" + binding(app) + "|" + app.optInt("os_api"));
    }

    public static JSONObject passport(Context ctx, String pkg) throws Exception {
        JSONObject app = inspectInstalled(ctx,pkg);
        String id = installation(pkg,app);
        if (id == null) return app;
        try {
            FingerprintHistory history = FingerprintHistory.get(ctx);
            long now = System.currentTimeMillis();
            app.put("contexts",history.contexts(id,now));
            app.put("recurring_stacks",history.recurring(id,now));
        } catch (Exception unavailable) { app.put("contexts",JSONObject.NULL); }
        try {
            Set<String> ids = new HashSet<>();
            for (UnifiedIncidentTimeline.IncidentEvent e : UnifiedIncidentTimeline.getInstance(ctx).tlsHistory(200)) {
                if (pkg.equals(e.sourceApp) && e.timestampMs >= app.optLong("updated_ms")
                        && e.detail != null && e.detail.contains(" | bound | identity=" + binding(app) + " ")
                        && e.correlationId != null) ids.add(e.correlationId);
            }
            app.put("findings",ids.size());
        } catch (RuntimeException unavailable) { app.put("findings",JSONObject.NULL); }
        if (!id.equals(installation(pkg,inspect(ctx,pkg))))
            return new JSONObject().put("identity","changed during inspection");
        return app;
    }

    public static JSONObject inspectInstalled(Context ctx, String pkg) throws Exception {
        JSONObject out = inspect(ctx,pkg);
        if (!out.has("signers_sha256")) return out;
        try {
            ApplicationInfo info = ctx.getPackageManager().getApplicationInfo(pkg,0);
            java.io.File apk = new java.io.File(info.sourceDir);
            if (apk.canRead() && apk.length() > 0 && apk.length() <= 256L*1024*1024) {
                String sha = FileHashScanner.computeHash(apk,"SHA-256");
                if (!binding(out).equals(binding(inspect(ctx,pkg))))
                    return new JSONObject().put("identity","changed during inspection");
                if (sha != null && sha.matches("(?i)[0-9a-f]{64}")) {
                    out.put("base_apk_sha256",sha);
                    TiCacheDb.CacheEntry entry = TiCacheDb.getInstance(ctx).lookup(sha);
                    long now = System.currentTimeMillis();
                    if (entry != null && "HASH".equals(entry.iocType) && entry.details != null
                            && entry.details.startsWith("TI-v2 | ") && entry.expiresAt > now &&
                            now >= entry.fetchedAt && now-entry.fetchedAt < ThreatIntelAggregator.TTL)
                        out.put("cached_hash_verdict",entry.verdict).put("hash_checked_ms",entry.fetchedAt);
                }
            }
        } catch (Exception unavailable) { out.put("metadata_incomplete",true); }
        if (!out.has("base_apk_sha256")) out.put("base_apk_sha256",JSONObject.NULL);
        return out;
    }

    @SuppressWarnings("deprecation")
    public static JSONObject inspect(Context context, String pkg) throws Exception {
        JSONObject out = new JSONObject().put("identity", "unknown").put("reference_match", "unknown");
        if (pkg == null || pkg.isEmpty()) return out;
        PackageManager pm = context.getPackageManager();
        try {
            boolean modern = Build.VERSION.SDK_INT >= 28;
            PackageInfo info = pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS |
                    (modern ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES));
            if (!pkg.equals(info.packageName) || info.applicationInfo == null) return out;
            Signature[] current = modern ? (info.signingInfo == null ? null :
                    info.signingInfo.getApkContentsSigners()) : info.signatures;
            if (current == null || current.length == 0) return out;
            TreeSet<String> hashes = new TreeSet<>();
            for (Signature signer : current) hashes.add(digest(signer.toByteArray()));
            out.put("signers_sha256", new org.json.JSONArray(hashes))
                .put("version", modern ? info.getLongVersionCode() : info.versionCode)
                .put("installed_ms",info.firstInstallTime).put("updated_ms", info.lastUpdateTime).put("uid", info.applicationInfo.uid)
                .put("identity", "observed").put("os_api", Build.VERSION.SDK_INT);
            if (modern && !info.signingInfo.hasMultipleSigners()) {
                org.json.JSONArray history = new org.json.JSONArray();
                Signature[] lineage = info.signingInfo.getSigningCertificateHistory();
                if (lineage != null) for (Signature signer : lineage) history.put(digest(signer.toByteArray()));
                out.put("platform_lineage", history);
            }
            org.json.JSONArray sensitive = new org.json.JSONArray();
            if (info.requestedPermissions != null) for (String p : info.requestedPermissions) {
                if (p.equals("android.permission.READ_SMS") || p.equals("android.permission.RECORD_AUDIO")
                        || p.equals("android.permission.REQUEST_INSTALL_PACKAGES")
                        || p.equals("android.permission.SYSTEM_ALERT_WINDOW")) sensitive.put(p);
            }
            out.put("sensitive_requested", sensitive);
            String installer = Build.VERSION.SDK_INT >= 30 ?
                    pm.getInstallSourceInfo(pkg).getInstallingPackageName() : pm.getInstallerPackageName(pkg);
            out.put("installer", installer == null ? JSONObject.NULL : installer);
        } catch (PackageManager.NameNotFoundException | RuntimeException unavailable) {
            out.put("metadata_incomplete", true);
        }
        return out;
    }
}
