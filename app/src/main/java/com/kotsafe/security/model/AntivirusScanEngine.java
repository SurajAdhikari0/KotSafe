/*
 * This file is part of KotSafe.
 *
 * KotSafe is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * KotSafe is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with KotSafe.  If not, see <http://www.gnu.org/licenses/>.
 */

package com.kotsafe.security.model;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.view.accessibility.AccessibilityManager;
import android.Manifest;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.os.Build;
import android.os.Environment;

import androidx.core.content.ContextCompat;

import com.kotsafe.security.CaptureService;
import com.kotsafe.security.ConnectionsRegister;
import com.kotsafe.security.Log;
import com.kotsafe.security.ThreatIntelApiClient;
import com.kotsafe.security.Utils;
import com.kotsafe.security.ai.ThreatContextBuilder;
import com.kotsafe.security.ai.ml.MlMalwareClassifier;

import java.io.File;
import java.io.FileInputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class AntivirusScanEngine {
    private static final String TAG = "AntivirusScanEngine";

    public static final int CURRENT_SIGNATURE_DB_VERSION = 1;
    public static final int CURRENT_MODEL_VERSION = 1;
    public static final int BATCH_SIZE = 200;

    private static final Set<Integer> SUSPICIOUS_PORTS = new HashSet<>(Arrays.asList(23, 2323, 1337, 31337, 4444, 5555, 6667, 8554, 9999));

    private static final Set<String> SUSPICIOUS_TLDS = new HashSet<>(Arrays.asList(
            ".top", ".xyz", ".work", ".click", ".buzz", ".duckdns.org", ".no-ip.", ".hopto.org"
    ));

    /**
     * Curated Allowlist of top mainstream third-party consumer applications
     * (Banking, Streaming, Social, E-Commerce, Browsers) to monitor and suppress false positives.
     */
    public static final Set<String> CURATED_THIRD_PARTY_ALLOWLIST = new HashSet<>(Arrays.asList(
            // Streaming & Media
            "com.netflix.mediaclient",
            "com.netflix.ninja",
            "com.spotify.music",
            "com.amazon.avod.thirdpartyclient",
            "com.google.android.youtube",
            "tv.twitch.android.app",
            "com.disney.disneyplus",
            "in.startv.hotstar",
            "com.jio.media.ondemand",
            "com.mxtech.videoplayer.ad",
            "com.mxtech.videoplayer.pro",

            // Social, Professional & Messaging
            "com.linkedin.android",
            "com.whatsapp",
            "com.whatsapp.w4b",
            "com.instagram.android",
            "com.facebook.katana",
            "com.facebook.orca",
            "com.twitter.android",
            "org.telegram.messenger",
            "com.discord",
            "com.reddit.frontpage",
            "com.slack",
            "us.zoom.videomeetings",

            // E-Commerce, Delivery & Mobility
            "in.swiggy.android",
            "com.amazon.mShop.android.shopping",
            "com.flipkart.android",
            "com.grofers.customerapp",
            "com.application.zomato",
            "com.myntra.android",
            "com.olacabs.customer",
            "com.ubercab",
            "com.tatadigital.tcp",

            // Banking, UPI & FinTech
            "com.snapwork.hdfc",
            "com.hdfcbank.netbanking",
            "com.myairtelapp",
            "in.org.npci.upiapp",
            "com.finwizard.indwealth",
            "com.phonepe.app",
            "net.one97.paytm",
            "com.google.android.apps.nbu.paisa.user",
            "com.axis.mobile",
            "com.icicibank.mobile",
            "com.sbi.lotusintouch",
            "com.kotak.kotakbank",
            "com.bankofbaroda.mconnect",
            "com.msf.kbank.mobile",
            "com.zerodha.kite3",
            "com.groww.android",
            "com.binance.dev",

            // Browsers & Essential Tools
            "com.brave.browser",
            "com.android.chrome",
            "org.mozilla.firefox",
            "com.opera.browser",
            "com.microsoft.emmx"
    ));

    public static int[] outstanding(java.util.List<AntivirusEvidenceItem> items) {
        Set<String> confirmed = new HashSet<>(), review = new HashSet<>();
        if (items != null) for (AntivirusEvidenceItem item : items) {
            if (item == null || item.isQuarantined) continue;
            if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(item.severity)) confirmed.add(findingKey(item));
            else if (AntivirusEvidenceItem.SEVERITY_SUSPICIOUS.equals(item.severity)) review.add(findingKey(item));
        }
        review.removeAll(confirmed);
        return new int[]{confirmed.size(),review.size()};
    }

    static String findingKey(AntivirusEvidenceItem item) {
        String indicator = item.sha256;
        if (indicator == null || indicator.isEmpty()) indicator = item.iocValue;
        if (indicator == null || indicator.isEmpty()) indicator = item.filePath;
        if (indicator == null || indicator.isEmpty()) indicator = item.type + "|" + item.title;
        return item.packageName + "|" + indicator;
    }

    public static boolean isCuratedThirdPartyApp(String packageName) {
        if (packageName == null || packageName.isEmpty()) return false;
        String pkg = packageName.toLowerCase();
        return CURATED_THIRD_PARTY_ALLOWLIST.contains(pkg);
    }

    static boolean isVerifiedCuratedThirdPartyApp(Context context, String packageName) {
        if (context == null || !isCuratedThirdPartyApp(packageName)
                || Utils.isSystemApp(context, packageName)) {
            return false;
        }
        return Utils.isVettedStoreInstalledApp(context, packageName);
    }

    /** Human-readable name for a vetted app store installer package. */
    private static String friendlyStore(String installer) {
        if (installer == null) return "an app store";
        switch (installer) {
            case "com.android.vending":              return "Google Play";
            case "com.amazon.venezia":               return "Amazon Appstore";
            case "com.sec.android.app.samsungapps":  return "Samsung Galaxy Store";
            case "com.huawei.appmarket":             return "Huawei AppGallery";
            case "com.xiaomi.mipicks":               return "Xiaomi GetApps";
            case "org.fdroid.fdroid":                return "F-Droid";
            case "com.heytap.market":
            case "com.oppo.market":                  return "OPPO/OnePlus App Market";
            case "com.vivo.appstore":                return "Vivo App Store";
            default:                                 return installer;
        }
    }

    public static class ScanResult {
        public final ScanCoverage coverage = new ScanCoverage();
        public String cacheStatistics;
        public String runId = java.util.UUID.randomUUID().toString();
        public int securityScore = 100;
        public int totalIpsScanned = 0;
        public int totalUrlsScanned = 0;
        public int totalHashesScanned = 0;
        public int totalStorageScanned = 0;
        public int totalSplitsScanned = 0;
        public int threatsDetected = 0;
        public int suspiciousDetected = 0;
        public int lowRiskCount = 0;
        public int systemAppsProtected = 0;
        public int systemAppsLowRiskCount = 0;
        public int yaraRulesMatched = 0;
        public boolean missingApiKeys = false;
        public ScanModeConfig.ScanMode scanMode = ScanModeConfig.ScanMode.FULL;
        public List<AntivirusEvidenceItem> evidenceList = new ArrayList<>();

        // Detailed Module Card & Distribution Metrics (Plan v2 §4.2)
        public int visiblePackages = -1, unreadablePackages, cachedPackages, unreadableSplits;
        final PackageSnapshot packageSnapshot = new PackageSnapshot();
        public int totalPackagesScanned = 0;
        public int userPackagesScanned = 0;
        public int systemPackagesScanned = 0;
        public int activeSocketsCount = 0;
        public int firewallBlockedCount = 0;
        public int behavioralChecksCount = 0;
        public int behavioralAnomaliesCount = 0;
        public int storageThreatsCount = 0;
        public int cleanItemsCount = 0;
        public int monitoredItemsCount = 0;
        public int threatItemsCount = 0;

        // Third-Party Allowlist & False Positive Metrics (Q8)
        public int thirdPartyAllowlistedCount = 0;
        public int thirdPartyFalsePositivesPrevented = 0;
        public double thirdPartyFalsePositiveRate = Double.NaN; // Requires labeled evaluation data.

        // Endpoint & Device Security Metrics (EDR v2)
        public DeviceSecurityEngine.DevicePosture devicePosture;
        public int correlatedIncidentsCount = 0;
    }

    public interface ScanProgressListener {
        void onPhaseChanged(String phaseName, int progressPercent);
        /** Called during hash phase to show current file name and count. */
        default void onFileProgress(String filename, int current, int total) {}
    }

    /** Backward-compatible entry point — defaults to FULL scan. */
    public static ScanResult runFullScan(Context context, ScanProgressListener listener) {
        return runScan(context, ScanModeConfig.ScanMode.FULL, listener);
    }

    /** Mode-aware scan entry point. */
    public static ScanResult runScan(Context context, ScanModeConfig.ScanMode mode,
                                      ScanProgressListener listener) {
        ScanResult result = new ScanResult();
        result.scanMode = mode;
        ScanConfiguration scope = ScanExecution.configuration(context, mode);
        ScanContentCache contentCache = new ScanContentCache(FileHashDbHelper.getInstance(context), ScanExecution.cachePolicy(),
                CURRENT_SIGNATURE_DB_VERSION + ":" + CURRENT_MODEL_VERSION + ":" + DetectionRulesManager.getInstance(context).getRulesVersion(), scope.cacheMaxAgeMs);
        java.util.List<FileHashEntry> currentAppHashes = new ArrayList<>();
        java.util.List<FileHashEntry> inspectedStorage = new ArrayList<>();
        java.util.Set<String> visitedStorage = new java.util.HashSet<>();
        List<AntivirusEvidenceItem> items = new ArrayList<>();
        ScanExecution.attach(result, items);
        Set<String> seenIps = new HashSet<>();
        Set<String> seenUrls = new HashSet<>();

        result.coverage.get("applications").requested=scope.applications;
        result.coverage.get("base_apks").requested=scope.applications;
        result.coverage.get("split_apks").requested=scope.splits;
        result.coverage.get("storage_files").requested=scope.storage;
        result.coverage.get("ip_indicators").requested=scope.network;
        result.coverage.get("url_indicators").requested=scope.network;
        // Automatic background sync for dynamic detection rules if enabled
        if (Prefs.isDetectionRulesEnabled(context)) {
            DetectionRulesManager.getInstance(context).checkAndAutoSync();
        }

        // Endpoint & Device Security Baseline
        if (scope.posture) try {
            result.devicePosture = DeviceSecurityEngine.evaluate(context);
            result.correlatedIncidentsCount = CorrelationEngine.getInstance(context).getIncidentCount();
        } catch (Exception ignored) {}

        // Phase 1: Scan Network Traffic & Contacted IPs
        if (listener != null) listener.onPhaseChanged("Scanning Network Traffic & Contacted IPs...", 20);
        if (scope.network) try {
            FirewallLogDbHelper dbHelper = FirewallLogDbHelper.getInstance(context);
            SQLiteDatabase db = dbHelper.getReadableDatabase();
            String query = "SELECT DISTINCT " + FirewallLogDbHelper.COL_DST_IP + ", " +
                    FirewallLogDbHelper.COL_DST_PORT + ", " +
                    FirewallLogDbHelper.COL_PROTOCOL + ", " +
                    FirewallLogDbHelper.COL_DOMAIN_URL + ", " +
                    FirewallLogDbHelper.COL_PACKAGE_NAME + ", " +
                    FirewallLogDbHelper.COL_APP_NAME + ", " +
                    FirewallLogDbHelper.COL_IS_BACKGROUND + ", " +
                    FirewallLogDbHelper.COL_ACTION +
                    " FROM " + FirewallLogDbHelper.TABLE_LOGS + " LIMIT 500";

            try (Cursor cursor = db.rawQuery(query, null)) {
                while (cursor != null && cursor.moveToNext()) {
                    String dstIp = cursor.getString(0);
                    int dstPort = cursor.getInt(1);
                    String proto = cursor.getString(2);
                    String urlOrDomain = cursor.getString(3);
                    String pkg = cursor.getString(4);
                    String appName = cursor.getString(5);
                    boolean isBg = cursor.getInt(6) == 1;
                    String action = cursor.getString(7);

                    if (dstIp != null && !dstIp.isEmpty() && !seenIps.contains(dstIp)) {
                        seenIps.add(dstIp);
                        AntivirusEvidenceItem ipItem = new AntivirusEvidenceItem();
                        ipItem.type = AntivirusEvidenceItem.TYPE_IP;
                        ipItem.iocValue = dstIp;
                        ipItem.title = dstIp + ":" + dstPort + " (" + proto + ")";
                        ipItem.subtitle = appName + " (" + pkg + ")";
                        ipItem.packageName = pkg;

                        boolean isSelfApp = (pkg != null && (pkg.equals(context.getPackageName())));
                        boolean isSys = isSelfApp || Utils.isSystemApp(context, pkg)
                                || SecurityBlocklistManager.getInstance(context).isSystemWhitelisted(dstIp);
                        ipItem.isSystemApp = isSys;
                        if (isSys) {
                            ipItem.isWhitelisted = true;
                            ipItem.systemReason = isSelfApp ? "Authorized KotSafe Sentinel & P2P Tunnel Activity" : "This app is important to run Android OS services.";
                            ipItem.severity = AntivirusEvidenceItem.SEVERITY_CLEAN;
                            ipItem.details = isSelfApp ? "Authorized KotSafe / P2P Tunnel Traffic (Whitelisted)" : "Official System Traffic (Whitelisted) — Reason: This app is important to run Android OS services.";
                            ipItem.canBlockInFirewall = false;
                            result.systemAppsProtected++;
                        } else if (SUSPICIOUS_PORTS.contains(dstPort)) {
                            ipItem.severity = AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                            ipItem.details = "Connection to high-risk port " + dstPort + " (" + proto + ")";
                            result.suspiciousDetected++;
                        } else if (FirewallLogEntry.ACTION_BLOCKED.equals(action)) {
                            result.firewallBlockedCount++;
                            ipItem.severity = AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                            ipItem.details = "Blocked by Firewall rule";
                            result.suspiciousDetected++;
                        } else if (isBg) {
                            ipItem.severity = AntivirusEvidenceItem.SEVERITY_CLEAN;
                            ipItem.details = "Background communication";
                        } else {
                            ipItem.severity = AntivirusEvidenceItem.SEVERITY_CLEAN;
                            ipItem.details = "Standard outbound traffic";
                        }
                        items.add(ipItem);
                    }

                    if (urlOrDomain != null && !urlOrDomain.isEmpty() && !seenUrls.contains(urlOrDomain)) {
                        seenUrls.add(urlOrDomain);
                        AntivirusEvidenceItem urlItem = new AntivirusEvidenceItem();
                        urlItem.type = AntivirusEvidenceItem.TYPE_URL;
                        urlItem.iocValue = urlOrDomain;
                        urlItem.title = urlOrDomain;
                        urlItem.subtitle = appName;
                        urlItem.packageName = pkg;

                        boolean isSelfApp = (pkg != null && (pkg.equals(context.getPackageName())));
                        boolean isTrustedAd = SecurityBlocklistManager.isTrustedAdOrAnalyticsDomain(urlOrDomain);
                        boolean isSys = isSelfApp || Utils.isSystemApp(context, pkg)
                                || SecurityBlocklistManager.getInstance(context).isSystemWhitelisted(urlOrDomain);
                        urlItem.isSystemApp = isSys;
                        if (isSys) {
                            urlItem.isWhitelisted = true;
                            urlItem.systemReason = isSelfApp ? "Authorized KotSafe Sentinel & P2P Tunnel Destination" : "This app is important to run Android OS services.";
                            urlItem.severity = AntivirusEvidenceItem.SEVERITY_CLEAN;
                            urlItem.details = isSelfApp ? "Authorized KotSafe / P2P Destination (Whitelisted)" : "Official System Destination (Whitelisted) — Reason: This app is important to run Android OS services.";
                            urlItem.canBlockInFirewall = false;
                            result.systemAppsProtected++;
                        } else if (isTrustedAd) {
                            urlItem.isWhitelisted = true;
                            urlItem.severity = AntivirusEvidenceItem.SEVERITY_CLEAN;
                            urlItem.details = "Verified Ad / Telemetry Network (Non-Malicious)";
                            urlItem.canBlockInFirewall = false;
                        } else {
                            boolean hasSuspiciousTld = false;
                            for (String tld : SUSPICIOUS_TLDS) {
                                if (urlOrDomain.toLowerCase().contains(tld)) {
                                    hasSuspiciousTld = true;
                                    break;
                                }
                            }

                            if (hasSuspiciousTld) {
                                urlItem.severity = AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                                urlItem.details = "High-risk domain or dynamic DNS provider";
                                result.suspiciousDetected++;
                            } else {
                                urlItem.severity = AntivirusEvidenceItem.SEVERITY_CLEAN;
                                urlItem.details = "Visited web destination";
                            }
                        }
                        items.add(urlItem);

                        // ── Cloud / Dynamic Detection Rules (SIEM / Microsoft Sentinel) ──
                        if (Prefs.isDetectionRulesEnabled(context) && !isSys && !isTrustedAd) {
                            List<DetectionRule> netRules = DetectionRulesManager.getInstance(context)
                                    .evaluateNetwork(urlOrDomain, dstIp, dstPort, 0.0);
                            for (DetectionRule nr : netRules) {
                                AntivirusEvidenceItem netRuleItem = new AntivirusEvidenceItem();
                                netRuleItem.type = AntivirusEvidenceItem.TYPE_URL;
                                netRuleItem.iocValue = urlOrDomain;
                                netRuleItem.title = "Cloud Rule: " + nr.name;
                                netRuleItem.subtitle = appName + " (" + pkg + ")";
                                netRuleItem.packageName = pkg;
                                netRuleItem.isSystemApp = false;
                                netRuleItem.severity = DetectionRule.SEVERITY_CRITICAL.equalsIgnoreCase(nr.severity)
                                        ? AntivirusEvidenceItem.SEVERITY_MALICIOUS : AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                                netRuleItem.verdict = netRuleItem.severity;
                                String netDetails = "[Trigger: " + nr.triggerSchedule + " | ID: " + nr.id + "]\n"
                                        + nr.description;
                                if (nr.lastMatchedIoc != null && !nr.lastMatchedIoc.isEmpty()) {
                                    netDetails += "\nMatched Threat IOC: " + nr.lastMatchedIoc;
                                    netRuleItem.forensicReasons.add(nr.lastMatchedIoc);
                                }
                                netDetails += "\nRemediation: " + nr.remediation;
                                netRuleItem.details = netDetails;
                                if (nr.mitreTechniques != null) {
                                    netRuleItem.forensicReasons.addAll(nr.mitreTechniques);
                                }
                                if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(netRuleItem.severity)) {
                                    result.threatsDetected++;
                                } else {
                                    result.suspiciousDetected++;
                                }
                                items.add(netRuleItem);
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Error in traffic scan: " + e.getMessage());
        }
        result.totalIpsScanned = seenIps.size();
        result.totalUrlsScanned = seenUrls.size();

        // Phase 2: Scan Active Live Connections
        if (listener != null) listener.onPhaseChanged("Inspecting Active Capture Sessions...", 45);
        if (scope.network) try {
            ConnectionsRegister register = CaptureService.getConnsRegister();
            if (register != null) {
                int count = register.getConnCount();
                for (int i = 0; i < count; i++) {
                    ConnectionDescriptor c = register.getConn(i);
                    if (c != null && c.dst_ip != null && !seenIps.contains(c.dst_ip)) {
                        seenIps.add(c.dst_ip);
                        AntivirusEvidenceItem item = new AntivirusEvidenceItem();
                        item.type = AntivirusEvidenceItem.TYPE_IP;
                        item.iocValue = c.dst_ip;
                        item.title = c.dst_ip + ":" + c.dst_port;
                        item.subtitle = (c.info != null && !c.info.isEmpty()) ? c.info : ("UID " + c.uid);

                        boolean isSys = Utils.isSystemUid(c.uid) || Utils.isSystemApp(context, c.uid);
                        item.isSystemApp = isSys;
                        if (isSys) {
                            item.isWhitelisted = true;
                            item.systemReason = "This app is important to run Android OS services.";
                            item.details = "Active live connection (System Service Whitelisted)";
                            result.systemAppsProtected++;
                        } else {
                            item.details = "Active live connection";
                        }
                        item.severity = AntivirusEvidenceItem.SEVERITY_CLEAN;
                        items.add(item);
                        result.totalIpsScanned++;
                        result.activeSocketsCount++;
                    }
                }
            }
        } catch (Exception e) {
            result.coverage.partial=true;
            Log.e(TAG, "Error inspecting live connections: " + e.getMessage());
        }

        // Phase 3: Scan Device & Service Binaries / Active Hashing / YARA Rules
        if (listener != null) listener.onPhaseChanged("Hashing Device Apps & Evaluating YARA Rules...", 65);
        try {
            FileHashDbHelper hashDb = FileHashDbHelper.getInstance(context);
            YaraRuleEngine yaraEngine = YaraRuleEngine.getInstance(context);
            PackageManager pm = context.getPackageManager();

            // Enumerate and scan installed packages across all scan modes (QUICK, FULL, DEEP, CUSTOM)
            if (scope.applications) {
                List<PackageInfo> installedPackages = pm.getInstalledPackages(PackageManager.GET_SERVICES);
                int totalPkgs = installedPackages.size();
                result.visiblePackages = totalPkgs;
                result.coverage.get("applications").available=true;result.coverage.get("base_apks").available=true;result.coverage.get("split_apks").available=scope.splits;
                long eligibleSplits = 0;
                for(PackageInfo p : installedPackages) if(p.applicationInfo != null && p.applicationInfo.splitSourceDirs != null) eligibleSplits += p.applicationInfo.splitSourceDirs.length;
                result.coverage.get("split_apks").eligible = scope.splits ? eligibleSplits : null;
                result.coverage.get("applications").limitations.put("OS_VISIBLE_PACKAGES_ONLY");
                result.coverage.get("base_apks").limitations.put("SYSTEM_AND_SELF_YARA_EXEMPTIONS");
                int curPkg = 0;

                List<FileHashEntry> pendingEntries = new ArrayList<>(BATCH_SIZE);
                result.coverage.get("applications").eligible = (long) totalPkgs;
                result.coverage.get("base_apks").eligible = (long) totalPkgs;
                for (PackageInfo pkgInfo : installedPackages) {
                        ScanExecution.boundary();
                        curPkg++;
                        result.coverage.get("applications").enumerated++;
                        result.coverage.get("base_apks").enumerated++;
                        try {
                        ApplicationInfo ai = pkgInfo.applicationInfo;
                        if (ai == null || ai.sourceDir == null) { result.unreadablePackages++; result.coverage.get("base_apks").unreadable++; result.coverage.get("applications").unreadable++; result.coverage.partial=true; continue; }
                        File apkFile = new File(ai.sourceDir);
                        if (!apkFile.exists() || !apkFile.canRead()) { result.unreadablePackages++; result.coverage.get("base_apks").unreadable++; result.coverage.get("applications").unreadable++; result.coverage.partial=true; continue; }

                        String appLabel = pm.getApplicationLabel(ai).toString();
                        if (listener != null) {
                            listener.onFileProgress(appLabel, curPkg, totalPkgs);
                        }

                        // Ensure activities, receivers, and permissions are available for the package
                        PackageInfo fullPkgInfo = pkgInfo;
                        try {
                            fullPkgInfo = pm.getPackageInfo(pkgInfo.packageName,
                                    PackageManager.GET_SERVICES | PackageManager.GET_ACTIVITIES |
                                    PackageManager.GET_RECEIVERS | PackageManager.GET_PERMISSIONS |
                                    (android.os.Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES));
                        } catch (Exception ignored) {
                            fullPkgInfo = pkgInfo;
                        }

                        // Cryptographic Trust Profiling (Replaces forgeable package allowlist)
                        AppTrustEvaluator.TrustProfile trustProfile = AppTrustEvaluator.profile(context, fullPkgInfo);
                        boolean isSys = trustProfile.isSystemApp || trustProfile.isPlatformSigned
                            || Utils.isSystemApp(context, fullPkgInfo.packageName)
                            || Utils.isVerifiedGoogleTrustedService(context, fullPkgInfo.packageName);
                        boolean isSelf = context.getPackageName().equals(fullPkgInfo.packageName);
                        boolean isCuratedName = isCuratedThirdPartyApp(fullPkgInfo.packageName);
                        result.coverage.get("applications").attempted++;
                        result.coverage.get("base_apks").attempted++;
                        long ctime = FileHashDbHelper.getFileCtime(apkFile.getAbsolutePath());
                        String identity = ScanContentCache.packageIdentity(fullPkgInfo);
                        ScanContentCache.Content baseContent = contentCache.inspect(apkFile, identity, System.currentTimeMillis());
                        boolean isTrustCached = false; // Never reuse cached verdicts or suppress current inspection.
                        String sha256 = baseContent.hash;
                        if (fullPkgInfo != pkgInfo && fullPkgInfo.lastUpdateTime == pkgInfo.lastUpdateTime
                                && fullPkgInfo.applicationInfo != null && ai.sourceDir.equals(fullPkgInfo.applicationInfo.sourceDir)) {
                            try { result.packageSnapshot.record(fullPkgInfo,sha256); }
                            catch (RuntimeException incomplete) { /* Retain scan coverage even when identity is unavailable. */ }
                        }

                        SecurityBlocklistManager secMgr = SecurityBlocklistManager.getInstance(context);
                        SignedFeedObservations.observe(context,"sha256",sha256);
                        boolean isRuleBlocked = (sha256 != null && secMgr.isHashBlocked(sha256)) || secMgr.isBlocked(pkgInfo.packageName);
                        String ruleReason = null;
                        if (isRuleBlocked) {
                            SecurityRulesDb.SecurityRule rule = sha256 != null ? secMgr.findBlockRule(sha256) : null;
                            if (rule == null) rule = secMgr.findBlockRule(pkgInfo.packageName);
                            ruleReason = (rule != null && rule.reason != null) ? rule.reason : "Firewall Block Rule";
                        }

                        // DEX Structural Reference Analysis
                        DexReferenceAnalyzer.DexFacts dexFacts = null;
                        if (!isSys && !isTrustCached) {
                            try {
                                dexFacts = DexReferenceAnalyzer.analyzeApk(apkFile);
                            } catch (Exception ignored) {}
                        }

                        // Holistic Trust & Behaviour Assessment
                        AppTrustEvaluator.Assessment assessment = AppTrustEvaluator.assess(
                                trustProfile, dexFacts, isRuleBlocked, ruleReason
                        );

                        // Refined Spoofing: Only convict as spoofed impersonation if it claims a curated consumer identity,
                        // was sideloaded, AND carries abnormal signals (debug certificate, rule block, or high behavioral capability score).
                        boolean isSpoofedImpersonation = isCuratedName && trustProfile.isSideloaded
                                && (trustProfile.selfSignedDebugCert || isRuleBlocked || assessment.behaviouralScore >= 40);

                        if (isSpoofedImpersonation) {
                            assessment.verdict = AppTrustEvaluator.VERDICT_MALICIOUS;
                            assessment.userExplanation = "Sideloaded APK claiming official consumer package identity (" + pkgInfo.packageName + ") with abnormal signature/capabilities";
                            assessment.reasons.add("Untrusted Sideload Package Spoofing Impersonation");
                        } else if (isCuratedName && trustProfile.isSideloaded) {
                            // Sideloaded popular app without suspicious indicators — monitor rather than falsely convict
                            if (AppTrustEvaluator.VERDICT_CLEAN.equals(assessment.verdict)) {
                                assessment.verdict = AppTrustEvaluator.VERDICT_MONITOR;
                                assessment.userExplanation = "Sideloaded installation of " + appLabel + " (unvetted source, monitored).";
                            }
                        }

                        if (sha256 != null && !sha256.isEmpty()) {
                            FileHashEntry entry = new FileHashEntry();
                            entry.fileName = apkFile.getName();
                            entry.filePath = apkFile.getAbsolutePath();
                            entry.packageName = pkgInfo.packageName;
                            entry.appName = appLabel;
                            entry.sha256 = sha256;
                            entry.fileSize = apkFile.length();
                            entry.fileLastModified = apkFile.lastModified();
                            entry.ctime = ctime;
                            entry.signatureDbVersion = CURRENT_SIGNATURE_DB_VERSION;
                            entry.modelVersion = CURRENT_MODEL_VERSION;
                            entry.fileClass = FileHashEntry.FILE_CLASS_APK;
                            entry.scanType = FileHashEntry.SCAN_TYPE_APP;
                            entry.scanPriority = isSys ? FileHashEntry.PRIORITY_LOW : FileHashEntry.PRIORITY_NORMAL;
                            entry.scanStatus = FileHashEntry.SCAN_STATUS_DONE;
                            entry.isSystemApp = isSys;
                            entry.scanTier = mode.name();
                            entry.confidenceScore = assessment.confidence;

                            BuiltInThreatSignatureCatalog.SignatureRule builtInRule = BuiltInThreatSignatureCatalog.lookup(sha256);
                            boolean isBloomHit = !isSys && !isSelf && OfflineMalwareBloomFilter.getInstance(context).mightContain(sha256);
                            if (!isSys && !isSelf && builtInRule != null) {
                                entry.threatStatus = FileHashEntry.THREAT_MALICIOUS;
                                String reason = builtInRule.family + " — " + builtInRule.reason;
                                entry.threatDetails = "[Threat Intelligence] " + reason;
                                result.threatsDetected++;
                                result.threatItemsCount++;
                                SecurityRulesDb sigDb = SecurityRulesDb.getInstance(context);
                                if (sigDb.findBlockRule(sha256) == null) {
                                    sigDb.blockHash(sha256, reason, SecurityRulesDb.SOURCE_TI);
                                }
                            } else if (isSelf) {
                                entry.threatStatus = FileHashEntry.THREAT_CLEAN;
                                entry.threatDetails = "Authorized KotSafe Sentinel Application";
                            } else if (isBloomHit && !AppTrustEvaluator.VERDICT_MALICIOUS.equals(assessment.verdict)) {
                                // An advisory Bloom hit must never override stronger malicious evidence.
                                // Probabilistic pre-filter candidate: flag as SUSPICIOUS for triage/secondary verification.
                                // Do not write a permanent SQLite block rule without verified signature or cloud confirmation.
                                entry.threatStatus = FileHashEntry.THREAT_SUSPICIOUS;
                                entry.threatDetails = "[Threat Intelligence] Suspicious Hash Pre-Filter (Probabilistic Match — Cloud Verification Recommended)";
                                result.threatItemsCount++;
                            } else if (AppTrustEvaluator.VERDICT_MALICIOUS.equals(assessment.verdict)) {
                                entry.threatStatus = FileHashEntry.THREAT_MALICIOUS;
                                entry.threatDetails = assessment.userExplanation;
                                result.threatItemsCount++;

                                boolean isHashMatch = secMgr.isHashBlocked(sha256);
                                String targetVal = isHashMatch ? (appLabel + " [SHA-256: " + (sha256.length() > 16 ? sha256.substring(0, 16) + "…" : sha256) + "]") : pkgInfo.packageName;
                                String targetType = isHashMatch ? "HASH" : "APP";
                                try {
                                    SmartScreenManager.getInstance(context).showFirewallBlockPage(
                                            targetVal,
                                            targetType,
                                            ruleReason != null ? ruleReason : "Malware Threat Signature",
                                            appLabel,
                                            pkgInfo.packageName
                                    );
                                } catch (Exception ignored) {}
                            } else if (AppTrustEvaluator.VERDICT_SUSPICIOUS.equals(assessment.verdict)) {
                                entry.threatStatus = FileHashEntry.THREAT_SUSPICIOUS;
                                entry.threatDetails = assessment.userExplanation;
                                result.threatItemsCount++;
                            } else {
                                entry.threatStatus = FileHashEntry.THREAT_CLEAN;
                            }

                            // On-Device ML & DEX bytecode structural analysis
                            boolean shouldRunMl = !isSys && !isSelf && (mode == ScanModeConfig.ScanMode.DEEP || trustProfile.isSideloaded || !AppTrustEvaluator.VERDICT_CLEAN.equals(assessment.verdict));
                            if (shouldRunMl) {
                                result.behavioralChecksCount++;
                                DexStructuralParser.DexAnalysisResult dexRes = DexStructuralParser.analyzeApk(apkFile);
                                dexRes.featureVector.contentHash = sha256;
                                dexRes.featureVector.populateFromPackageInfo(pkgInfo, trustProfile.isSideloaded);
                                hashDb.upsertFeatureVector(dexRes.featureVector);

                                // Phase 1: On-Device ML Malware Classifier & Phase 2: Threat Explainer
                                MlMalwareClassifier.ClassificationResult mlRes =
                                        MlMalwareClassifier.getInstance().classify(dexRes.featureVector);
                                if (mlRes.isMalicious || mlRes.isSuspicious) {
                                    result.behavioralAnomaliesCount++;
                                    // Static capabilities alone do not confirm malware.
                                    if (!entry.threatStatus.equals(FileHashEntry.THREAT_MALICIOUS)) {
                                        entry.threatStatus = mlRes.isMalicious ? FileHashEntry.THREAT_MALICIOUS : FileHashEntry.THREAT_SUSPICIOUS;
                                        entry.threatDetails = "[On-Device ML " + mlRes.threatScore + "/100 " + mlRes.threatCategory + "] "
                                                + String.join(" | ", mlRes.contributingFeatures);
                                        if (mlRes.isMalicious) {
                                            result.threatsDetected++;
                                            result.threatItemsCount++;
                                        }
                                    }
                                    hashDb.enqueueVtLookup(sha256, apkFile.getAbsolutePath());

                                    // Build Phase 2 Threat Explanation Report & MITRE ATT&CK Matrix
                                    ThreatContextBuilder.ThreatExplanationReport expReport =
                                            ThreatContextBuilder.buildReport(appLabel, pkgInfo.packageName, mlRes, dexRes.detectedFeatures);
                                    assessment.reasons.add("AI Detection: " + expReport.headline + " (" + expReport.riskScore + "/100 heuristic risk)");

                                    AntivirusEvidenceItem aiItem = new AntivirusEvidenceItem();
                                    aiItem.type = AntivirusEvidenceItem.TYPE_APP_HASH;
                                    aiItem.iocValue = sha256 != null ? sha256 : pkgInfo.packageName;
                                    aiItem.sha256 = sha256 != null ? sha256 : "";
                                    aiItem.filePath = apkFile.getAbsolutePath();
                                    aiItem.fileSizeFormatted = Utils.formatBytes(apkFile.length());
                                    aiItem.title = "Suspicious app capabilities";
                                    aiItem.subtitle = appLabel + " (" + pkgInfo.packageName + ")";
                                    aiItem.packageName = pkgInfo.packageName;
                                    aiItem.isSystemApp = false;
                                    aiItem.threatCategory = mlRes.threatCategory;
                                    aiItem.malwareFamily = ""; // No family signature was established.
                                    aiItem.verdict = AppTrustEvaluator.VERDICT_SUSPICIOUS;
                                    aiItem.confidence = "MEDIUM";
                                    aiItem.mlRiskScore = mlRes.threatScore;
                                    aiItem.aiExplanation = expReport.plainEnglishRisk;
                                    aiItem.aiActionPlan = expReport.actionPlan;
                                    aiItem.aiConversationalPrompt = expReport.conversationalPrompt;
                                    aiItem.mitreTechniques.addAll(expReport.mitreTechniqueLabels);
                                    aiItem.forensicReasons.addAll(mlRes.contributingFeatures);
                                    aiItem.severity = AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                                    aiItem.details = expReport.plainEnglishRisk + "\n\nRecommended Action:\n" + expReport.actionPlan;
                                    result.suspiciousDetected++;
                                    items.add(aiItem);
                                } else if (dexRes.heuristicConfidenceScore >= 50 && !entry.threatStatus.equals(FileHashEntry.THREAT_MALICIOUS)) {
                                    result.behavioralAnomaliesCount++;
                                    entry.threatStatus = FileHashEntry.THREAT_SUSPICIOUS;
                                    entry.threatDetails = "[Structural DEX Analysis] " + String.join(" | ", dexRes.detectedFeatures);
                                    hashDb.enqueueVtLookup(sha256, apkFile.getAbsolutePath());
                                }

                                try {
                                    IOCExtractor.ExtractedIocs iocs = IOCExtractor.extractFromApk(apkFile);
                                    if (iocs.hasHighRiskIndicators()) {
                                        for (String dom : iocs.suspiciousDomains) assessment.reasons.add("Embedded C2 Domain: " + dom);
                                        for (String str : iocs.suspiciousStringMatches) assessment.reasons.add("Dangerous API Reference: " + str);
                                    }
                                } catch (Exception ignored) {}
                            }

                            pendingEntries.add(entry);currentAppHashes.add(entry);
                            if (pendingEntries.size() >= BATCH_SIZE) {
                                hashDb.upsertBatch(pendingEntries);
                                pendingEntries.clear();
                            }
                        }

                        // If behavioral assessment flagged a suspicious/malicious finding, record an evidence item
                        if (!isSys && !isSelf && AppTrustEvaluator.isUserFacingThreat(assessment.verdict)) {
                            AntivirusEvidenceItem evalItem = new AntivirusEvidenceItem();
                            evalItem.type = AntivirusEvidenceItem.TYPE_APP_HASH;
                            evalItem.iocValue = sha256 != null ? sha256 : pkgInfo.packageName;
                            evalItem.sha256 = sha256 != null ? sha256 : "";
                            evalItem.filePath = apkFile.getAbsolutePath();
                            evalItem.fileSizeFormatted = Utils.formatBytes(apkFile.length());
                            evalItem.title = "App Trust Assessment: " + assessment.verdict;
                            evalItem.subtitle = appLabel + " (" + pkgInfo.packageName + ")";
                            evalItem.packageName = pkgInfo.packageName;
                            evalItem.isSystemApp = false;
                            evalItem.verdict = assessment.verdict;
                            evalItem.confidence = assessment.confidence >= 70 ? "HIGH" : (assessment.confidence >= 40 ? "MEDIUM" : "LOW");
                            evalItem.forensicReasons.addAll(assessment.reasons);
                            evalItem.severity = AppTrustEvaluator.VERDICT_MALICIOUS.equals(assessment.verdict)
                                    ? AntivirusEvidenceItem.SEVERITY_MALICIOUS : AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                            evalItem.details = "Path: " + apkFile.getAbsolutePath() + "\nSHA-256: " + (sha256 != null ? sha256 : "N/A") + "\nAssessment: " + assessment.userExplanation + " [" + String.join(", ", assessment.reasons) + "]";
                            if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(evalItem.severity)) {
                                result.threatsDetected++;
                            } else {
                                result.suspiciousDetected++;
                            }
                            items.add(evalItem);
                        }

                        // Pillar 2: On-Device Machine Learning Bytecode Classifier Inference
                        // Using 4-layer false positive prevention (PlayCertificateVerifier):
                        //   Layer 1 — Install Source Trust (Play Store, Samsung, Amazon, F-Droid)
                        //   Layer 2 — Play App Signing detection (Google holds the signing key)
                        //   Layer 3 — Publisher reputation cache (signer SHA-256 history)
                        //   Layer 4 — Legitimate framework detection (React Native, Flutter, Unity)
                        if (!isSys && !isSelf) {
                            try {
                                boolean hasLauncher = trustProfile.hasLauncherIcon;

                                // Run the 4-layer verifier before ML inference
                                PlayCertificateVerifier.VerificationResult certVerResult =
                                        PlayCertificateVerifier.verify(context, fullPkgInfo);

                                // Pass trust context to ML classifier (applies negative bias damping)
                                OnDeviceMlClassifier.MlInferenceResult mlRes =
                                        OnDeviceMlClassifier.classify(apkFile, fullPkgInfo,
                                                trustProfile.isSideloaded, hasLauncher, certVerResult);

                                // Build isVettedOrGoogle from both old profile AND new cert verifier
                                boolean isVettedOrGoogle = trustProfile.isVettedInstall
                                        || trustProfile.isPlatformSigned
                                        || (isCuratedName && trustProfile.isVettedInstall && !trustProfile.isSideloaded)
                                        || Utils.isVerifiedGoogleTrustedService(context, fullPkgInfo.packageName)
                                        || certVerResult.isVettedInstall
                                        || certVerResult.isPlayAppSigning;

                                // If ML was fully suppressed by trust anchor, create a clean info item
                                if (mlRes.isTrustSuppressed) {
                                    result.thirdPartyFalsePositivesPrevented++;
                                    AntivirusEvidenceItem mlItem = new AntivirusEvidenceItem();
                                    mlItem.type = AntivirusEvidenceItem.TYPE_APP_HASH;
                                    mlItem.iocValue = sha256 != null ? sha256 : fullPkgInfo.packageName;
                                    mlItem.sha256 = sha256 != null ? sha256 : "";
                                    mlItem.filePath = apkFile.getAbsolutePath();
                                    mlItem.fileSizeFormatted = Utils.formatBytes(apkFile.length());
                                    mlItem.title = "ML Trust Verified: " + appLabel;
                                    mlItem.subtitle = certVerResult.isPlayAppSigning
                                            ? "Play App Signing (Google holds signing key)"
                                            : "Installed from vetted store: " + friendlyStore(certVerResult.installerPackage);
                                    mlItem.packageName = fullPkgInfo.packageName;
                                    mlItem.isSystemApp = isSys;
                                    mlItem.isWhitelisted = true;
                                    mlItem.severity = AntivirusEvidenceItem.SEVERITY_LOW;
                                    String frameworkNote = certVerResult.framework != PlayCertificateVerifier.AppFramework.NATIVE
                                            ? " | Framework: " + certVerResult.framework.name() : "";
                                    mlItem.details = "[ML Trust Anchor] " + mlRes.suppressionReason + frameworkNote
                                            + "\nPublisher cert: " + certVerResult.signerSubject
                                            + " (valid " + certVerResult.certValidityDays + " days)"
                                            + "\nInstaller: " + friendlyStore(certVerResult.installerPackage);
                                    mlItem.canBlockInFirewall = false;
                                    result.lowRiskCount++;
                                    items.add(mlItem);
                                    Log.i(TAG, "ML trust-suppressed: " + fullPkgInfo.packageName
                                            + " [" + mlRes.suppressionReason + "]");

                                } else if (mlRes.isMalicious() || (mlRes.isSuspicious()
                                        && trustProfile.isSideloaded && !isCuratedName)) {

                                    if (isVettedOrGoogle) {
                                        // Secondary catch: vetted app still scored high after damping
                                        // (e.g. very short cert, no framework detected).
                                        // Downgrade to LOW and explain clearly.
                                        result.thirdPartyFalsePositivesPrevented++;
                                        AntivirusEvidenceItem mlItem = new AntivirusEvidenceItem();
                                        mlItem.type = AntivirusEvidenceItem.TYPE_APP_HASH;
                                        mlItem.iocValue = sha256 != null ? sha256 : fullPkgInfo.packageName;
                                        mlItem.sha256 = sha256 != null ? sha256 : "";
                                        mlItem.filePath = apkFile.getAbsolutePath();
                                        mlItem.fileSizeFormatted = Utils.formatBytes(apkFile.length());
                                        mlItem.title = "App Trust Verification: Verified Clean";
                                        mlItem.subtitle = appLabel + " | Play Score: " + certVerResult.publisherTrustScore() + "/100";
                                        mlItem.packageName = fullPkgInfo.packageName;
                                        mlItem.isSystemApp = isSys;
                                        mlItem.isWhitelisted = true;
                                        mlItem.severity = AntivirusEvidenceItem.SEVERITY_LOW;
                                        mlItem.details = "[Vetted Store Protection] " + appLabel
                                                + " verified clean via store installation anchor ("
                                                + friendlyStore(certVerResult.installerPackage != null
                                                    ? certVerResult.installerPackage
                                                    : trustProfile.installerPackage)
                                                + "). ML anomaly suppressed — ProGuard/R8 minification"
                                                + (certVerResult.framework != PlayCertificateVerifier.AppFramework.NATIVE
                                                    ? " / " + certVerResult.framework.name() + " framework" : "")
                                                + " produces high-entropy bytecode in legitimate apps.";
                                        mlItem.canBlockInFirewall = false;
                                        result.lowRiskCount++;
                                        items.add(mlItem);
                                        Log.i(TAG, "Suppressed ML false positive on vetted app: " + fullPkgInfo.packageName);

                                    } else {
                                        // High static risk warrants review, not a confirmed malware verdict.
                                        AntivirusEvidenceItem mlItem = new AntivirusEvidenceItem();
                                        mlItem.type = AntivirusEvidenceItem.TYPE_YARA_MATCH;
                                        mlItem.iocValue = sha256 != null ? sha256 : fullPkgInfo.packageName;
                                        mlItem.sha256 = sha256 != null ? sha256 : "";
                                        mlItem.filePath = apkFile.getAbsolutePath();
                                        mlItem.fileSizeFormatted = Utils.formatBytes(apkFile.length());
                                        mlItem.title = "Suspicious bytecode characteristics";
                                        mlItem.subtitle = appLabel + " (Risk: " + (int)(mlRes.malwareProbability * 100) + "/100 | No Trust Anchor)";
                                        mlItem.packageName = fullPkgInfo.packageName;
                                        mlItem.isSystemApp = false;
                                        mlItem.verdict = AppTrustEvaluator.VERDICT_SUSPICIOUS;
                                        mlItem.confidence = "MEDIUM";
                                        mlItem.forensicReasons.addAll(mlRes.dominantRiskFactors);
                                        mlItem.severity = AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                                        mlItem.details = "Neural ML classification flagged high-risk structural features:\n• "
                                                + String.join("\n• ", mlRes.dominantRiskFactors)
                                                + "\n\nNo trusted install source or Play App Signing detected."
                                                + "\nInstaller: " + (certVerResult.installerPackage != null ? certVerResult.installerPackage : "unknown / sideloaded")
                                                + "\nPublisher cert days: " + certVerResult.certValidityDays;
                                        result.suspiciousDetected++;
                                        items.add(mlItem);
                                    }
                                }
                            } catch (Exception ignored) {}
                        }

                        // YARA Inspection for candidate binaries (skip trust cached, system components, or self engine)
                        List<YaraRuleEngine.YaraMatch> yaraHits = (isTrustCached || isSys || isSelf)
                                ? java.util.Collections.emptyList()
                                : yaraEngine.scanApk(apkFile, pkgInfo.packageName);
                        if (!yaraHits.isEmpty()) {
                            result.yaraRulesMatched += yaraHits.size();
                            for (YaraRuleEngine.YaraMatch match : yaraHits) {
                                AntivirusEvidenceItem yaraItem = new AntivirusEvidenceItem();
                                yaraItem.type = AntivirusEvidenceItem.TYPE_YARA_MATCH;
                                yaraItem.iocValue = sha256 != null ? sha256 : pkgInfo.packageName;
                                yaraItem.sha256 = sha256 != null ? sha256 : "";
                                yaraItem.filePath = apkFile.getAbsolutePath();
                                yaraItem.fileSizeFormatted = Utils.formatBytes(apkFile.length());
                                yaraItem.malwareFamily = match.ruleName;
                                yaraItem.title = "YARA: " + match.ruleName;
                                yaraItem.subtitle = appLabel + " (" + pkgInfo.packageName + ")";
                                yaraItem.packageName = pkgInfo.packageName;
                                yaraItem.isSystemApp = isSys;

                                if (isSys) {
                                    yaraItem.severity = AntivirusEvidenceItem.SEVERITY_LOW;
                                    yaraItem.details = "[Monitored Pattern] " + match.description + " — System OS Service (AI Baseline)";
                                    yaraItem.canBlockInFirewall = false;
                                    yaraItem.isWhitelisted = true;
                                    yaraItem.systemReason = "Android OS System Service — Monitored for future AI log/activity baseline analysis.";
                                    result.systemAppsProtected++;
                                    result.systemAppsLowRiskCount++;
                                    result.lowRiskCount++;
                                } else {
                                    yaraItem.severity = match.severity;
                                    yaraItem.details = "Path: " + apkFile.getAbsolutePath() + "\nSHA-256: " + (sha256 != null ? sha256 : "N/A") + "\nRule: " + match.ruleName + " — " + match.description + "\nMatched: " + String.join(", ", match.matchedStrings);
                                    if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(match.severity)) {
                                        result.threatsDetected++;
                                    } else {
                                        result.suspiciousDetected++;
                                    }
                                }
                                items.add(yaraItem);
                            }
                        }

                        // ── Cloud / Dynamic Detection Rules (SIEM / Microsoft Sentinel) ──
                        if (Prefs.isDetectionRulesEnabled(context) && !isSys && !isSelf) {
                            List<String> perms = (pkgInfo.requestedPermissions != null)
                                    ? Arrays.asList(pkgInfo.requestedPermissions) : Collections.emptyList();
                            boolean isSideloaded = (trustProfile != null && trustProfile.isSideloaded);
                            List<DetectionRule> matchedRules = DetectionRulesManager.getInstance(context)
                                    .evaluateApp(pkgInfo, isSideloaded, perms, sha256);
                            for (DetectionRule dRule : matchedRules) {
                                AntivirusEvidenceItem rItem = new AntivirusEvidenceItem();
                                rItem.type = AntivirusEvidenceItem.TYPE_YARA_MATCH;
                                rItem.iocValue = sha256 != null ? sha256 : pkgInfo.packageName;
                                rItem.sha256 = sha256 != null ? sha256 : "";
                                rItem.filePath = apkFile.getAbsolutePath();
                                rItem.fileSizeFormatted = Utils.formatBytes(apkFile.length());
                                rItem.malwareFamily = dRule.name;
                                rItem.title = "Cloud Rule: " + dRule.name;
                                rItem.subtitle = appLabel + " (" + pkgInfo.packageName + ")";
                                rItem.packageName = pkgInfo.packageName;
                                rItem.isSystemApp = false;
                                rItem.severity = DetectionRule.SEVERITY_CRITICAL.equalsIgnoreCase(dRule.severity)
                                        ? AntivirusEvidenceItem.SEVERITY_MALICIOUS : AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                                rItem.verdict = rItem.severity;
                                String rDetails = "[Trigger: " + dRule.triggerSchedule + " | ID: " + dRule.id + "]\n"
                                        + dRule.description;
                                if (dRule.lastMatchedIoc != null && !dRule.lastMatchedIoc.isEmpty()) {
                                    rDetails += "\nMatched Threat IOC: " + dRule.lastMatchedIoc;
                                    rItem.forensicReasons.add(dRule.lastMatchedIoc);
                                }
                                rDetails += "\nRemediation: " + dRule.remediation;
                                rItem.details = rDetails;
                                if (dRule.mitreTechniques != null) {
                                    rItem.forensicReasons.addAll(dRule.mitreTechniques);
                                }
                                if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(rItem.severity)) {
                                    result.threatsDetected++;
                                } else {
                                    result.suspiciousDetected++;
                                }
                                items.add(rItem);
                            }
                        }

                        // ── Multi-Split APK & Dynamic Feature Module Analysis ──
                        contentCache.inspected(apkFile, baseContent, System.currentTimeMillis());
                        result.totalPackagesScanned++;
                        if(isSys)result.systemPackagesScanned++;else result.userPackagesScanned++;
                        result.coverage.get("applications").checked++;result.coverage.get("applications").fresh++;
                        result.coverage.get("base_apks").checked++;result.coverage.get("base_apks").fresh++;
                        if(baseContent.reused)result.coverage.get("base_apks").validatedCached++;
                        if (scope.splits && ai.splitSourceDirs != null && ai.splitSourceDirs.length > 0) {
                            for (String splitPath : ai.splitSourceDirs) {
                                ScanExecution.boundary();
                                if (splitPath == null) continue;
                                result.coverage.get("split_apks").enumerated++;
                                File splitFile = new File(splitPath);
                                if (!splitFile.exists() || !splitFile.canRead()) { result.unreadableSplits++;result.coverage.get("split_apks").unreadable++;result.coverage.partial=true; continue; }
                                result.coverage.get("split_apks").attempted++;
                                if (listener != null) listener.onFileProgress(appLabel + " [split]", curPkg, totalPkgs);
                                long splitCtime = FileHashDbHelper.getFileCtime(splitPath);
                                ScanContentCache.Content splitContent = contentCache.inspect(splitFile, identity, System.currentTimeMillis());
                                boolean isSplitTrustCached = false;
                                String splitSha256 = splitContent.hash;
                                if (splitSha256 != null && !splitSha256.isEmpty()) {
                                    FileHashEntry splitEntry = new FileHashEntry();
                                    splitEntry.fileName = splitFile.getName();
                                    splitEntry.filePath = splitFile.getAbsolutePath();
                                    splitEntry.packageName = pkgInfo.packageName;
                                    splitEntry.appName = appLabel + " (Split: " + splitFile.getName() + ")";
                                    splitEntry.sha256 = splitSha256;
                                    splitEntry.fileSize = splitFile.length();
                                    splitEntry.fileLastModified = splitFile.lastModified();
                                    splitEntry.ctime = splitCtime;
                                    splitEntry.signatureDbVersion = CURRENT_SIGNATURE_DB_VERSION;
                                    splitEntry.modelVersion = CURRENT_MODEL_VERSION;
                                    splitEntry.fileClass = FileHashEntry.FILE_CLASS_APK;
                                    splitEntry.scanType = FileHashEntry.SCAN_TYPE_APP;
                                    splitEntry.scanPriority = isSys ? FileHashEntry.PRIORITY_LOW : FileHashEntry.PRIORITY_NORMAL;
                                    splitEntry.scanStatus = FileHashEntry.SCAN_STATUS_DONE;
                                    splitEntry.isSystemApp = isSys;
                                    splitEntry.threatStatus = FileHashEntry.THREAT_CLEAN;
                                    splitEntry.scanTier = mode.name();

                                    if (secMgr.isHashBlocked(splitSha256) || secMgr.isBlocked(pkgInfo.packageName)) {
                                        splitEntry.threatStatus = FileHashEntry.THREAT_MALICIOUS;
                                        SecurityRulesDb.SecurityRule splitRule = secMgr.findBlockRule(splitSha256);
                                        if (splitRule == null) splitRule = secMgr.findBlockRule(pkgInfo.packageName);
                                        String splitRuleReason = (splitRule != null && splitRule.reason != null) ? splitRule.reason : "Firewall Block Rule";
                                        splitEntry.threatDetails = "Blocked Policy (Split APK): " + splitRuleReason;
                                        result.threatItemsCount++;
                                    }

                                    // DEEP SCAN: Structural DEX bytecode disassembler for split APKs
                                    if (mode == ScanModeConfig.ScanMode.DEEP && !isSys) {
                                        result.behavioralChecksCount++;
                                        DexStructuralParser.DexAnalysisResult dexRes = DexStructuralParser.analyzeApk(splitFile);
                                        if (dexRes != null) {
                                            dexRes.featureVector.contentHash = splitSha256;
                                            hashDb.upsertFeatureVector(dexRes.featureVector);
                                            splitEntry.confidenceScore = dexRes.heuristicConfidenceScore;

                                            if (dexRes.heuristicConfidenceScore >= 50) {
                                                result.behavioralAnomaliesCount++;
                                                splitEntry.threatStatus = FileHashEntry.THREAT_SUSPICIOUS;
                                                splitEntry.threatDetails = "[Structural Split DEX Analysis] " + String.join(" | ", dexRes.detectedFeatures);
                                                hashDb.enqueueVtLookup(splitSha256, splitFile.getAbsolutePath());
                                            }
                                        }
                                    }

                                    pendingEntries.add(splitEntry);currentAppHashes.add(splitEntry);
                                    if (pendingEntries.size() >= BATCH_SIZE) {
                                        hashDb.upsertBatch(pendingEntries);
                                        pendingEntries.clear();
                                    }
                                }

                                List<YaraRuleEngine.YaraMatch> splitYaraHits = (isSplitTrustCached || isSys || isSelf)
                                        ? java.util.Collections.emptyList()
                                        : yaraEngine.scanApk(splitFile, pkgInfo.packageName);
                                if (!splitYaraHits.isEmpty()) {
                                    result.yaraRulesMatched += splitYaraHits.size();
                                    for (YaraRuleEngine.YaraMatch match : splitYaraHits) {
                                        AntivirusEvidenceItem yaraItem = new AntivirusEvidenceItem();
                                        yaraItem.type = AntivirusEvidenceItem.TYPE_YARA_MATCH;
                                        yaraItem.iocValue = splitSha256 != null ? splitSha256 : pkgInfo.packageName;
                                        yaraItem.sha256 = splitSha256 != null ? splitSha256 : "";
                                        yaraItem.filePath = splitFile.getAbsolutePath();
                                        yaraItem.fileSizeFormatted = Utils.formatBytes(splitFile.length());
                                        yaraItem.malwareFamily = match.ruleName;
                                        yaraItem.title = "YARA: " + match.ruleName + " (Split)";
                                        yaraItem.subtitle = appLabel + " (" + splitFile.getName() + ")";
                                        yaraItem.packageName = pkgInfo.packageName;
                                        yaraItem.isSystemApp = isSys;

                                        if (isSys) {
                                            yaraItem.severity = AntivirusEvidenceItem.SEVERITY_LOW;
                                            yaraItem.details = "[Monitored Pattern] " + match.description + " — System OS Service Split";
                                            yaraItem.canBlockInFirewall = false;
                                            yaraItem.isWhitelisted = true;
                                            yaraItem.systemReason = "Android OS System Service — Monitored baseline.";
                                            result.systemAppsProtected++;
                                            result.lowRiskCount++;
                                        } else {
                                            yaraItem.severity = match.severity;
                                            yaraItem.details = "Path: " + splitFile.getAbsolutePath() + "\nSHA-256: " + (splitSha256 != null ? splitSha256 : "N/A") + "\nRule: " + match.ruleName + " — " + match.description + " in split (" + splitFile.getName() + ")";
                                            if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(match.severity)) {
                                                result.threatsDetected++;
                                            } else {
                                                result.suspiciousDetected++;
                                            }
                                        }
                                        items.add(yaraItem);
                                    }
                                }
                                contentCache.inspected(splitFile, splitContent, System.currentTimeMillis());
                                result.totalSplitsScanned++;result.coverage.get("split_apks").checked++;result.coverage.get("split_apks").fresh++;
                                if(splitContent.reused)result.coverage.get("split_apks").validatedCached++;
                            }
                        }
                        } catch (Exception inspectionFailure) {
                            result.coverage.get("applications").failed++;result.coverage.partial=true;
                        }
                    }
                    if (!pendingEntries.isEmpty()) {
                        hashDb.upsertBatch(pendingEntries);
                        pendingEntries.clear();
                    }
            }

            // Populate all app & service hashes from database
            List<FileHashEntry> hashes = currentAppHashes;
            for (FileHashEntry h : hashes) {
                AntivirusEvidenceItem hashItem = new AntivirusEvidenceItem();
                hashItem.type = h.isServiceApp ? AntivirusEvidenceItem.TYPE_SERVICE_HASH : AntivirusEvidenceItem.TYPE_APP_HASH;
                hashItem.iocValue = h.sha256;
                hashItem.sha256 = h.sha256;
                hashItem.filePath = h.filePath != null ? h.filePath : "";
                hashItem.fileSizeFormatted = Utils.formatBytes(h.fileSize);
                hashItem.title = h.appName + (h.isServiceApp ? " (Service)" : "");
                hashItem.subtitle = h.packageName;
                hashItem.packageName = h.packageName;

                boolean isSelf = context.getPackageName().equals(h.packageName);
                boolean isSys = h.isSystemApp || Utils.isSystemApp(context, h.packageName)
                        || FileHashDbHelper.getInstance(context).isSystemAppHash(h.sha256);
                hashItem.isSystemApp = isSys;
                if (isSelf || isSys) hashItem.canBlockInFirewall = false;
                if (FileHashEntry.THREAT_MALICIOUS.equals(h.threatStatus)) {
                    hashItem.severity = AntivirusEvidenceItem.SEVERITY_MALICIOUS;
                    hashItem.details = "Path: " + (h.filePath != null ? h.filePath : "N/A") + "\nSHA-256: " + h.sha256 + "\nSize: " + Utils.formatBytes(h.fileSize) + "\nThreat signature: " + h.threatDetails;
                    result.threatsDetected++;
                } else if (FileHashEntry.THREAT_SUSPICIOUS.equals(h.threatStatus)) {
                    hashItem.severity = AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                    hashItem.details = "Path: " + (h.filePath != null ? h.filePath : "N/A") + "\nSHA-256: " + h.sha256 + "\nSize: " + Utils.formatBytes(h.fileSize) + "\nDetails: " + h.threatDetails;
                    result.suspiciousDetected++;
                } else {
                    hashItem.severity = AntivirusEvidenceItem.SEVERITY_CLEAN;
                    if (!FileHashEntry.THREAT_CLEAN.equals(h.threatStatus)) {
                        hashItem.severity = AntivirusEvidenceItem.SEVERITY_LOW;
                        hashItem.details = "No verified file verdict";
                    } else hashItem.details = "No file detection recorded";
                }
                items.add(hashItem);
            }
            result.totalHashesScanned = hashes.size();
        } catch (Exception e) {
            result.coverage.partial=true;
            Log.e(TAG, "Error scanning file hashes / YARA: " + e.getMessage());
        }

        // Phase 4: Correlate Evidence with Threat Intelligence & Local Analysis Fallback
        if (listener != null) listener.onPhaseChanged("Correlating Threat Intelligence & Local Heuristics...", 78);
        ThreatIntelApiClient client = ThreatIntelApiClient.getInstance(context);
        ThreatIntelRouter router = ThreatIntelRouter.getInstance(context);
        result.missingApiKeys = !client.hasAnyApiKey();
        boolean canQueryThreatIntel = router.hasAnyProvider() && client.isAutoThreatQueryEnabled();

        if (canQueryThreatIntel) {
            // Multi-Provider Hybrid Threat Intelligence (MalwareBazaar, ThreatFox, URLhaus + OTX/VirusTotal)
            int queriesCount = 0;
            int maxQueries = (mode == ScanModeConfig.ScanMode.DEEP) ? 35 : 15;
            for (AntivirusEvidenceItem item : items) {
                if (queriesCount >= maxQueries) break;
                ThreatIntelProvider.ThreatReport report = null;
                if (AntivirusEvidenceItem.TYPE_IP.equals(item.type)) {
                    report = router.queryIp(item.iocValue);
                } else if (AntivirusEvidenceItem.TYPE_URL.equals(item.type)) {
                    report = router.queryDomain(item.iocValue);
                } else if (AntivirusEvidenceItem.TYPE_APP_HASH.equals(item.type)
                        || AntivirusEvidenceItem.TYPE_SERVICE_HASH.equals(item.type)) {
                    report = router.queryHash(item.iocValue);
                }
                if (report != null) {
                    queriesCount++;
                    if (!report.hasVerdict()) {
                        item.details = (item.details == null || item.details.isEmpty() ? "" : item.details + "\n") + "No cloud verdict";
                        continue;
                    }
                    if (report.isMalicious || report.isSuspicious) {
                        String note = "[" + report.provider + "] " + (report.exactSampleMatch
                                ? "Exact malware SHA-256 match" : "Indicator requires review");
                        item.details = (item.details == null ? "" : item.details + "\n") + note;
                        if (report.exactSampleMatch && report.isMalicious)
                            item.severity = AntivirusEvidenceItem.SEVERITY_MALICIOUS;
                        else if (!AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(item.severity))
                            item.severity = AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                    }
                    // A negative lookup never erases independent local evidence.
                }
            }
        }

        // Only correlate package history locally. Disabled cloud lookups stay disabled.
        RiskCorrelationEngine correlationEngine = new RiskCorrelationEngine(context);
        Set<String> evaluatedPkgs = new HashSet<>();
        for (AntivirusEvidenceItem item : items) {
            String pkg = item.packageName;
            if (pkg == null || pkg.isEmpty() || !evaluatedPkgs.add(pkg) ||
                    !pkg.matches("[a-zA-Z0-9_]+(?:[.][a-zA-Z0-9_]+)+")) continue;
            result.behavioralChecksCount++;
            try {
                RiskCorrelationEngine.CorrelationResult corr = correlationEngine.correlateApp(pkg);
                if ("SUSPICIOUS".equals(corr.verdict) || "MALICIOUS".equals(corr.verdict)) {
                    result.behavioralAnomaliesCount++;
                    if (!AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(item.severity))
                        item.severity = AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                    item.details = (item.details == null ? "" : item.details) + "\nApp review · " +
                            String.join(" | ", corr.signals);
                }
            } catch (RuntimeException unavailable) {
                item.details = (item.details == null ? "" : item.details) + "\nPackage correlation unavailable";
            }
        }

        // Phase 5: Storage File Scan results (from active traversal and FileHashDbHelper STORAGE entries)
        if (scope.storage) {
            if (listener != null) listener.onPhaseChanged("Analyzing Storage Files & Download Directory...", 85);
            try {
                FileHashDbHelper hashDb = FileHashDbHelper.getInstance(context);
                YaraRuleEngine yaraEngine = YaraRuleEngine.getInstance(context);

                boolean canReadStorage = false;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    canReadStorage = Environment.isExternalStorageManager();
                } else {
                    canReadStorage = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_EXTERNAL_STORAGE)
                            == PackageManager.PERMISSION_GRANTED;
                }

                Log.i(TAG, "Phase 5 canReadStorage=" + canReadStorage + " (SDK=" + Build.VERSION.SDK_INT + ")");
                if (canReadStorage) {
                    result.coverage.get("storage_files").available=true;
                    List<File> targetDirs = new ArrayList<>();
                    File downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
                    if (downloads != null && downloads.exists() && downloads.canRead()) targetDirs.add(downloads);

                    File docs = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS);
                    if (docs != null && docs.exists() && docs.canRead()) targetDirs.add(docs);

                    File sdRoot = Environment.getExternalStorageDirectory();
                    if (sdRoot != null && sdRoot.exists() && sdRoot.canRead()) {
                        File[] roots = sdRoot.listFiles();
                        if (roots != null) {
                            for (File r : roots) {
                                if (r.isDirectory()) {
                                    String name = r.getName();
                                    if (!name.startsWith(".") && !name.equalsIgnoreCase("Android")
                                            && !name.equalsIgnoreCase("data") && !name.equalsIgnoreCase("obb")
                                            && !name.equalsIgnoreCase("Download") && !name.equalsIgnoreCase("Documents")) {
                                        targetDirs.add(r);
                                    }
                                }
                            }
                        }
                    }

                    // Also scan Removable Storage volumes (MicroSD cards, USB OTG drives)
                    try {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            android.os.storage.StorageManager sm = (android.os.storage.StorageManager) context.getSystemService(Context.STORAGE_SERVICE);
                            if (sm != null) {
                                for (android.os.storage.StorageVolume vol : sm.getStorageVolumes()) {
                                    if (vol.isRemovable()) {
                                        File remDir = vol.getDirectory();
                                        if (remDir != null && remDir.exists() && remDir.canRead()) {
                                            targetDirs.add(remDir);
                                        }
                                    }
                                }
                            }
                        }
                    } catch (Exception ignored) {}

                    if (!scope.paths.isEmpty()) {targetDirs.clear();targetDirs.addAll(scope.paths);}
                    int scannedCount = 0;
                    int maxFiles = scope.storageLimit;
                    for (File dir : targetDirs) {
                        if (scannedCount >= maxFiles) break;
                        scannedCount = scanStorageDirectory(context, dir, hashDb, yaraEngine, listener, scannedCount, maxFiles, 0, result, contentCache, inspectedStorage, visitedStorage);
                    }
                    if (scannedCount >= maxFiles) {result.coverage.partial=true;result.coverage.get("storage_files").limitations.put("TRAVERSAL_LIMIT_REACHED");}
                } else { result.coverage.partial=true;result.coverage.get("storage_files").limitations.put("STORAGE_PERMISSION_UNAVAILABLE"); }

                List<FileHashEntry> storageHashes = inspectedStorage;
                for (FileHashEntry h : storageHashes) {
                    if (!FileHashEntry.SCAN_TYPE_STORAGE.equals(h.scanType) && !FileHashEntry.SCAN_TYPE_DOWNLOAD.equals(h.scanType)) {
                        continue;
                    }
                    if (QuarantineVaultManager.getInstance(context).isFileOrHashQuarantined(h.filePath, h.sha256)) {
                        hashDb.deleteFileHash(h.id);
                        continue;
                    }
                    if (h.filePath != null && !h.filePath.startsWith("content:")) {
                        File checkF = new File(h.filePath);
                        if (!checkF.exists()) {
                            hashDb.deleteFileHash(h.id);
                            continue;
                        }
                    }
                    AntivirusEvidenceItem sItem = new AntivirusEvidenceItem();
                    sItem.type = AntivirusEvidenceItem.TYPE_STORAGE_FILE;
                    sItem.iocValue = h.sha256;
                    sItem.sha256 = h.sha256;
                    sItem.filePath = h.filePath != null ? h.filePath : "";
                    sItem.fileSizeFormatted = Utils.formatBytes(h.fileSize);
                    sItem.title = h.fileName;
                    sItem.subtitle = h.filePath != null ? h.filePath : "";
                    sItem.packageName = "";
                    if (FileHashEntry.THREAT_MALICIOUS.equals(h.threatStatus)) {
                        sItem.severity = AntivirusEvidenceItem.SEVERITY_MALICIOUS;
                        sItem.details = "Path: " + h.filePath + "\nSHA-256: " + h.sha256 + "\nSize: " + Utils.formatBytes(h.fileSize) + "\nDetection: " + h.threatDetails;
                        result.threatsDetected++;
                        result.storageThreatsCount++;
                    } else if (FileHashEntry.THREAT_SUSPICIOUS.equals(h.threatStatus)) {
                        sItem.severity = AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
                        sItem.details = "Path: " + h.filePath + "\nSHA-256: " + h.sha256 + "\nSize: " + Utils.formatBytes(h.fileSize) + "\nDetection: " + h.threatDetails;
                        result.suspiciousDetected++;
                        result.storageThreatsCount++;
                    } else {
                        sItem.severity = AntivirusEvidenceItem.SEVERITY_CLEAN;
                        sItem.details = "Path: " + h.filePath + "\nClass: " + h.fileClass + " (" + Utils.formatBytes(h.fileSize) + ")";
                    }
                    items.add(sItem);
                }
                result.totalStorageScanned = (int)result.coverage.get("storage_files").checked;
            } catch (Exception e) {
                result.coverage.partial=true;
                Log.e(TAG, "Error in storage file scan: " + e.getMessage());
            }
        }

        // Phase 5b: System Security Posture & Accessibility Stalkerware Audit
        if (scope.posture) {
            if (listener != null) listener.onPhaseChanged("Auditing System Accessibility & Stalkerware Posture...", 92);
            try {
                List<AccessibilityStalkerwareDetector.StalkerwareThreat> stalkerwareThreats =
                        AccessibilityStalkerwareDetector.scanActiveServices(context);
                for (AccessibilityStalkerwareDetector.StalkerwareThreat threat : stalkerwareThreats) {
                    AntivirusEvidenceItem accItem = new AntivirusEvidenceItem();
                    accItem.type = AntivirusEvidenceItem.TYPE_SERVICE_HASH;
                    accItem.title = "Accessibility Service: " + threat.appLabel;
                    accItem.subtitle = threat.packageName + " (" + threat.serviceName + ")";
                    accItem.packageName = threat.packageName;
                    accItem.isSystemApp = threat.isSystemApp;
                    accItem.filePath = threat.filePath != null ? threat.filePath : "";
                    accItem.severity = threat.severity;
                    if (threat.forensicDetails != null) {
                        accItem.forensicReasons.addAll(threat.forensicDetails);
                    }

                    if (threat.isWhitelisted) {
                        accItem.isWhitelisted = true;
                        accItem.systemReason = threat.isSystemApp ? "System Accessibility Provider (Whitelisted)" : "Authorized Service Provider";
                        accItem.details = threat.recommendation;
                        result.systemAppsProtected++;
                    } else if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(threat.severity)) {
                        accItem.details = "Path: " + (accItem.filePath.isEmpty() ? "N/A" : accItem.filePath)
                                + "\nPackage: " + threat.packageName
                                + "\nService: " + threat.serviceName
                                + "\nRisk Score: " + threat.riskScore + "/100"
                                + "\nDetails: " + android.text.TextUtils.join(" • ", threat.forensicDetails)
                                + "\nRecommendation: " + threat.recommendation;
                        if (threat.isKnownStalkerwareFamily) {
                            accItem.malwareFamily = threat.stalkerwareFamily;
                            accItem.threatCategory = "Stalkerware / Spyware";
                        }
                        result.threatsDetected++;
                        result.behavioralAnomaliesCount++;
                        SecurityNotificationHub.getInstance(context).postThreatAlert(
                                "Stalkerware Detected: " + threat.appLabel,
                                threat.packageName,
                                "Accessibility Stalkerware",
                                "MALICIOUS",
                                "APP",
                                threat.packageName
                        );
                    } else if (AntivirusEvidenceItem.SEVERITY_SUSPICIOUS.equals(threat.severity)) {
                        accItem.details = "Path: " + (accItem.filePath.isEmpty() ? "N/A" : accItem.filePath)
                                + "\nPackage: " + threat.packageName
                                + "\nService: " + threat.serviceName
                                + "\nRisk Score: " + threat.riskScore + "/100"
                                + "\nDetails: " + android.text.TextUtils.join(" • ", threat.forensicDetails)
                                + "\nRecommendation: " + threat.recommendation;
                        result.suspiciousDetected++;
                    } else {
                        accItem.details = "Path: " + (accItem.filePath.isEmpty() ? "N/A" : accItem.filePath)
                                + "\nPackage: " + threat.packageName
                                + "\nService: " + threat.serviceName
                                + "\nNote: Active third-party Accessibility Service. Monitored for baseline security.";
                        result.lowRiskCount++;
                    }
                    items.add(accItem);
                }
            } catch (Exception e) {
                Log.e(TAG, "Error auditing accessibility services: " + e.getMessage());
            }
        }

        // Action restrictions are independent of evidence.
        for (AntivirusEvidenceItem item : items) {
            if (item.isSystemApp || context.getPackageName().equals(item.packageName))
                item.canBlockInFirewall = false;
        }
        int[] counts = outstanding(items);
        result.threatsDetected = counts[0];
        result.suspiciousDetected = counts[1];

        // Suppression counts do not measure accuracy without independently labeled samples.
        result.thirdPartyFalsePositiveRate = Double.NaN;

        // Calculate distribution counts for horizontal segmented distribution bar
        for (AntivirusEvidenceItem item : items) {
            if (AntivirusEvidenceItem.SEVERITY_LOW.equals(item.severity)) {
                result.monitoredItemsCount++;
            } else if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(item.severity)
                    || AntivirusEvidenceItem.SEVERITY_SUSPICIOUS.equals(item.severity)) {
                result.threatItemsCount++;
            } else {
                result.cleanItemsCount++;
            }
        }

        if (listener != null) listener.onPhaseChanged("Finalizing Antivirus Security Report...", 100);

        // Scan score counts each finding key once.
        int score = 100;
        score -= (result.threatsDetected * 30);
        score -= (result.suspiciousDetected * 8);
        if (score < 10) score = 10;
        if (score < 0) score = 0;
        // Sort evidence items: MALICIOUS -> SUSPICIOUS -> LOW -> CLEAN
        items.sort((a, b) -> {
            int pA = getSeverityPriority(a.severity);
            int pB = getSeverityPriority(b.severity);
            return Integer.compare(pA, pB);
        });

        result.coverage.get("ip_indicators").enumerated = result.totalIpsScanned;
        result.coverage.get("ip_indicators").attempted = result.totalIpsScanned;
        result.coverage.get("ip_indicators").checked = result.totalIpsScanned;
        result.coverage.get("ip_indicators").fresh = result.totalIpsScanned;
        result.coverage.get("url_indicators").enumerated = result.totalUrlsScanned;
        result.coverage.get("url_indicators").attempted = result.totalUrlsScanned;
        result.coverage.get("url_indicators").checked = result.totalUrlsScanned;
        result.coverage.get("url_indicators").fresh = result.totalUrlsScanned;
        result.cacheStatistics = contentCache.json().toString();
        result.securityScore = score;
        result.evidenceList = items;

        return result;
    }

    public static String generateAuditReport(Context context, ScanResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("# KotSafe Threat Engine Security Audit Report\n\n");
        sb.append("**Scan Mode:** ").append(result.scanMode != null ? result.scanMode.name() : "FULL").append("\n");
        sb.append("**Security Score:** ").append(AssessmentPolicy.scoreText(AssessmentPolicy.fromResult(result))).append("\n");
        sb.append("**Security Outcome:** ").append(AssessmentPolicy.outcome(AssessmentPolicy.fromResult(result))).append("\n");
        sb.append("**Coverage:** Visible and permitted scope only. ").append(result.coverage.json()).append("\n");
        sb.append("**Threats Detected:** ").append(result.threatsDetected).append("\n");
        sb.append("**Suspicious Items:** ").append(result.suspiciousDetected).append("\n");
        sb.append("**Monitored / Low Risk Items:** ").append(result.monitoredItemsCount).append("\n");
        sb.append("**Protected System Apps:** ").append(result.systemAppsProtected).append("\n");
        sb.append("**Third-Party Findings Suppressed by Allowlist:** ").append(result.thirdPartyFalsePositivesPrevented).append("\n");
        sb.append("**Third-Party False-Positive Threat Rate:** Requires labeled evaluation data.\n");
        sb.append("**Total IPs Scanned:** ").append(result.totalIpsScanned).append("\n");
        sb.append("**Total URLs Scanned:** ").append(result.totalUrlsScanned).append("\n");
        sb.append("**Total App Hashes Scanned:** ").append(result.totalHashesScanned).append("\n");
        sb.append("**Total Storage Files Scanned:** ").append(result.totalStorageScanned).append("\n");
        sb.append("**Total Multi-Split APKs Scanned:** ").append(result.totalSplitsScanned).append("\n");
        sb.append("**YARA Rules Matched:** ").append(result.yaraRulesMatched).append("\n\n");

        sb.append("## Dual-Metric False-Positive & Allowlist Verification\n\n");
        sb.append("| Metric | Target Scope | Observed Rate | Status |\n");
        sb.append("|---|---|---|---|\n");
        sb.append("| **System OS False-Positive Rate** | System / OEM apps | Not measured | NOT EVALUATED |\n");
        sb.append("| **Third-Party False-Positive Rate** | Consumer apps | Not measured | NOT EVALUATED |\n");
        sb.append("| **Findings Suppressed by Allowlist** | Auto-filtered from Confirmed Threats | ").append(result.thirdPartyFalsePositivesPrevented).append(" | NOT INDEPENDENTLY VERIFIED |\n\n");

        sb.append("## Detected Threats & High-Risk Anomalies\n\n");
        boolean hasThreats = false;
        if (result.evidenceList != null) {
            for (AntivirusEvidenceItem item : result.evidenceList) {
                if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(item.severity)
                        || AntivirusEvidenceItem.SEVERITY_SUSPICIOUS.equals(item.severity)) {
                    hasThreats = true;
                    sb.append("### [").append(item.severity).append("] ").append(item.title).append("\n");
                    sb.append("- **IOC / Target:** `").append(item.iocValue != null ? item.iocValue : item.subtitle).append("`\n");
                    if (item.packageName != null && !item.packageName.isEmpty()) {
                        sb.append("- **Package:** `").append(item.packageName).append("`\n");
                    }
                    sb.append("- **Details:** ").append(item.details).append("\n");
                    sb.append("- **Recommended Action:** ");
                    if (AntivirusEvidenceItem.TYPE_STORAGE_FILE.equals(item.type)) {
                        sb.append("Quarantine or permanently delete file from storage.\n");
                    } else if (AntivirusEvidenceItem.TYPE_IP.equals(item.type) || AntivirusEvidenceItem.TYPE_URL.equals(item.type)) {
                        sb.append("Block destination immediately via KotSafe Firewall.\n");
                    } else {
                        sb.append("Revoke permissions, disable service, or uninstall application immediately.\n");
                    }
                    sb.append("\n");
                }
            }
        }
        if (!hasThreats) {
            sb.append("No active malicious threats or high-risk anomalies detected.\n\n");
        }

        sb.append("## System OS Protected Baseline\n\n");
        sb.append("All Android OS system components and certified vendor services are automatically safeguarded and whitelisted under AI baseline activity analysis. No system components were penalized.\n\n");

        sb.append("## Remediation Summary\n\n");
        if (result.threatsDetected > 0) {
            sb.append("- **Urgent:** Immediate manual or automated remediation required for ").append(result.threatsDetected).append(" critical threat(s).\n");
        } else {
            sb.append("- Review assessment outcome and coverage limitations. A scan does not guarantee complete device protection.\n");
        }

        return sb.toString();
    }

    private static int scanStorageDirectory(Context context, File dir, FileHashDbHelper hashDb, YaraRuleEngine yaraEngine,
                                            ScanProgressListener listener, int currentCount, int maxFiles, int depth, ScanResult result, ScanContentCache contentCache, List<FileHashEntry> inspectedStorage, Set<String> visited) {
        if (dir == null || currentCount >= maxFiles) return currentCount;
        if (depth > 5 || !dir.canRead()) {result.coverage.partial=true;result.coverage.get("storage_files").limitations.put("UNREADABLE_OR_DEPTH_LIMIT");return currentCount;}
        File[] files = null;
        try {
            files = dir.listFiles();
        } catch (Exception ignored) {}
        if (files == null) {result.coverage.partial=true;result.coverage.get("storage_files").unreadable++;return currentCount;}

        for (File f : files) {
            ScanExecution.boundary();
            if (currentCount >= maxFiles) break;
            try {
                if (!visited.add(f.getCanonicalPath())) continue;
                if (f.isDirectory()) {
                    String name = f.getName();
                    if (!name.startsWith(".") && !name.equalsIgnoreCase("Android")
                            && !name.equalsIgnoreCase("data") && !name.equalsIgnoreCase("obb")) {
                        currentCount = scanStorageDirectory(context, f, hashDb, yaraEngine, listener, currentCount, maxFiles, depth + 1, result, contentCache, inspectedStorage, visited);
                    }
                } else if (f.isFile() && f.length() > 0 && f.length() <= 50 * 1024 * 1024) {
                    String name = f.getName();
                    String lowerName = name.toLowerCase();
                    String fileClass = ScanModeConfig.classifyFile(name);
                    boolean isDoubleExt = isDoubleExtensionCloaked(lowerName);
                    boolean isRansomwareCanary = isRansomwareCanaryFile(lowerName, f);
                    boolean isCandidate = FileHashEntry.FILE_CLASS_APK.equals(fileClass)
                            || FileHashEntry.FILE_CLASS_DEX.equals(fileClass)
                            || FileHashEntry.FILE_CLASS_SO.equals(fileClass)
                            || FileHashEntry.FILE_CLASS_SCRIPT.equals(fileClass)
                            || FileHashEntry.FILE_CLASS_ARCHIVE.equals(fileClass)
                            || name.endsWith(".bin") || name.endsWith(".elf") || name.endsWith(".exe")
                            || name.endsWith(".jar") || name.endsWith(".bat") || name.endsWith(".vbs")
                            || name.endsWith(".com") || name.endsWith(".txt")
                            || isRansomwareCanary
                            || isDoubleExt;

                    result.coverage.get("storage_files").enumerated++;
                    if (isCandidate) {
                        currentCount++;
                        result.coverage.get("storage_files").attempted++;
                        if (listener != null) {
                            listener.onFileProgress(f.getName(), currentCount, maxFiles);
                        }
                        ScanContentCache.Content storageContent = contentCache.inspect(f, "storage:" + f.getCanonicalPath(), System.currentTimeMillis());
                        {
                            String sha256 = storageContent.hash;
                            SignedFeedObservations.observe(context,"sha256",sha256);
                            if (sha256 != null && !sha256.isEmpty()) {
                                FileHashEntry entry = new FileHashEntry();
                                entry.fileName = f.getName();
                                entry.filePath = f.getAbsolutePath();
                                entry.fileSize = f.length();
                                entry.fileLastModified = f.lastModified();
                                entry.scanType = FileHashEntry.SCAN_TYPE_STORAGE;
                                entry.fileClass = fileClass;
                                entry.scanPriority = ScanModeConfig.getPriority(fileClass, true);
                                entry.scanStatus = FileHashEntry.SCAN_STATUS_DONE;
                                entry.sha256 = sha256;
                                entry.threatStatus = FileHashEntry.THREAT_CLEAN;
                                entry.scanTier = "DEEP";
                                entry.ctime = FileHashDbHelper.getFileCtime(f.getAbsolutePath());
                                entry.signatureDbVersion = CURRENT_SIGNATURE_DB_VERSION;
                                entry.modelVersion = CURRENT_MODEL_VERSION;

                                // Package names, filenames and ZIP entries are attacker-controlled.
                                // Only the OS-reported installed paths qualify for self-exemption.
                                ApplicationInfo ownInfo = context == null ? null : context.getApplicationInfo();
                                boolean isSelfApk = ownInfo != null && InstalledApkIdentity.matches(
                                        f, ownInfo.sourceDir, ownInfo.splitSourceDirs);

                                if (isSelfApk) {
                                    entry.threatStatus = FileHashEntry.THREAT_CLEAN;
                                    entry.threatDetails = "KotSafe Application Package (Self Verified)";
                                    hashDb.upsertFileHash(entry);
                                    inspectedStorage.add(entry);contentCache.inspected(f,storageContent,System.currentTimeMillis());
                                    result.coverage.get("storage_files").checked++;result.coverage.get("storage_files").fresh++;
                                    continue;
                                }

                                BuiltInThreatSignatureCatalog.SignatureRule builtInRule = BuiltInThreatSignatureCatalog.lookup(sha256);
                                boolean isBloomHit = OfflineMalwareBloomFilter.getInstance(context).mightContain(sha256);
                                if (builtInRule != null) {
                                    entry.threatStatus = FileHashEntry.THREAT_MALICIOUS;
                                    String reason = builtInRule.family + " — " + builtInRule.reason;
                                    entry.threatDetails = "[Threat Intelligence] " + reason;
                                } else {
                                    List<YaraRuleEngine.YaraMatch> matches = yaraEngine == null
                                            ? java.util.Collections.emptyList() : yaraEngine.scanFile(f);
                                    FileScanEvidencePolicy.apply(entry, isBloomHit, matches);
                                }

                                // Names and archive layout are warning signals, not proof of malware.
                                if (isRansomwareCanary) {
                                    FileScanEvidencePolicy.warn(entry, "Possible ransomware-related filename: " + name);
                                } else if (isDoubleExt) {
                                    FileScanEvidencePolicy.warn(entry, "Misleading double extension: " + name);
                                }
                                String archiveWarning = inspectArchivePayloads(f);
                                if (archiveWarning != null) FileScanEvidencePolicy.warn(entry, archiveWarning);

                                // Dynamic Cloud Detection Rules for files (SIEM / Sentinel)
                                if (Prefs.isDetectionRulesEnabled(context) && FileHashEntry.THREAT_CLEAN.equals(entry.threatStatus)) {
                                    List<String> contentSamples = new ArrayList<>();
                                    try {
                                        if (f.length() < 2 * 1024 * 1024) {
                                            byte[] buf = new byte[(int) Math.min(f.length(), 65536)];
                                            try (FileInputStream fis = new FileInputStream(f)) {
                                                int read = fis.read(buf);
                                                if (read > 0) {
                                                    contentSamples.add(new String(buf, 0, read, java.nio.charset.StandardCharsets.UTF_8));
                                                }
                                            }
                                        }
                                    } catch (Exception ignored) {}

                                    List<DetectionRule> matchedFileRules = DetectionRulesManager.getInstance(context)
                                            .evaluateFile(f.getAbsolutePath(), f.getName(), contentSamples, sha256);
                                    if (!matchedFileRules.isEmpty()) {
                                        DetectionRule fr = matchedFileRules.get(0);
                                        entry.threatStatus = DetectionRule.SEVERITY_CRITICAL.equalsIgnoreCase(fr.severity)
                                                ? FileHashEntry.THREAT_MALICIOUS : FileHashEntry.THREAT_SUSPICIOUS;
                                        String fDetails = "[Cloud Rule: " + fr.id + "] " + fr.name + " — " + fr.description;
                                        if (fr.lastMatchedIoc != null && !fr.lastMatchedIoc.isEmpty()) {
                                            fDetails += " [Matched IOC: " + fr.lastMatchedIoc + "]";
                                        }
                                        entry.threatDetails = fDetails;
                                    }
                                }

                                if (!FileHashEntry.THREAT_CLEAN.equals(entry.threatStatus)) {
                                    hashDb.enqueueVtLookup(sha256, f.getAbsolutePath());
                                }

                                hashDb.upsertFileHash(entry);
                                inspectedStorage.add(entry);contentCache.inspected(f,storageContent,System.currentTimeMillis());
                                result.coverage.get("storage_files").checked++;result.coverage.get("storage_files").fresh++;
                                if(storageContent.reused)result.coverage.get("storage_files").validatedCached++;
                            }
                        }
                    } else {result.coverage.get("storage_files").skipped++;}
                } else if(f.isFile()) {result.coverage.get("storage_files").enumerated++;result.coverage.get("storage_files").skipped++;}
            } catch (Exception unreadable) {result.coverage.get("storage_files").failed++;result.coverage.partial=true;}
        }
        return currentCount;
    }

    private static String inspectArchivePayloads(File file) {
        if (file == null || !file.exists() || !file.canRead()) return null;
        String name = file.getName().toLowerCase();
        if (!name.endsWith(".zip") && !name.endsWith(".jar") && !name.endsWith(".apk")) return null;

        try (java.util.zip.ZipInputStream zis = new java.util.zip.ZipInputStream(
                new java.io.BufferedInputStream(new java.io.FileInputStream(file)))) {
            java.util.zip.ZipEntry entry;
            int count = 0;
            long totalBytes = 0;
            byte[] buf = new byte[4096];

            while ((entry = zis.getNextEntry()) != null) {
                count++;
                if (count > 30) break; // Bounded entry inspection

                String eName = entry.getName();
                if (eName.contains("../") || eName.contains("..\\")) {
                    return "Directory traversal payload detected in archive (Zip Slip): " + eName;
                }

                String lower = eName.toLowerCase();
                // Check dangerous embedded executables/scripts (except standard classes.dex inside normal APKs)
                if (!name.endsWith(".apk")) {
                    if (lower.endsWith(".dex") || lower.endsWith(".apk") || lower.endsWith(".sh")
                            || lower.endsWith(".exe") || lower.endsWith(".bat") || lower.endsWith(".vbs")
                            || lower.endsWith(".elf") || lower.endsWith(".so")) {
                        return "Hidden executable payload inside archive: " + eName;
                    }
                }

                // Protect against zip bomb decompression attacks (10MB limit)
                int n;
                while ((n = zis.read(buf)) != -1) {
                    totalBytes += n;
                    if (totalBytes > 10 * 1024 * 1024) {
                        return "Archive inspection reached its 10 MB limit; contents need further review";
                    }
                }
                zis.closeEntry();
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    public static boolean isDoubleExtensionCloaked(String lowerName) {
        if (lowerName == null) return false;
        String[] decoy = { "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
                           "jpg", "jpeg", "png", "gif", "txt", "mp3", "mp4", "csv" };
        String[] exec  = { "exe", "apk", "dex", "sh", "bat", "cmd", "ps1", "vbs", "jar" };
        for (String d : decoy) {
            for (String x : exec) {
                if (lowerName.endsWith("." + d + "." + x)) return true;
            }
        }
        return false;
    }

    public static boolean isRansomwareCanaryFile(String lowerName) {
        return isRansomwareCanaryFile(lowerName, null);
    }

    public static boolean isRansomwareCanaryFile(String lowerName, File f) {
        if (lowerName == null) return false;
        // Family-specific extensions are diagnostic on their own.
        String[] familyMarkers = { ".locky", ".cerber", ".zepto", ".wanacry", ".wncry", ".odin" };
        for (String m : familyMarkers) {
            if (lowerName.endsWith(m)) return true;
        }

        // Generic crypto extensions need a ransom note in the same directory.
        String[] genericMarkers = { ".locked", ".crypted", ".ransom" };
        for (String m : genericMarkers) {
            if (lowerName.endsWith(m)) return hasRansomNoteNearby(f);
        }
        return false;
    }

    private static boolean hasRansomNoteNearby(File f) {
        if (f == null) return false;
        File dir = f.getParentFile();
        if (dir == null) return false;
        File[] siblings = dir.listFiles();
        if (siblings == null) return false;
        for (File s : siblings) {
            String n = s.getName().toLowerCase();
            if (n.contains("readme") || n.contains("decrypt") || n.contains("how_to")
                    || n.contains("restore_files") || n.contains("_recover")) {
                return true;
            }
        }
        return false;
    }

    private static int getSeverityPriority(String severity) {
        if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(severity)) return 1;
        if (AntivirusEvidenceItem.SEVERITY_SUSPICIOUS.equals(severity)) return 2;
        if (AntivirusEvidenceItem.SEVERITY_LOW.equals(severity)) return 3;
        return 4;
    }
}
