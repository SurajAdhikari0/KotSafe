/*
 * This file is part of KotSafe.
 * KotSafe Proprietary Security Intelligence Layer.
 */

package com.kotsafe.security.model;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.SystemClock;

import com.kotsafe.security.CaptureService;
import com.kotsafe.security.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Mercenary Spyware & Zero-Click Exploit Detection Engine.
 * Detects state-sponsored surveillance implants (Pegasus, Predator, Hermit, Reign),
 * malicious/drifting JA4 TLS stacks, jitter-tolerant screen-off beacons,
 * and zero-click delivery heuristics.
 */
public class MercenarySpywareDetector {

    private static final String TAG = "MercenarySpywareDetector";

    private static volatile MercenarySpywareDetector sInstance;

    private final Context mContext;
    private final ScheduledExecutorService mScheduler = Executors.newSingleThreadScheduledExecutor();

    /* Micro-beacon tracking: Key = "uid:dst_ip:dst_port" -> MicroBeaconTracker */
    private final Map<String, MicroBeaconTracker> mBeaconTrackers = new ConcurrentHashMap<>();
    /* Screen-off jitter-tolerant beacon tracking */
    private final Map<String, CovertBeaconTracker> mScreenOffBeaconTrackers = new ConcurrentHashMap<>();
    /* In-memory JA4 baselines per package to catch sudden anomalous TLS/QUIC stack drift */
    private final Map<String, Ja4Baseline> mJa4Baselines = new ConcurrentHashMap<>();
    private final Map<String, Long> mDriftCooldowns = new ConcurrentHashMap<>();

    private static final long DRIFT_COOLDOWN_MS = 30 * 60 * 1000L;

    /* Known Citizen Lab / Amnesty International C2 indicators */
    private static final Set<String> KNOWN_MERCENARY_DOMAINS;
    private static final Set<String> DYNAMIC_MERCENARY_DOMAINS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    /* Documented non-browser C2 / offensive TLS JA4 signatures + dynamic feed JA4 map */
    private static final Map<String, String> KNOWN_MALICIOUS_JA4;
    private static final Map<String, String> DYNAMIC_MALICIOUS_JA4 = new ConcurrentHashMap<>();

    static {
        Set<String> set = new HashSet<>();
        set.add("stats-deliver.com");
        set.add("cloud-telemetry-sync.net");
        set.add("delivery-report-service.com");
        set.add("secure-metrics-cdn.com");
        set.add("device-diagnostic-api.net");
        set.add("cdn-update-auth.com");
        set.add("telemetry-collector-eu.net");
        set.add("apple-id-verify-service.com");
        set.add("samsung-cloud-backup-auth.net");
        KNOWN_MERCENARY_DOMAINS = Collections.unmodifiableSet(set);

        Map<String, String> ja4Map = new HashMap<>();
        ja4Map.put("t12d110300_8d71a79d151d_3464b0a5e9d9", "Cobalt Strike / Java C2 Stack");
        ja4Map.put("t12i050100_a09f3c656075_5c3a8d8e3b9f", "Meterpreter / Raw HTTPS C2 Stack");
        ja4Map.put("t13i030200_130113021303_a95d1e9b0a11", "Headless Go C2 (No SNI / No ALPN)");
        KNOWN_MALICIOUS_JA4 = Collections.unmodifiableMap(ja4Map);
    }

    public static void addDynamicMercenaryDomain(String domain) {
        if (domain != null && !domain.trim().isEmpty()) {
            DYNAMIC_MERCENARY_DOMAINS.add(domain.trim().toLowerCase(Locale.ROOT));
        }
    }

    public static void addDynamicMaliciousJa4(String ja4, String family) {
        if (ja4 != null && !ja4.trim().isEmpty()) {
            DYNAMIC_MALICIOUS_JA4.put(ja4.trim().toLowerCase(Locale.ROOT),
                    (family != null && !family.trim().isEmpty()) ? family.trim() : "Dynamic Threat Feed JA4");
        }
    }

    public static class SpywareAlert {
        public final String threatType;    // PEGASUS_BEACON, ZERO_CLICK_EXPLOIT, PROCESS_INJECTION, ROGUE_IPC
        public final String targetProcess;
        public final String description;
        public final int severityScore;     // 1 to 10
        public final long timestamp;

        public SpywareAlert(String threatType, String targetProcess, String description, int severityScore) {
            this.threatType = threatType;
            this.targetProcess = targetProcess;
            this.description = description;
            this.severityScore = severityScore;
            this.timestamp = System.currentTimeMillis();
        }
    }

    public interface OnSpywareDetectedListener {
        void onSpywareDetected(SpywareAlert alert);
    }

    private OnSpywareDetectedListener mListener;

    public static MercenarySpywareDetector getInstance(Context context) {
        if (sInstance == null) {
            synchronized (MercenarySpywareDetector.class) {
                if (sInstance == null) {
                    sInstance = new MercenarySpywareDetector(context.getApplicationContext());
                }
            }
        }
        return sInstance;
    }

    private MercenarySpywareDetector(Context context) {
        mContext = context;
        startPeriodicAudits();
    }

    public void setListener(OnSpywareDetectedListener listener) {
        mListener = listener;
    }

    /**
     * Inspects outbound network flow for zero-click, JA4 signature/drift, and mercenary C2 patterns.
     */
    public void inspectNetworkFlow(int uid, String dstIp, int dstPort, String domain,
                                   int bytesSent, int bytesRcvd, float entropy, String ja4) {
        String pkg = getPrimaryPackage(uid);
        String appName = getAppName(uid);
        String dstTarget = (domain != null && !domain.isEmpty()) ? domain : dstIp;

        if (domain != null && !domain.isEmpty()) {
            String lower = domain.toLowerCase(Locale.ROOT);
            if (KNOWN_MERCENARY_DOMAINS.contains(lower) || DYNAMIC_MERCENARY_DOMAINS.contains(lower)) {
                dispatchAlert(new SpywareAlert(
                        "PEGASUS_C2_INFRASTRUCTURE",
                        appName,
                        "Device attempted communication with verified Pegasus/Predator C2 domain: " + domain,
                        10
                ), domain, "DOMAIN", pkg, true);
                return;
            }
        }

        if (ja4 != null && !ja4.trim().isEmpty()) {
            String normJa4 = ja4.trim().toLowerCase(Locale.ROOT);
            String family = DYNAMIC_MALICIOUS_JA4.getOrDefault(normJa4, KNOWN_MALICIOUS_JA4.get(normJa4));
            if (family != null) {
                dispatchAlert(new SpywareAlert(
                        "MERCENARY_JA4_FINGERPRINT",
                        appName,
                        "TLS/QUIC stack matches known implant fingerprint (" + family + "): " + normJa4,
                        10
                ), dstTarget, (domain != null && !domain.isEmpty()) ? "DOMAIN" : "IP", pkg, true);
                return;
            }
            evaluateJa4Drift(uid, pkg, appName, dstTarget, normJa4, entropy);
        }

        long now = SystemClock.elapsedRealtime();

        /* Detect Micro-Beaconing: Small packets (16-96 bytes), high entropy (>= 7.6), uniform interval */
        if (bytesSent >= 16 && bytesSent <= 96 && entropy >= 7.6f) {
            String key = uid + ":" + dstIp + ":" + dstPort;
            MicroBeaconTracker tracker = mBeaconTrackers.computeIfAbsent(key, k -> new MicroBeaconTracker());
            if (tracker.recordPulse(now)) {
                dispatchAlert(new SpywareAlert(
                        "STEALTH_MICRO_BEACON",
                        appName,
                        "App exhibits covert, fixed-cadence micro-beacon heartbeats to " + dstIp + ":" + dstPort,
                        8
                ), dstIp, "IP", pkg, false);
            }
        }

        /* Screen-off jitter-tolerant covert C2 beaconing (catches randomized jitter up to 35%) */
        boolean screenOff = false;
        try {
            screenOff = !BackgroundExfiltrationSentinel.getInstance(mContext).isScreenOn();
        } catch (Exception ignored) {}

        if (screenOff && uid >= 10000 && bytesSent >= 16 && bytesSent <= 4096 && entropy >= 7.4f) {
            String key = uid + ":" + dstIp + ":" + dstPort;
            CovertBeaconTracker offTracker = mScreenOffBeaconTrackers.computeIfAbsent(key, k -> new CovertBeaconTracker());
            if (offTracker.recordPulse(now)) {
                dispatchAlert(new SpywareAlert(
                        "SCREEN_OFF_COVERT_BEACON",
                        appName,
                        "Recurring high-entropy covert transmissions while screen locked toward " + dstTarget,
                        9
                ), dstTarget, (domain != null && !domain.isEmpty()) ? "DOMAIN" : "IP", pkg, true);
            }
        }
    }

    private void evaluateJa4Drift(int uid, String pkg, String appName, String dstTarget, String normJa4, float entropy) {
        if (pkg == null || pkg.isEmpty() || pkg.equals(mContext.getPackageName())) return;
        if (com.kotsafe.security.Utils.isEssentialOrBrowserApp(mContext, pkg)) return;

        Ja4Baseline baseline = mJa4Baselines.computeIfAbsent(pkg, p -> loadJa4Baseline(p, appName));
        boolean isNewStack = baseline.observe(normJa4);
        if (!isNewStack) return;

        // Only flag drift once baseline is established cleanly and stack looks suspicious (no SNI/ALPN or high entropy)
        if (baseline.flowCount > 5 && baseline.initialJa4s.size() <= 3 && isSuspiciousJa4Stack(normJa4, entropy)) {
            String cooldownKey = pkg + ":" + normJa4;
            long now = SystemClock.elapsedRealtime();
            Long last = mDriftCooldowns.get(cooldownKey);
            if (last == null || (now - last) >= DRIFT_COOLDOWN_MS) {
                mDriftCooldowns.put(cooldownKey, now);
                dispatchAlert(new SpywareAlert(
                        "JA4_TLS_STACK_DRIFT",
                        appName,
                        "Anomalous TLS/QUIC stack shift (" + normJa4 + ") contacting " + dstTarget,
                        8
                ), dstTarget, (dstTarget != null && dstTarget.contains(".") && !android.util.Patterns.IP_ADDRESS.matcher(dstTarget).matches()) ? "DOMAIN" : "IP", pkg, false);
            }
        } else if (baseline.flowCount <= 5) {
            persistJa4Baseline(pkg, appName, baseline);
        }
    }

    static boolean isSuspiciousJa4Stack(String normJa4, float entropy) {
        if (normJa4 == null || normJa4.length() < 10) return false;
        boolean missingSni = normJa4.charAt(3) == 'i';
        boolean noAlpn = "00".equals(normJa4.substring(8, 10));
        return (missingSni && noAlpn) || (noAlpn && entropy >= 7.5f);
    }

    private Ja4Baseline loadJa4Baseline(String pkg, String appName) {
        Ja4Baseline b = new Ja4Baseline();
        try {
            AppBaselineDb db = AppBaselineDb.getInstance(mContext);
            AppBaselineDb.AppProfile prof = db.getProfile(pkg);
            if (prof != null && !prof.knownJa4s.isEmpty()) {
                b.initialJa4s.addAll(prof.knownJa4s);
                b.flowCount = Math.max(prof.totalFlows, prof.knownJa4s.size());
            }
        } catch (Exception ignored) {}
        return b;
    }

    private void persistJa4Baseline(String pkg, String appName, Ja4Baseline b) {
        try {
            AppBaselineDb db = AppBaselineDb.getInstance(mContext);
            AppBaselineDb.AppProfile prof = db.getProfile(pkg);
            if (prof == null) {
                prof = new AppBaselineDb.AppProfile();
                prof.packageName = pkg;
                prof.appName = appName;
                prof.firstSeen = System.currentTimeMillis();
            }
            prof.lastSeen = System.currentTimeMillis();
            prof.totalFlows = Math.max(prof.totalFlows + 1, b.flowCount);
            prof.knownJa4s.addAll(b.initialJa4s);
            db.saveProfile(prof);
        } catch (Exception ignored) {}
    }

    private String getPrimaryPackage(int uid) {
        if (uid < 0) return "";
        try {
            String[] pkgs = mContext.getPackageManager().getPackagesForUid(uid);
            if (pkgs != null && pkgs.length > 0 && pkgs[0] != null) return pkgs[0];
        } catch (Exception ignored) {}
        return "";
    }

    /**
     * Inspects media/renderer process activity for BLASTPASS / FORCEDENTRY zero-click triggers.
     */
    public void inspectMediaRenderBurst(String packageName, int burstPacketCount, float avgEntropy) {
        if (isMessagingApp(packageName) && burstPacketCount > 100 && avgEntropy >= 7.85f) {
            dispatchAlert(new SpywareAlert(
                    "ZERO_CLICK_ATTACHMENT_BURST",
                    packageName,
                    "High-entropy raw binary burst intercepted in messaging pipeline without user interaction",
                    9
            ), packageName, "APP", packageName, false);
        }
    }

    /**
     * Background scanner for tracer injection and proc fs tampering.
     */
    private void startPeriodicAudits() {
        mScheduler.scheduleWithFixedDelay(this::runProcessIntegrityAudit, 30, 60, TimeUnit.SECONDS);
    }

    private void runProcessIntegrityAudit() {
        try {
            int myPid = android.os.Process.myPid();
            File statusFile = new File("/proc/" + myPid + "/status");
            if (statusFile.exists()) {
                try (BufferedReader reader = new BufferedReader(new FileReader(statusFile))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        if (line.startsWith("TracerPid:")) {
                            String[] parts = line.split("\\s+");
                            if (parts.length >= 2) {
                                int tracerPid = Integer.parseInt(parts[1]);
                                if (tracerPid > 0) {
                                    dispatchAlert(new SpywareAlert(
                                            "PROCESS_INJECTION_PTRACE",
                                            "KotSafe Security Core",
                                            "Process ptrace injection detected! Attached debugger PID: " + tracerPid,
                                            10
                                    ), "PID:" + tracerPid, "APP", "", false);
                                }
                            }
                            break;
                        }
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Process integrity audit warning: " + e.getMessage());
        }
    }

    private void dispatchAlert(SpywareAlert alert, String ioc, String iocType, String sourcePkg, boolean containNow) {
        Log.e(TAG, "[ALERT] " + alert.threatType + " -> " + alert.description);

        if (mListener != null) {
            mListener.onSpywareDetected(alert);
        }

        if (containNow && ioc != null && !ioc.isEmpty() && !"APP".equals(iocType)) {
            try {
                com.kotsafe.security.security.response.ResponseEngine.getInstance(mContext)
                        .containAppOrDestination(sourcePkg, ioc, alert.threatType + ": " + alert.description);
            } catch (Exception e) {
                Log.w(TAG, "Containment notice: " + e.getMessage());
            }
        }

        /* Forward to Autonomous AI SOC Analyst for Auto-Remediation & SOAR defense */
        try {
            com.kotsafe.security.ai.AutonomousSocAnalyst soc =
                    com.kotsafe.security.ai.AutonomousSocAnalyst.getInstance(mContext);
            soc.triageAndRemediate(new com.kotsafe.security.ai.AutonomousSocAnalyst.ThreatIncident(
                    ioc != null && !ioc.isEmpty() ? ioc : alert.targetProcess,
                    iocType != null ? iocType : "APP",
                    alert.threatType,
                    alert.threatType.replace('_', ' '),
                    alert.description,
                    alert.targetProcess,
                    alert.severityScore * 10,
                    "T1071.001"
            ), null);
        } catch (Exception e) {
            Log.w(TAG, "Autonomous SOC auto-remediation notice: " + e.getMessage());
        }

        /* Forward alert directly to Enterprise SIEM */
        try {
            SiemTelemetryForwarder forwarder = SiemTelemetryForwarder.getInstance(mContext);
            if (forwarder != null) {
                forwarder.spoolRawEvent(
                        java.util.UUID.randomUUID().toString(),
                        alert.timestamp,
                        alert.threatType,
                        alert.severityScore >= 8 ? "CRITICAL" : "HIGH",
                        alert.threatType,
                        alert.description,
                        alert.targetProcess,
                        "T1071.001" // MITRE ATT&CK C2 Telemetry
                );
            }
        } catch (Exception ignored) {}
    }

    private String getAppName(int uid) {
        if (CaptureService.getInstance() != null) {
            String appName = CaptureService.getInstance().getApplicationByUid(uid);
            if (appName != null && !appName.isEmpty()) {
                return appName;
            }
        }
        PackageManager pm = mContext.getPackageManager();
        String[] packages = pm.getPackagesForUid(uid);
        if (packages != null && packages.length > 0) {
            try {
                ApplicationInfo info = pm.getApplicationInfo(packages[0], 0);
                return pm.getApplicationLabel(info).toString();
            } catch (Exception e) {
                return packages[0];
            }
        }
        return "UID_" + uid;
    }

    private boolean isMessagingApp(String pkg) {
        if (pkg == null) return false;
        return pkg.contains("whatsapp") || pkg.contains("telegram") ||
               pkg.contains("signal") || pkg.contains("messaging");
    }

    /**
     * Tracker for fixed-interval low-jitter heartbeat beacons.
     */
    private static class MicroBeaconTracker {
        private final long[] mPulseTimes = new long[5];
        private int mCount = 0;

        synchronized boolean recordPulse(long now) {
            mPulseTimes[mCount % 5] = now;
            mCount++;

            if (mCount < 5) return false;

            /* Calculate variance of intervals */
            long[] intervals = new long[4];
            long sum = 0;
            for (int i = 0; i < 4; i++) {
                intervals[i] = Math.abs(mPulseTimes[(i + 1) % 5] - mPulseTimes[i]);
                sum += intervals[i];
            }
            long avg = sum / 4;
            if (avg < 5000 || avg > 300000) return false; // Between 5s and 5m

            long varianceSum = 0;
            for (long inter : intervals) {
                long diff = inter - avg;
                varianceSum += (diff * diff);
            }
            long stdDev = (long) Math.sqrt((double) varianceSum / 4);

            /* Standard deviation < 8% of average indicates algorithmic (non-human) heartbeat */
            return stdDev < (avg * 0.08);
        }
    }

    /**
     * Jitter-tolerant screen-off tracker catching covert periodic C2 transmissions
     * even when malware adds up to ~35% timing jitter.
     */
    private static class CovertBeaconTracker {
        private final long[] mPulseTimes = new long[4];
        private int mCount = 0;

        synchronized boolean recordPulse(long now) {
            mPulseTimes[mCount % 4] = now;
            mCount++;
            if (mCount < 4) return false;

            long[] intervals = new long[3];
            long sum = 0;
            for (int i = 0; i < 3; i++) {
                long prev = mPulseTimes[(mCount - 4 + i) % 4];
                long next = mPulseTimes[(mCount - 4 + i + 1) % 4];
                intervals[i] = Math.abs(next - prev);
                sum += intervals[i];
            }
            long avg = sum / 3;
            if (avg < 2000 || avg > 600000) return false;

            long varianceSum = 0;
            for (long inter : intervals) {
                long diff = inter - avg;
                varianceSum += (diff * diff);
            }
            long stdDev = (long) Math.sqrt((double) varianceSum / 3);
            return stdDev < (avg * 0.35);
        }
    }

    private static class Ja4Baseline {
        final Set<String> initialJa4s = ConcurrentHashMap.newKeySet();
        int flowCount = 0;

        synchronized boolean observe(String ja4) {
            flowCount++;
            if (initialJa4s.contains(ja4)) return false;
            if (flowCount <= 5 && initialJa4s.size() < 4) {
                initialJa4s.add(ja4);
                return false;
            }
            return true;
        }
    }
}
