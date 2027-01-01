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
    private final java.util.concurrent.ThreadPoolExecutor historyWorker =
            new java.util.concurrent.ThreadPoolExecutor(1,1,30,TimeUnit.SECONDS,
                    new java.util.concurrent.ArrayBlockingQueue<>(128),
                    r -> new Thread(r,"KotSafe-TLS-history"));
    private final AdaptiveFingerprintEngine observations = new AdaptiveFingerprintEngine();
    private final Map<String, Long> cooldowns = new java.util.LinkedHashMap<>();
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
        historyWorker.allowCoreThreadTimeOut(true);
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
            try {
                observeTls(uid, pkg, dstTarget, normJa4, entropy, family != null);
            } catch (Exception unavailable) {
                Log.w(TAG, "TLS context unavailable");
            }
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

    private void observeTls(int uid, String pkg, String target, String ja4, float entropy,
                            boolean feedHit) throws Exception {
        if (!AdaptiveFingerprintEngine.valid(ja4)) return;
        long now = SystemClock.elapsedRealtime();
        String destination = target == null ? "" : target.toLowerCase(Locale.ROOT);
        if (destination.length() > 253 || !destination.matches("[a-z0-9._:-]+")) destination = "";
        String network = "unknown";
        try {
            android.net.ConnectivityManager cm = mContext.getSystemService(android.net.ConnectivityManager.class);
            android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(cm.getActiveNetwork());
            if (caps != null) network = (caps.hasTransport(1) ? "wifi" : caps.hasTransport(0) ? "mobile" : "other")
                    + (caps.hasTransport(4) ? "+vpn" : "");
        } catch (RuntimeException ignored) {}
        org.json.JSONObject app = AppIntegrityEngine.inspect(mContext, pkg);
        if (app.optInt("uid", uid) != uid) { pkg = ""; app = new org.json.JSONObject(); }
        String key = AppIntegrityEngine.digest(uid + "|" + pkg + "|" + app.optString("signers_sha256")
                + "|" + app.optString("version") + "|" + app.optString("updated_ms")
                + "|" + app.optString("installed_ms") + "|" + android.os.Build.VERSION.SDK_INT + "|" + network + "|" + destination + "|" + ja4.charAt(0));
        boolean unusual = isSuspiciousJa4Stack(ja4, entropy);
        String identity = AppIntegrityEngine.installation(pkg,app);
        boolean scoped = identity != null && !destination.isEmpty() && !"unknown".equals(network);
        if (!feedHit && !unusual && scoped) {
            String source = pkg, transport = network, host = destination;
            org.json.JSONObject metadata = app;
            long wall = System.currentTimeMillis();
            try {
                historyWorker.execute(() -> {
                    boolean changed;
                    try {
                        changed = FingerprintHistory.get(mContext).observe(identity,key,ja4,wall);
                    } catch (Exception unavailable) {
                        changed = observations.drift(key,ja4,SystemClock.elapsedRealtime(),false);
                    }
                    if (changed) reportTls(source,host,ja4,false,key,transport,metadata,true);
                });
                return;
            } catch (java.util.concurrent.RejectedExecutionException busy) {
                // Never stall forwarding or the existing high-priority detection paths.
            }
        }
        if (!feedHit && !observations.drift(key,ja4,now,unusual)) return;
        reportTls(pkg,destination,ja4,feedHit,key,network,app,scoped);
    }

    private void reportTls(String pkg,String destination,String ja4,boolean feedHit,String key,
                           String network,org.json.JSONObject app,boolean scoped) {
        long now = SystemClock.elapsedRealtime();
        String rule = feedHit ? "MERCENARY_JA4_FINGERPRINT" : "JA4_TLS_STACK_DRIFT";
        String id = AppIntegrityEngine.digest(key + "|" + rule + "|" + ja4);
        synchronized (cooldowns) {
            Long previous = cooldowns.get(id);
            if (previous != null && now - previous < DRIFT_COOLDOWN_MS) return;
            if (cooldowns.size() >= 1024) cooldowns.remove(cooldowns.keySet().iterator().next());
            cooldowns.put(id, now);
        }
        String detail = "TLS v2 | " + ja4 + " | " + network + " | " + (scoped ? "bound" : "unverified") + " | "
                + (scoped ? "identity=" + AppIntegrityEngine.binding(app) + " " : "")
                + (feedHit ? "Feed match only. Suspicious." : "Stack variation. Verdict unknown.")
                + " No independent confirmation. Check application updates and endpoint reputation.";
        UnifiedIncidentTimeline.getInstance(mContext).record(new UnifiedIncidentTimeline.IncidentEvent.Builder()
                .type(UnifiedIncidentTimeline.EventType.HEURISTIC_ANOMALY)
                .severity(feedHit ? UnifiedIncidentTimeline.Severity.MEDIUM : UnifiedIncidentTimeline.Severity.LOW)
                .sourceApp(pkg).target(destination).title(rule).detail(detail).risk(feedHit ? 40 : 10)
                .correlationId(id));
        // A mute affects notification delivery only. Retain evidence and fail open on review errors.
        if (mListener != null) {
            boolean muted = false;
            if (scoped) try {
                muted = com.kotsafe.security.ai.TlsInvestigation.isMuted(mContext, id);
            } catch (RuntimeException ignored) {}
            if (!muted) mListener.onSpywareDetected(new SpywareAlert(rule, pkg, detail, feedHit ? 4 : 1));
        }
    }

    static boolean isSuspiciousJa4Stack(String normJa4, float entropy) {
        if (normJa4 == null || normJa4.length() < 10) return false;
        boolean missingSni = normJa4.charAt(3) == 'i';
        boolean noAlpn = "00".equals(normJa4.substring(8, 10));
        return (missingSni && noAlpn) || (noAlpn && entropy >= 7.5f);
    }

    private String getPrimaryPackage(int uid) {
        if (uid < 0) return "";
        try {
            String[] pkgs = mContext.getPackageManager().getPackagesForUid(uid);
            if (pkgs != null && pkgs.length == 1 && pkgs[0] != null) return pkgs[0];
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

}
