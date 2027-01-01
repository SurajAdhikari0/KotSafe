/*
 * This file is part of KotSafe.
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.model;

import android.annotation.SuppressLint;
import android.content.Context;
import android.os.Build;
import android.provider.Settings;
import android.telephony.TelephonyManager;
import android.util.Log;

import androidx.annotation.NonNull;

import com.google.firebase.FirebaseApp;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.SetOptions;
import com.kotsafe.security.BuildConfig;
import com.kotsafe.security.Geolocation;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;
import android.os.Handler;
import android.os.Looper;
import com.google.firebase.Timestamp;
import com.google.firebase.firestore.DocumentChange;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.ListenerRegistration;
import android.content.Intent;
import com.kotsafe.security.activities.LockOverlayActivity;
import com.kotsafe.security.CaptureService;
import com.kotsafe.security.services.AntivirusScanService;
import com.kotsafe.security.model.ScanModeConfig;
import com.kotsafe.security.model.SecurityNotificationHub;

/**
 * Enterprise Cloud Database & Telemetry Synchronizer for KotSafe.
 * Manages Zero-Trust synchronization between client devices, user accounts,
 * P2P exit nodes, active sessions, and SOC security posture.
 */
public class CloudSyncManager {

    private static final String TAG = "KotSafe-CloudSync";

    // Firestore Collections
    public static final String COL_USERS = "users";
    public static final String COL_DEVICES = "devices";
    public static final String COL_P2P_NODES = "p2p_nodes";
    public static final String COL_P2P_SESSIONS = "p2p_sessions";
    public static final String COL_SECURITY_EVENTS = "security_events";
    public static final String COL_COMMANDS = "commands";
    public static final String COL_RULES = "rules";

    private ListenerRegistration mCommandListener;
    private ListenerRegistration mDeviceLoginListener;
    private ListenerRegistration mRulesListener;
    private ListenerRegistration mRemoteSocListener;
    private ListenerRegistration mDashboardPolicyListener;
    private long mLoginListenerStartTime = 0;
    private long mSocListenerStartTime = 0;

    private static volatile CloudSyncManager sInstance;
    private final Context mContext;
    private final ExecutorService mExecutor = Executors.newSingleThreadExecutor();
    private Geolocation mGeolocation;
    private volatile String mLastSelfPublicIp;
    private static final Pattern IPV4_PATTERN = Pattern
            .compile("^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");

    private CloudSyncManager(Context context) {
        mContext = context.getApplicationContext();
    }

    public static CloudSyncManager getInstance(Context context) {
        if (sInstance == null) {
            synchronized (CloudSyncManager.class) {
                if (sInstance == null) {
                    sInstance = new CloudSyncManager(context);
                }
            }
        }
        return sInstance;
    }

    public static CloudSyncManager getInstance() {
        return sInstance;
    }

    private FirebaseFirestore getDb() {
        try {
            if (!FirebaseApp.getApps(mContext).isEmpty()) {
                return FirebaseFirestore.getInstance();
            }
        } catch (Exception e) {
            Log.w(TAG, "Firebase not initialized: " + e.getMessage());
        }
        return null;
    }

    @SuppressLint("HardwareIds")
    public String getDeviceId() {
        return com.kotsafe.security.p2p.P2PLicenseManager.getInstance(mContext).getOrCreateDeviceId();
    }

    private void syncAccountDevice(FirebaseUser user) {
        java.net.HttpURLConnection connection = null;
        try {
            String token = com.google.android.gms.tasks.Tasks
                    .await(user.getIdToken(false), 15, java.util.concurrent.TimeUnit.SECONDS).getToken();
            connection = (java.net.HttpURLConnection) new java.net.URL("https://kotsafe.com/api/v1/me/devices")
                    .openConnection();
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(10000);
            connection.setReadTimeout(10000);
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json");
            connection.setRequestProperty("Authorization", "Bearer " + token);
            connection.setRequestProperty("X-KotSafe-Device-Id", getDeviceId());
            org.json.JSONObject body = new org.json.JSONObject();
            body.put("device_uid", getDeviceId());
            body.put("name", Build.MANUFACTURER + " " + Build.MODEL);
            body.put("platform", "android");
            body.put("os_version", Build.VERSION.RELEASE);
            body.put("app_version", BuildConfig.VERSION_NAME);
            body.put("protection_state", CaptureService.isServiceActive() ? "monitoring" : "unknown");
            try (java.io.OutputStream output = connection.getOutputStream()) {
                output.write(body.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            int code = connection.getResponseCode();
            if (code < 200 || code >= 300)
                Log.w(TAG, "Account inventory unavailable (HTTP " + code + ")");
        } catch (Exception error) {
            Log.w(TAG, "Account inventory sync failed: " + error.getMessage());
        } finally {
            if (connection != null)
                connection.disconnect();
        }
    }

    /**
     * Synchronize user profile & register current hardware device on auth success
     */
    public void syncUserOnAuth(FirebaseUser user) {
        if (user == null)
            return;
        mExecutor.execute(() -> {
            syncAccountDevice(user);
            FirebaseFirestore db = getDb();
            if (db == null)
                return;

            String uid = user.getUid();
            String deviceId = getDeviceId();

            // 1. Prepare User Document
            Map<String, Object> userData = new HashMap<>();
            userData.put("uid", uid);
            userData.put("email", user.getEmail() != null ? user.getEmail() : "");
            userData.put("displayName", user.getDisplayName() != null ? user.getDisplayName() : "KotSafe Sentinel");
            userData.put("isActive", true);
            userData.put("createdAt", FieldValue.serverTimestamp());
            userData.put("deviceStatus", "ONLINE");
            userData.put("activeDeviceId", deviceId);
            userData.put("activeDeviceModel", Build.MANUFACTURER + " " + Build.MODEL);
            userData.put("lastActiveTime", FieldValue.serverTimestamp());
            userData.put("platform", "android");

            db.collection(COL_USERS).document(uid)
                    .set(userData, SetOptions.merge())
                    .addOnFailureListener(e -> Log.e(TAG, "Failed to sync user: " + e.getMessage()));

            // 2. Register Device Document under users/{uid}/devices/{deviceId}
            Map<String, Object> deviceData = new HashMap<>();
            deviceData.put("deviceId", deviceId);
            deviceData.put("platform", "android");
            deviceData.put("deviceType", "android");
            deviceData.put("commandCapabilities", java.util.Arrays.asList("REMOTE_SCAN", "REMOTE_DISARM",
                    "REMOTE_KILL_SWITCH", "FIND_LOCATE", "FIND_RING", "FIND_LOCK"));
            deviceData.put("findMyDevice", FindMyDeviceHelper.buildStatusPayload(mContext));
            deviceData.put("supportsWebsitePolicy", true);
            deviceData.put("ownerUid", uid);
            deviceData.put("model", Build.MANUFACTURER + " " + Build.MODEL);
            deviceData.put("osVersion", "Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
            deviceData.put("appVersion", BuildConfig.VERSION_NAME);
            deviceData.put("isOnline", true);
            deviceData.put("statusType", "ONLINE");
            deviceData.put("isProtected", CaptureService.isServiceActive());
            deviceData.put("protectionState", CaptureService.isServiceActive() ? "monitoring" : "unknown");
            deviceData.put("meshStatus", "Not verified");
            deviceData.put("threatScore", null);
            deviceData.put("lastHeartbeat", FieldValue.serverTimestamp());
            String devCountry = resolveDeviceCountryCode();
            if (isPermittedClientOrGatewayCountry(devCountry)) {
                deviceData.put("countryCode", devCountry);
                deviceData.put("countryName", Geolocation.getCountryName(devCountry));
            }

            db.collection(COL_USERS).document(uid)
                    .collection(COL_DEVICES).document(deviceId)
                    .set(deviceData, SetOptions.merge())
                    .addOnSuccessListener(unused -> Log.i(TAG, "Device registered: " + deviceId))
                    .addOnFailureListener(e -> Log.e(TAG, "Failed to register device: " + e.getMessage()));

            // Also mirror in top-level devices collection for quick device search
            db.collection(COL_DEVICES).document(deviceId)
                    .set(deviceData, SetOptions.merge());
        });
    }

    /**
     * Update user telemetry: scan time, antivirus posture, firewall state
     */
    public void updateSecurityPosture(boolean antivirusArmed, boolean firewallActive, long lastScanTime, String status,
            int threatsFound) {
        mExecutor.execute(() -> {
            FirebaseFirestore db = getDb();
            FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
            if (db == null || user == null)
                return;

            String uid = user.getUid();
            Map<String, Object> posture = new HashMap<>();
            posture.put("securityPosture.antivirusArmed", antivirusArmed);
            posture.put("securityPosture.firewallActive", firewallActive);
            posture.put("securityPosture.lastScanTime", lastScanTime);
            posture.put("securityPosture.scanStatus", status);
            posture.put("securityPosture.lastScanFindings", threatsFound);
            posture.put("securityPosture.reportedAt", FieldValue.serverTimestamp());
            db.collection(COL_USERS).document(uid).collection(COL_DEVICES).document(getDeviceId())
                    .update(posture).addOnFailureListener(e -> Log.w(TAG, "Device posture update deferred"));
        });
    }

    /**
     * Heartbeat pulse to keep device status online
     */
    public void sendHeartbeat() {
        mExecutor.execute(() -> {
            FirebaseFirestore db = getDb();
            FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
            if (user != null)
                syncAccountDevice(user);
            if (db == null || user == null)
                return;

            String uid = user.getUid();
            String deviceId = getDeviceId();

            Map<String, Object> heartbeat = new HashMap<>();
            heartbeat.put("isOnline", true);
            heartbeat.put("lastHeartbeat", FieldValue.serverTimestamp());
            String devCountry = resolveDeviceCountryCode();
            if (isPermittedClientOrGatewayCountry(devCountry)) {
                heartbeat.put("countryCode", devCountry);
                heartbeat.put("countryName", Geolocation.getCountryName(devCountry));
            }
            heartbeat.put("commandCapabilities", java.util.Arrays.asList("REMOTE_SCAN", "REMOTE_DISARM",
                    "REMOTE_KILL_SWITCH", "FIND_LOCATE", "FIND_RING", "FIND_LOCK"));
            heartbeat.put("findMyDevice", FindMyDeviceHelper.buildStatusPayload(mContext));
            heartbeat.put("supportsWebsitePolicy", true);
            heartbeat.put("platform", "android");
            Map<String, Object> devicePosture = new HashMap<>();
            devicePosture.put("firewallActive", CaptureService.isServiceActive());
            devicePosture.put("reportedAt", FieldValue.serverTimestamp());
            android.content.SharedPreferences scan = mContext.getSharedPreferences("dashboard_scan_telemetry",
                    Context.MODE_PRIVATE);
            if (scan.contains("completedAt")) {
                devicePosture.put("lastScanTime", scan.getLong("completedAt", 0));
                devicePosture.put("lastScanFindings", scan.contains("findings") ? scan.getInt("findings", 0) : null);
                devicePosture.put("scanStatus", scan.getString("status", "UNKNOWN"));
            }
            heartbeat.put("securityPosture", devicePosture);
            long lastFeed = androidx.preference.PreferenceManager.getDefaultSharedPreferences(mContext)
                    .getLong(ThreatFeedSyncManager.PREF_CLOUD_THREAT_LAST_SYNC_TS, 0);
            if (lastFeed > 0) {
                Map<String, Object> intelligence = new HashMap<>();
                intelligence.put("lastSyncAt", lastFeed);
                intelligence.put("version", Long.toString(lastFeed));
                heartbeat.put("intelligence", intelligence);
            }

            db.collection(COL_USERS).document(uid)
                    .collection(COL_DEVICES).document(deviceId)
                    .set(heartbeat, SetOptions.merge());
        });
    }

    public void recordDashboardScanResult(boolean success, int findings) {
        android.content.SharedPreferences.Editor edit = mContext
                .getSharedPreferences("dashboard_scan_telemetry", Context.MODE_PRIVATE).edit();
        edit.putLong("completedAt", System.currentTimeMillis()).putString("status", success ? "COMPLETED" : "FAILED");
        if (success)
            edit.putInt("findings", Math.max(0, findings));
        else
            edit.remove("findings");
        edit.apply();
        sendHeartbeat();
    }

    public static final class DiscoveredExitNode {
        public final String deviceId;
        public final String model;
        public final String pairingBundle;
        public final String exitIp;
        public final String countryCode;

        public DiscoveredExitNode(String deviceId, String model, String pairingBundle, String exitIp, String countryCode) {
            this.deviceId = deviceId;
            this.model = model;
            this.pairingBundle = pairingBundle;
            this.exitIp = exitIp != null ? exitIp : "";
            this.countryCode = countryCode != null ? countryCode : "";
        }
    }

    public interface SameAccountExitNodeDiscoveryListener {
        void onDiscovered(String deviceId, String model, String pairingBundle, String exitIp);

        default void onDiscoveredAll(List<DiscoveredExitNode> nodes) {}

        void onDiscoveryCleared();
    }

    /**
     * Publish or update P2P Exit Node state in mesh registry and user account
     * devices
     */
    public void publishP2PNodeState(String nodeId, String nodeName, String nodeType,
            String status, String publicIp, int port,
            long bandwidthBytes, int activePeers) {
        publishP2PNodeState(nodeId, nodeName, nodeType, status, publicIp, port, bandwidthBytes, activePeers, null);
    }

    public void publishP2PNodeState(String nodeId, String nodeName, String nodeType,
            String status, String publicIp, int port,
            long bandwidthBytes, int activePeers, String pairingBundle) {
        mExecutor.execute(() -> {
            FirebaseFirestore db = getDb();
            FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
            if (db == null)
                return;

            String ownerUid = user != null ? user.getUid() : "anonymous_sentinel";

            Map<String, Object> node = new HashMap<>();
            node.put("nodeId", nodeId);
            node.put("ownerUid", ownerUid);
            node.put("uid", ownerUid);
            node.put("nodeName", nodeName);
            node.put("nodeType", nodeType != null ? nodeType : "exit_node");
            node.put("status", status != null ? status : "STANDBY");
            node.put("publicIp", publicIp != null ? publicIp : "");
            node.put("port", port);
            node.put("bandwidthBytes", bandwidthBytes);
            node.put("activePeersCount", activePeers);
            node.put("lastHeartbeat", FieldValue.serverTimestamp());
            node.put("isVerified", true);
            if (publicIp != null && !publicIp.trim().isEmpty()) {
                mLastSelfPublicIp = publicIp.trim();
            }
            String nodeCountry = resolveCountryCodeOffline(publicIp, null);
            if (isPermittedClientOrGatewayCountry(nodeCountry)) {
                node.put("countryCode", nodeCountry);
                node.put("countryName", Geolocation.getCountryName(nodeCountry));
            }

            db.collection(COL_P2P_NODES).document(nodeId)
                    .set(node, SetOptions.merge())
                    .addOnSuccessListener(unused -> Log.i(TAG, "P2P Node state updated: " + nodeId))
                    .addOnFailureListener(e -> Log.e(TAG, "P2P Node update failed: " + e.getMessage()));

            // Synchronize with user's personal hardware device inventory for same-account
            // auto-discovery
            if (user != null) {
                String myDeviceId = getDeviceId();
                Map<String, Object> devExit = new HashMap<>();
                devExit.put("isHostingExitNode", "ACTIVE".equals(status) || "STANDBY".equals(status));
                devExit.put("exitNodeId", nodeId);
                devExit.put("exitNodeName", nodeName);
                devExit.put("exitNodeStatus", status != null ? status : "STANDBY");
                devExit.put("exitNodeIp", publicIp != null ? publicIp : "");
                devExit.put("exitNodePort", port);
                if (pairingBundle != null && !pairingBundle.isEmpty()) {
                    devExit.put("pairingBundle", pairingBundle);
                }
                devExit.put("lastExitHeartbeat", FieldValue.serverTimestamp());

                db.collection(COL_USERS).document(user.getUid())
                        .collection(COL_DEVICES).document(myDeviceId)
                        .set(devExit, SetOptions.merge())
                        .addOnSuccessListener(u -> Log.d(TAG, "Device exit state synchronized to user account"))
                        .addOnFailureListener(e -> Log.w(TAG, "Device exit state sync deferred: " + e.getMessage()));
            }
        });
    }

    /**
     * Clear active P2P Exit Node state when host mode terminates
     */
    public void clearP2PNodeState() {
        mExecutor.execute(() -> {
            FirebaseFirestore db = getDb();
            FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
            if (db == null || user == null)
                return;

            String myDeviceId = getDeviceId();
            Map<String, Object> devExit = new HashMap<>();
            devExit.put("isHostingExitNode", false);
            devExit.put("exitNodeStatus", "OFFLINE");
            devExit.put("pairingBundle", "");
            devExit.put("lastExitHeartbeat", FieldValue.serverTimestamp());

            db.collection(COL_USERS).document(user.getUid())
                    .collection(COL_DEVICES).document(myDeviceId)
                    .set(devExit, SetOptions.merge());
        });
    }

    /**
     * Listens in real-time for other devices logged into the EXACT SAME KotSafe
     * account
     * that are currently hosting an Exit Node.
     *
     * Security Guarantee:
     * Strictly queries under users/{myUid}/devices. Devices owned by other accounts
     * cannot
     * be queried here, guaranteeing 100% account isolation.
     */
    public synchronized ListenerRegistration listenForSameAccountExitNodes(
            SameAccountExitNodeDiscoveryListener listener) {
        if (listener == null)
            return null;
        FirebaseFirestore db = getDb();
        FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
        if (db == null || user == null) {
            listener.onDiscoveryCleared();
            return null;
        }

        String myUid = user.getUid();
        String myDeviceId = getDeviceId();

        return db.collection(COL_USERS).document(myUid)
                .collection(COL_DEVICES)
                .whereEqualTo("isHostingExitNode", true)
                .addSnapshotListener((snapshots, error) -> {
                    if (error != null || snapshots == null || snapshots.isEmpty()) {
                        new Handler(Looper.getMainLooper()).post(listener::onDiscoveryCleared);
                        return;
                    }

                    List<DiscoveredExitNode> discovered = new ArrayList<>();
                    for (DocumentSnapshot doc : snapshots.getDocuments()) {
                        String devId = doc.getString("deviceId");
                        if (devId == null || devId.isEmpty())
                            devId = doc.getId();
                        if (myDeviceId.equals(devId)) {
                            // Skip our own hardware
                            continue;
                        }

                        String bundle = doc.getString("pairingBundle");
                        if (bundle != null && !bundle.isEmpty()) {
                            String model = doc.getString("model");
                            if (model == null || model.isEmpty()) {
                                model = doc.getString("exitNodeName");
                            }
                            if (model == null || model.isEmpty()) {
                                model = "KotSafe Device";
                            }
                            String exitIp = doc.getString("exitNodeIp");
                            String cc = doc.getString("countryCode");
                            discovered.add(new DiscoveredExitNode(devId, model, bundle, exitIp, cc));
                        }
                    }

                    Handler mainHandler = new Handler(Looper.getMainLooper());
                    if (discovered.isEmpty()) {
                        mainHandler.post(listener::onDiscoveryCleared);
                    } else {
                        DiscoveredExitNode first = discovered.get(0);
                        mainHandler.post(() -> {
                            listener.onDiscovered(first.deviceId, first.model, first.pairingBundle, first.exitIp);
                            listener.onDiscoveredAll(discovered);
                        });
                    }
                });
    }

    /**
     * Audit log for active P2P connection session
     */
    public void recordP2PSession(String sessionId, String hostUid, String nodeId, long bytesTransferred,
            String status) {
        recordP2PSession(sessionId, hostUid, nodeId, bytesTransferred, status, null, null);
    }

    public void recordP2PSession(String sessionId, String hostUid, String nodeId, long bytesTransferred,
            String status, String hostCountryCode, String hostPublicIp) {
        mExecutor.execute(() -> {
            FirebaseFirestore db = getDb();
            FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
            if (db == null || user == null || sessionId == null || sessionId.isEmpty())
                return;

            Map<String, Object> session = new HashMap<>();
            session.put("sessionId", sessionId);
            session.put("clientUid", user.getUid());
            session.put("clientDeviceId", getDeviceId());
            session.put("clientModel", (Build.MANUFACTURER + " " + Build.MODEL).trim());
            session.put("hostUid", hostUid);
            session.put("nodeId", nodeId);
            session.put("bytesTransferred", bytesTransferred);
            session.put("status", status != null ? status : "ACTIVE");
            session.put("updatedAt", FieldValue.serverTimestamp());

            String clientCc = resolveDeviceCountryCode();
            if (isPermittedClientOrGatewayCountry(clientCc)) {
                session.put("clientCountryCode", clientCc);
                session.put("clientCountryName", Geolocation.getCountryName(clientCc));
            }
            String resolvedHostCc = normalizeCountryCode(hostCountryCode);
            if (resolvedHostCc == null && hostPublicIp != null && !hostPublicIp.trim().isEmpty()) {
                resolvedHostCc = resolveCountryCodeOffline(hostPublicIp, null);
            }
            if (isPermittedClientOrGatewayCountry(resolvedHostCc)) {
                session.put("hostCountryCode", resolvedHostCc);
                session.put("hostCountryName", Geolocation.getCountryName(resolvedHostCc));
            }

            db.collection(COL_P2P_SESSIONS).document(sessionId)
                    .set(session, SetOptions.merge());
        });
    }

    /**
     * Log threat detection incident to SOC cloud telemetry
     */
    public void logSecurityThreat(String threatType, String targetIndicator, String actionTaken,
            Map<String, Object> details) {
        logSecurityThreat(threatType, targetIndicator, actionTaken, "HIGH", details);
    }

    /**
     * Log threat detection incident to SOC cloud telemetry with explicit severity.
     */
    public void logSecurityThreat(String threatType, String targetIndicator, String actionTaken, String severity,
            Map<String, Object> details) {
        mExecutor.execute(() -> {
            FirebaseFirestore db = getDb();
            if (db == null) return;
            FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
            if (user == null)
                return;

            String uid = user.getUid();
            String eventId = "evt_" + System.currentTimeMillis() + "_" + (int) (Math.random() * 10000);
            String safeThreat = (threatType != null && !threatType.trim().isEmpty()) ? threatType.trim()
                    : "Security Event";
            String safeIndicator = targetIndicator != null ? targetIndicator.trim() : "";
            String safeSeverity = (severity != null && !severity.trim().isEmpty())
                    ? severity.trim().toUpperCase(Locale.US)
                    : "HIGH";

            Map<String, Object> event = new HashMap<>();
            event.put("eventId", eventId);
            event.put("userId", uid);
            event.put("deviceId", getDeviceId());
            event.put("sourceDeviceId", getDeviceId());
            event.put("threatType", safeThreat);
            event.put("title", safeIndicator.isEmpty() ? safeThreat : (safeThreat + ": " + safeIndicator));
            event.put("targetIndicator", safeIndicator);
            event.put("actionTaken", actionTaken != null ? actionTaken : "Detected");
            event.put("severity", safeSeverity);
            event.put("sourceModel", (Build.MANUFACTURER + " " + Build.MODEL).trim());
            event.put("timestamp", FieldValue.serverTimestamp());
            String attackerIp = normalizeIpLiteral(safeIndicator);
            if (attackerIp != null) {
                event.put("attackerIp", attackerIp);
            }
            String countryCode = resolveCountryCodeOffline(safeIndicator, details);
            if (countryCode != null) {
                event.put("countryCode", countryCode);
                event.put("countryName", Geolocation.getCountryName(countryCode));
            }
            String targetCountry = resolveDeviceCountryCode();
            if (isPermittedClientOrGatewayCountry(targetCountry)) {
                event.put("targetCountryCode", targetCountry);
                event.put("targetCountryName", Geolocation.getCountryName(targetCountry));
            }
            if (details != null) {
                if (details.get("description") instanceof String) {
                    event.put("description", details.get("description"));
                }
                event.put("details", details);
            }

            db.collection(COL_SECURITY_EVENTS).document(eventId)
                    .set(event)
                    .addOnSuccessListener(unused -> Log.i(TAG, "Security threat event logged: " + safeThreat))
                    .addOnFailureListener(e -> Log.w(TAG, "Event logging failed: " + e.getMessage()));
        });
    }

    static String normalizeIpLiteral(String raw) {
        if (raw == null)
            return null;
        String s = raw.trim();
        if (s.isEmpty())
            return null;
        if (s.startsWith("[")) {
            int close = s.indexOf(']');
            if (close > 1) {
                s = s.substring(1, close);
            }
        } else {
            int firstColon = s.indexOf(':');
            int lastColon = s.lastIndexOf(':');
            if (firstColon > 0 && firstColon == lastColon) {
                String maybePort = s.substring(firstColon + 1);
                if (maybePort.matches("\\d{1,5}")) {
                    s = s.substring(0, firstColon);
                }
            }
        }
        if (IPV4_PATTERN.matcher(s).matches()) {
            return s;
        }
        if (s.contains(":") && s.matches("^[0-9a-fA-F:]+(%[a-zA-Z0-9._-]+)?$")) {
            return s;
        }
        return null;
    }

    static String normalizeCountryCode(String raw) {
        if (raw == null)
            return null;
        String upper = raw.trim().toUpperCase(Locale.US);
        if (upper.matches("^[A-Z]{2}$") && !"XX".equals(upper) && !"ZZ".equals(upper)) {
            return upper;
        }
        return null;
    }

    static boolean isPermittedClientOrGatewayCountry(String code) {
        String clean = normalizeCountryCode(code);
        return clean != null && !GeofenceAccessPolicy.isCountryRestricted(clean);
    }

    private String resolveDeviceCountryCode() {
        String selfIp = mLastSelfPublicIp;
        if (selfIp != null && !selfIp.isEmpty()) {
            String fromIp = resolveCountryCodeOffline(selfIp, null);
            if (fromIp != null)
                return fromIp;
        }
        try {
            TelephonyManager tm = (TelephonyManager) mContext.getSystemService(Context.TELEPHONY_SERVICE);
            if (tm != null) {
                String netCc = normalizeCountryCode(tm.getNetworkCountryIso());
                if (netCc != null)
                    return netCc;
                String simCc = normalizeCountryCode(tm.getSimCountryIso());
                if (simCc != null)
                    return simCc;
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    static String extractExplicitCountryCode(Map<String, Object> details) {
        if (details == null || details.isEmpty())
            return null;
        String[] keys = { "countryCode", "country_code", "geoCountryCode" };
        for (String key : keys) {
            Object v = details.get(key);
            if (v instanceof String) {
                String code = ((String) v).trim().toUpperCase(Locale.US);
                if (code.matches("^[A-Z]{2}$") && !"XX".equals(code) && !"ZZ".equals(code)) {
                    return code;
                }
            }
        }
        return null;
    }

    private synchronized String resolveCountryCodeOffline(String primaryCandidate, Map<String, Object> details) {
        String explicit = extractExplicitCountryCode(details);
        if (explicit != null)
            return explicit;
        if (!Geolocation.isCountryDbAvailable(mContext))
            return null;

        List<String> candidates = new ArrayList<>();
        if (primaryCandidate != null)
            candidates.add(primaryCandidate);
        if (details != null) {
            for (String k : new String[] { "remoteIp", "ip", "targetIp", "dstIp" }) {
                Object val = details.get(k);
                if (val instanceof String)
                    candidates.add((String) val);
            }
        }
        for (String candidate : candidates) {
            String ipLiteral = normalizeIpLiteral(candidate);
            if (ipLiteral == null)
                continue;
            try {
                if (mGeolocation == null || !mGeolocation.isCountryAvailable()) {
                    mGeolocation = new Geolocation(mContext);
                }
                if (!mGeolocation.isCountryAvailable())
                    return null;
                String code = mGeolocation.getCountryCode(InetAddress.getByName(ipLiteral));
                if (code != null) {
                    String upper = code.trim().toUpperCase(Locale.US);
                    if (upper.matches("^[A-Z]{2}$") && !"XX".equals(upper) && !"ZZ".equals(upper)) {
                        return upper;
                    }
                }
            } catch (Exception ignored) {
                // Offline lookup failure should never block event reporting
            }
        }
        return null;
    }

    /**
     * Connected Hardware & Active Session Model
     */
    public static class DeviceInfo {
        public String deviceId;
        public String ownerUid;
        public String model;
        public String osVersion;
        public String appVersion;
        public boolean isOnline;
        public long lastHeartbeat;
        public boolean isCurrentDevice;
        public boolean isProtected;
        public String statusType; // "ONLINE", "RELAY", "OFFLINE"
        public String meshStatus;
        public int threatScore;

        public DeviceInfo() {
            this.isProtected = true;
            this.statusType = "ONLINE";
            this.meshStatus = "Zero-Trust Armed (P2P Direct)";
            this.threatScore = 100;
        }

        public DeviceInfo(String deviceId, String ownerUid, String model, String osVersion,
                String appVersion, boolean isOnline, long lastHeartbeat, boolean isCurrentDevice,
                boolean isProtected, String statusType, String meshStatus, int threatScore) {
            this.deviceId = deviceId;
            this.ownerUid = ownerUid;
            this.model = model;
            this.osVersion = osVersion;
            this.appVersion = appVersion;
            this.isOnline = isOnline;
            this.lastHeartbeat = lastHeartbeat;
            this.isCurrentDevice = isCurrentDevice;
            this.isProtected = isProtected;
            this.statusType = statusType != null ? statusType : (isOnline ? "ONLINE" : "OFFLINE");
            this.meshStatus = meshStatus != null ? meshStatus : "Zero-Trust Mesh Active";
            this.threatScore = threatScore;
        }

        // Backward compatibility constructor
        public DeviceInfo(String deviceId, String ownerUid, String model, String osVersion,
                String appVersion, boolean isOnline, long lastHeartbeat, boolean isCurrentDevice) {
            this(deviceId, ownerUid, model, osVersion, appVersion, isOnline, lastHeartbeat, isCurrentDevice,
                    true, isOnline ? "ONLINE" : "OFFLINE", "Zero-Trust Armed", 100);
        }
    }

    public interface DeviceListCallback {
        void onDevicesLoaded(List<DeviceInfo> devices);

        void onError(String error);
    }

    /**
     * Build standard device info for current physical hardware
     */
    public DeviceInfo createCurrentDeviceInfo(String uid) {
        return new DeviceInfo(
                getDeviceId(),
                uid != null ? uid : "",
                Build.MANUFACTURER + " " + Build.MODEL,
                "Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")",
                BuildConfig.VERSION_NAME,
                true,
                System.currentTimeMillis(),
                true,
                true,
                "ONLINE",
                "Direct Node (Protected)",
                100);
    }

    /**
     * Query all hardware devices connected with this user account from Firestore
     */
    public void loadUserDevices(String uid, DeviceListCallback callback) {
        if (callback == null)
            return;
        mExecutor.execute(() -> {
            FirebaseFirestore db = getDb();
            if (db == null || uid == null || uid.isEmpty()) {
                List<DeviceInfo> fallback = new ArrayList<>();
                fallback.add(createCurrentDeviceInfo(uid));
                new Handler(Looper.getMainLooper()).post(() -> callback.onDevicesLoaded(fallback));
                return;
            }

            db.collection(COL_USERS).document(uid)
                    .collection(COL_DEVICES)
                    .get()
                    .addOnSuccessListener(queryDocumentSnapshots -> {
                        List<DeviceInfo> list = new ArrayList<>();
                        String currentDevId = getDeviceId();
                        boolean foundCurrent = false;

                        if (queryDocumentSnapshots != null && !queryDocumentSnapshots.isEmpty()) {
                            for (DocumentSnapshot doc : queryDocumentSnapshots.getDocuments()) {
                                String dId = doc.getString("deviceId");
                                if (dId == null || dId.isEmpty())
                                    dId = doc.getId();
                                String model = doc.getString("model");
                                String os = doc.getString("osVersion");
                                String appVer = doc.getString("appVersion");
                                Boolean online = doc.getBoolean("isOnline");
                                Boolean isProt = doc.getBoolean("isProtected");
                                String statusType = doc.getString("statusType");
                                String meshStatus = doc.getString("meshStatus");
                                Long score = doc.getLong("threatScore");
                                Timestamp ts = doc.getTimestamp("lastHeartbeat");
                                long heartbeat = ts != null ? ts.toDate().getTime() : System.currentTimeMillis();

                                boolean isCur = currentDevId.equals(dId);
                                if (isCur)
                                    foundCurrent = true;

                                DeviceInfo info = new DeviceInfo(
                                        dId,
                                        uid,
                                        model != null ? model : "KotSafe Sentinel Device",
                                        os != null ? os : ("Android " + Build.VERSION.RELEASE),
                                        appVer != null ? appVer : BuildConfig.VERSION_NAME,
                                        online != null ? online : true,
                                        heartbeat,
                                        isCur,
                                        isProt != null ? isProt : true,
                                        statusType != null ? statusType
                                                : ((online != null && online) ? "ONLINE" : "OFFLINE"),
                                        meshStatus != null ? meshStatus : "Zero-Trust Armed",
                                        score != null ? score.intValue() : 100);

                                if (isCur) {
                                    list.add(0, info);
                                } else {
                                    list.add(info);
                                }
                            }
                        }

                        // Ensure current hardware is always present at top
                        if (!foundCurrent) {
                            list.add(0, createCurrentDeviceInfo(uid));
                        }

                        // Strictly only return devices connected with this user account
                        new Handler(Looper.getMainLooper()).post(() -> callback.onDevicesLoaded(list));
                    })
                    .addOnFailureListener(e -> {
                        Log.w(TAG, "Failed to load user devices: " + e.getMessage());
                        List<DeviceInfo> fallback = new ArrayList<>();
                        fallback.add(createCurrentDeviceInfo(uid));
                        new Handler(Looper.getMainLooper()).post(() -> callback.onDevicesLoaded(fallback));
                    });
        });
    }

    /**
     * Revoke session for a specific device. Removes from Firestore
     * users/{uid}/devices/{deviceId}.
     */
    public void revokeDeviceSession(String uid, String deviceId, Runnable onSuccess,
            java.util.function.Consumer<String> onFailure) {
        mExecutor.execute(() -> {
            FirebaseFirestore db = getDb();
            if (db == null || uid == null || deviceId == null) {
                if (onSuccess != null) {
                    new Handler(Looper.getMainLooper()).post(onSuccess);
                }
                return;
            }

            db.collection(COL_USERS).document(uid)
                    .collection(COL_DEVICES).document(deviceId)
                    .delete()
                    .addOnSuccessListener(unused -> {
                        try {
                            db.collection(COL_DEVICES).document(deviceId).delete();
                        } catch (Exception ignored) {
                        }

                        Log.i(TAG, "Device session revoked successfully: " + deviceId);
                        if (onSuccess != null) {
                            new Handler(Looper.getMainLooper()).post(onSuccess);
                        }
                    })
                    .addOnFailureListener(e -> {
                        Log.e(TAG, "Failed to revoke device session: " + e.getMessage());
                        if (onFailure != null) {
                            new Handler(Looper.getMainLooper()).post(() -> onFailure.accept(e.getMessage()));
                        }
                    });
        });
    }

    /**
     * Send remote defense command to target device (e.g. REMOTE_ARM, REMOTE_DISARM,
     * REMOTE_SCAN, REMOTE_KILL_SWITCH, ISOLATE_WORKSTATION)
     */
    public void dispatchRemoteDefenseCommand(String targetDeviceId, String command, Runnable onSuccess,
            java.util.function.Consumer<String> onFailure) {
        FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
        String uid = user != null ? user.getUid() : "";
        sendRemoteDefenseCommand(uid, targetDeviceId, command, onSuccess, onFailure);
    }

    public void sendRemoteDefenseCommand(String targetDeviceId, String command, Runnable onSuccess,
            java.util.function.Consumer<String> onFailure) {
        dispatchRemoteDefenseCommand(targetDeviceId, command, onSuccess, onFailure);
    }

    public void sendRemoteDefenseCommand(String uid, String targetDeviceId, String command, Runnable onSuccess,
            java.util.function.Consumer<String> onFailure) {
        mExecutor.execute(() -> {
            FirebaseFirestore db = getDb();
            if (db == null || uid == null || targetDeviceId == null || command == null) {
                if (onFailure != null) {
                    new Handler(Looper.getMainLooper()).post(() -> onFailure.accept("Firebase not available"));
                }
                return;
            }

            Map<String, Object> cmdData = new HashMap<>();
            cmdData.put("command", command);
            cmdData.put("status", "PENDING");
            cmdData.put("issuedAt", FieldValue.serverTimestamp());
            cmdData.put("expiresAt",
                    new com.google.firebase.Timestamp(new java.util.Date(System.currentTimeMillis() + 5 * 60 * 1000L)));
            cmdData.put("issuedBy", Build.MANUFACTURER + " " + Build.MODEL);
            cmdData.put("issuedByDeviceId", getDeviceId());

            db.collection(COL_USERS).document(uid)
                    .collection(COL_DEVICES).document(targetDeviceId)
                    .collection(COL_COMMANDS).add(cmdData)
                    .addOnSuccessListener(docRef -> {
                        Log.i(TAG, "Dispatched remote defense command " + command + " to " + targetDeviceId);
                        // Optimistic state update on target device document
                        if ("REMOTE_KILL_SWITCH".equalsIgnoreCase(command)) {
                            Map<String, Object> update = new HashMap<>();
                            update.put("isProtected", false);
                            update.put("statusType", "REVOKED");
                            db.collection(COL_USERS).document(uid).collection(COL_DEVICES).document(targetDeviceId)
                                    .update(update);
                        } else if ("REMOTE_ARM".equalsIgnoreCase(command)) {
                            db.collection(COL_USERS).document(uid).collection(COL_DEVICES).document(targetDeviceId)
                                    .update("isProtected", true);
                        } else if ("REMOTE_DISARM".equalsIgnoreCase(command)) {
                            db.collection(COL_USERS).document(uid).collection(COL_DEVICES).document(targetDeviceId)
                                    .update("isProtected", false);
                        }

                        if (onSuccess != null) {
                            new Handler(Looper.getMainLooper()).post(onSuccess);
                        }
                    })
                    .addOnFailureListener(e -> {
                        Log.e(TAG, "Failed to send command: " + e.getMessage());
                        if (onFailure != null) {
                            new Handler(Looper.getMainLooper()).post(() -> onFailure.accept(e.getMessage()));
                        }
                    });
        });
    }

    /**
     * Start listening for remote defense commands directed to THIS hardware device
     */
    private final java.util.Set<String> mRunningCommands = java.util.concurrent.ConcurrentHashMap.newKeySet();

    public synchronized void startCommandListener() {
        FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
        FirebaseFirestore db = getDb();
        if (user == null || db == null)
            return;
        if (mCommandListener != null)
            return; // Already listening

        String uid = user.getUid();
        String myDeviceId = getDeviceId();

        db.collection(COL_USERS).document(uid)
                .addSnapshotListener((userSnap, err) -> {
                    if (err != null || userSnap == null || !userSnap.exists()) return;
                    Object sfObj = userSnap.get("serviceFlags");
                    boolean p2pEnabled = true;
                    boolean fmdEnabled = true;
                    boolean tiEnabled = true;
                    if (sfObj instanceof Map) {
                        Map<?, ?> sf = (Map<?, ?>) sfObj;
                        if (sf.get("p2pEnabled") instanceof Boolean) p2pEnabled = (Boolean) sf.get("p2pEnabled");
                        if (sf.get("findMyDeviceEnabled") instanceof Boolean) fmdEnabled = (Boolean) sf.get("findMyDeviceEnabled");
                        if (sf.get("threatIntelEnabled") instanceof Boolean) tiEnabled = (Boolean) sf.get("threatIntelEnabled");
                    }
                    androidx.preference.PreferenceManager.getDefaultSharedPreferences(mContext)
                            .edit()
                            .putBoolean("pref_admin_p2p_enabled", p2pEnabled)
                            .putBoolean("pref_admin_find_my_device_enabled", fmdEnabled)
                            .putBoolean("pref_admin_threat_intel_enabled", tiEnabled)
                            .apply();
                });

        db.collection(COL_USERS).document(uid)
                .collection(COL_DEVICES).document(myDeviceId)
                .addSnapshotListener((snapshot, err) -> {
                    if (err != null || snapshot == null || snapshot.getMetadata().isFromCache()) return;
                    if (!snapshot.exists()) {
                        Log.w(TAG, "Device registration removed from dashboard — signing out");
                        FirebaseAuth.getInstance().signOut();
                    }
                });

        mCommandListener = db.collection(COL_USERS).document(uid)
                .collection(COL_DEVICES).document(myDeviceId)
                .collection(COL_COMMANDS)
                .whereEqualTo("status", "PENDING")
                .addSnapshotListener((querySnapshots, e) -> {
                    if (e != null) {
                        Log.w(TAG, "Command listener error: " + e.getMessage());
                        return;
                    }
                    if (querySnapshots == null || querySnapshots.isEmpty())
                        return;

                    for (DocumentSnapshot doc : querySnapshots.getDocuments()) {
                        String cmd = doc.getString("command");
                        String cmdId = doc.getId();
                        if (cmd == null)
                            continue;

                        Log.i(TAG, "Received remote defense command: " + cmd + " (id: " + cmdId + ")");

                        com.google.firebase.Timestamp expiry = doc.getTimestamp("expiresAt");
                        if (expiry == null || expiry.toDate().getTime() < System.currentTimeMillis()) {
                            doc.getReference().update("status", "EXPIRED");
                            continue;
                        }
                        String path = doc.getReference().getPath();
                        if (!mRunningCommands.add(path))
                            continue;
                        try {
                            String previous = commandJournal().claim(path, System.currentTimeMillis());
                            if (previous != null) {
                                finishRemoteCommand(doc.getReference(),
                                        "EXECUTED".equals(previous) ? "EXECUTED" : "FAILED");
                            } else {
                                executeLocalDefenseCommand(cmd, uid, myDeviceId, doc.getReference());
                            }
                        } catch (RuntimeException unavailable) {
                            mRunningCommands.remove(path);
                            Log.w(TAG, "Remote command admission unavailable");
                        }
                    }
                });
    }

    private RemoteCommandJournal commandJournal() {
        return new RemoteCommandJournal(mContext.getSharedPreferences("remote_command_journal", Context.MODE_PRIVATE));
    }

    private void finishRemoteCommand(com.google.firebase.firestore.DocumentReference command, String status) {
        try {
            commandJournal().finish(command.getPath(), status, System.currentTimeMillis());
            command.update("status", status, "completedAt", FieldValue.serverTimestamp())
                    .addOnCompleteListener(result -> mRunningCommands.remove(command.getPath()));
        } catch (RuntimeException unavailable) {
            mRunningCommands.remove(command.getPath());
            Log.w(TAG, "Remote command result could not be saved");
        }
    }

    private void startRemoteScan(com.google.firebase.firestore.DocumentReference command) {
        String requestId = command.getPath();
        Handler handler = new Handler(Looper.getMainLooper());
        java.util.concurrent.atomic.AtomicBoolean finished = new java.util.concurrent.atomic.AtomicBoolean();
        AntivirusScanService.ScanServiceListener listener = new AntivirusScanService.ScanServiceListener() {
            public void onPhaseChanged(String phase, int progress) {
            }

            public void onFileProgress(String file, int current, int total) {
            }

            public void onScanCompleted(AntivirusScanEngine.ScanResult result) {
            }

            @Override
            public void onScanCompleted(String completedId, AntivirusScanEngine.ScanResult result) {
                if (!requestId.equals(completedId) || !finished.compareAndSet(false, true))
                    return;
                AntivirusScanService.unregisterListener(this);
                finishRemoteCommand(command, result == null ? "FAILED" : "EXECUTED");
            }
        };
        AntivirusScanService.registerListener(listener);
        handler.postDelayed(() -> {
            if (finished.compareAndSet(false, true)) {
                AntivirusScanService.unregisterListener(listener);
                finishRemoteCommand(command, "FAILED");
            }
        }, 10 * 60 * 1000L);
        try {
            AntivirusScanService.startScan(mContext, ScanModeConfig.ScanMode.QUICK, requestId);
        } catch (RuntimeException failure) {
            listener.onScanCompleted(requestId, null);
        }
    }

    private void executeLocalDefenseCommand(String cmd, String uid, String myDeviceId,
            com.google.firebase.firestore.DocumentReference command) {
        new Handler(Looper.getMainLooper()).post(() -> {
            try {
                if ("REMOTE_KILL_SWITCH".equalsIgnoreCase(cmd)) {
                    Log.w(TAG, "🚨 EXECUTING REMOTE ZERO-TRUST KILL SWITCH!");
                    // 1. Immediately terminate active VPN / SOCKS tunnel
                    if (CaptureService.isServiceActive()) {
                        CaptureService.stopService();
                    }
                    // 2. Launch full-screen LockOverlayActivity with PIN/Biometrics
                    Intent lockIntent = new Intent(mContext, LockOverlayActivity.class);
                    lockIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                    lockIntent.putExtra("reason", "Zero-Trust Kill Switch triggered remotely from account mesh");
                    mContext.startActivity(lockIntent);

                    // 3. Update device status in Firestore
                    FirebaseFirestore db = getDb();
                    if (db != null) {
                        Map<String, Object> update = new HashMap<>();
                        update.put("isProtected", false);
                        update.put("statusType", "REVOKED");
                        db.collection(COL_USERS).document(uid).collection(COL_DEVICES).document(myDeviceId)
                                .update(update);
                    }
                } else if ("REMOTE_SCAN".equalsIgnoreCase(cmd)) {
                    Log.i(TAG, "🔍 Triggering Antivirus scan via remote defense command");
                    startRemoteScan(command);
                    return; // Only the matching scan completion can acknowledge success.
                } else if ("REMOTE_DISARM".equalsIgnoreCase(cmd)) {
                    Log.i(TAG, "Stopping VPN via remote command");
                    if (CaptureService.isServiceActive()) {
                        CaptureService.stopService();
                    }
                } else if (cmd.toUpperCase(java.util.Locale.ROOT).startsWith("FIND_")
                        && !androidx.preference.PreferenceManager.getDefaultSharedPreferences(mContext)
                                .getBoolean("pref_admin_find_my_device_enabled", true)) {
                    throw new IllegalStateException("Find My Device is disabled by administrator.");
                } else if ("FIND_LOCATE".equalsIgnoreCase(cmd)) {
                    Log.i(TAG, "Find My Device: requesting fresh device location");
                    FirebaseFirestore fdb = getDb();
                    if (fdb != null && uid != null && myDeviceId != null) {
                        FindMyDeviceHelper.requestFreshLocationAndReport(mContext, payload ->
                                fdb.collection(COL_USERS).document(uid).collection(COL_DEVICES).document(myDeviceId)
                                        .update("findMyDevice", payload));
                    }
                } else if ("FIND_RING".equalsIgnoreCase(cmd)) {
                    Log.i(TAG, "Find My Device: playing alarm ringtone");
                    FindMyDeviceHelper.playRingSound(mContext);
                } else if ("FIND_STOP_RING".equalsIgnoreCase(cmd)) {
                    Log.i(TAG, "Find My Device: stopping alarm ringtone");
                    FindMyDeviceHelper.stopRingSound();
                } else if ("FIND_LOCK".equalsIgnoreCase(cmd)) {
                    Log.i(TAG, "Find My Device: locking device");
                    FindMyDeviceHelper.lockDevice(mContext);
                } else {
                    throw new IllegalStateException("This remote command requires local user confirmation.");
                }
                finishRemoteCommand(command, "EXECUTED");
            } catch (Exception ex) {
                Log.e(TAG, "Failed executing defense command " + cmd + ": " + ex.getMessage());
                finishRemoteCommand(command, "FAILED");
            }
        });
    }

    /**
     * Listen for new devices registered to the same account and trigger security
     * notification
     */
    public synchronized void startNewDeviceLoginListener() {
        FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
        FirebaseFirestore db = getDb();
        if (user == null || db == null)
            return;
        if (mDeviceLoginListener != null)
            return; // Already listening

        String uid = user.getUid();
        String myDeviceId = getDeviceId();
        mLoginListenerStartTime = System.currentTimeMillis();

        mDeviceLoginListener = db.collection(COL_USERS).document(uid)
                .collection(COL_DEVICES)
                .addSnapshotListener((querySnapshots, e) -> {
                    if (e != null) {
                        Log.w(TAG, "Device login listener error: " + e.getMessage());
                        return;
                    }
                    if (querySnapshots == null)
                        return;

                    for (DocumentChange dc : querySnapshots.getDocumentChanges()) {
                        if (dc.getType() == DocumentChange.Type.ADDED) {
                            DocumentSnapshot doc = dc.getDocument();
                            String devId = doc.getString("deviceId");
                            if (devId == null || devId.isEmpty())
                                devId = doc.getId();

                            // Skip our own device
                            if (myDeviceId.equals(devId))
                                continue;

                            // Check heartbeat/creation time to only alert on new registrations
                            Timestamp ts = doc.getTimestamp("lastHeartbeat");
                            long docTime = ts != null ? ts.toDate().getTime() : 0;
                            if (docTime > 0 && (docTime >= mLoginListenerStartTime - 30_000L)) {
                                String model = doc.getString("model");
                                String os = doc.getString("osVersion");
                                String ip = doc.getString("publicIp");
                                SecurityNotificationHub.getInstance(mContext)
                                        .postDeviceLoginAlert(model, os, ip);
                            }
                        }
                    }
                });
    }

    /**
     * Listen for remote security events emitted by enrolled workstations (Desktop
     * EDR)
     * and present actionable quarantine push notifications to the mobile operator.
     */
    public synchronized void startRemoteSocAlertListener() {
        FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
        FirebaseFirestore db = getDb();
        if (user == null || db == null)
            return;
        if (mRemoteSocListener != null)
            return; // Already listening

        String uid = user.getUid();
        String myDeviceId = getDeviceId();
        mSocListenerStartTime = System.currentTimeMillis();

        mRemoteSocListener = db.collection(COL_USERS).document(uid)
                .collection(COL_SECURITY_EVENTS)
                .whereEqualTo("status", "ACTIVE")
                .addSnapshotListener((querySnapshots, e) -> {
                    if (e != null) {
                        Log.w(TAG, "SOC alert listener error: " + e.getMessage());
                        return;
                    }
                    if (querySnapshots == null)
                        return;

                    for (DocumentChange dc : querySnapshots.getDocumentChanges()) {
                        if (dc.getType() == DocumentChange.Type.ADDED) {
                            DocumentSnapshot doc = dc.getDocument();
                            String sourceDeviceId = doc.getString("sourceDeviceId");
                            if (myDeviceId.equals(sourceDeviceId))
                                continue;

                            String severity = doc.getString("severity");
                            if ("HIGH".equalsIgnoreCase(severity) || "CRITICAL".equalsIgnoreCase(severity)) {
                                Timestamp ts = doc.getTimestamp("timestamp");
                                long eventTime = ts != null ? ts.toDate().getTime() : 0;
                                if (eventTime > 0 && eventTime < (mSocListenerStartTime - 60_000L)) {
                                    continue; // Skip stale historical events
                                }

                                String workstationName = doc.getString("sourceModel");
                                String title = doc.getString("title");
                                String description = doc.getString("description");
                                SecurityNotificationHub.getInstance(mContext)
                                        .postRemoteSocThreatAlert(
                                                workstationName != null ? workstationName : "KotSafe Workstation",
                                                sourceDeviceId != null ? sourceDeviceId : "",
                                                title != null ? title : "Suspicious EDR Anomaly",
                                                description != null ? description
                                                        : "Threat detected by Desktop Sentinel");
                            }
                        }
                    }
                });
    }

    /**
     * Cross-Device Firewall Rule Synchronizer
     */
    public void syncFirewallRule(String target, String ruleType, String action, String category) {
        mExecutor.execute(() -> {
            FirebaseFirestore db = getDb();
            if (db == null || target == null) return;
            FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
            if (user == null)
                return;

            String uid = user.getUid();
            String ruleId = target.replace('/', '_').replace('.', '_');

            Map<String, Object> ruleData = new HashMap<>();
            ruleData.put("ruleId", ruleId);
            ruleData.put("target", target);
            ruleData.put("type", ruleType != null ? ruleType : "DOMAIN_BLOCK");
            ruleData.put("action", action != null ? action : "DROP");
            ruleData.put("threatCategory", category != null ? category : "Zero-Trust Sync");
            ruleData.put("originDeviceId", getDeviceId());
            ruleData.put("timestamp", FieldValue.serverTimestamp());
            ruleData.put("enabled", true);

            db.collection(COL_USERS).document(uid)
                    .collection(COL_RULES).document(ruleId)
                    .set(ruleData, SetOptions.merge())
                    .addOnSuccessListener(unused -> Log.i(TAG, "Cross-device rule synced: " + target))
                    .addOnFailureListener(e -> Log.w(TAG, "Failed syncing rule: " + e.getMessage()));
        });
    }

    /**
     * Listen for rules synced from other mesh devices (Desktop / Extension / other
     * phones)
     * and enforce them locally via SecurityBlocklistManager.
     */
    public synchronized void startCrossDeviceRuleSyncListener() {
        FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
        FirebaseFirestore db = getDb();
        if (user == null || db == null)
            return;
        if (mRulesListener != null)
            return; // Already listening

        String uid = user.getUid();
        String myDeviceId = getDeviceId();

        mRulesListener = db.collection(COL_USERS).document(uid)
                .collection(COL_RULES)
                .addSnapshotListener((querySnapshots, e) -> {
                    if (e != null) {
                        Log.w(TAG, "Rules sync listener error: " + e.getMessage());
                        return;
                    }
                    if (querySnapshots == null)
                        return;

                    for (DocumentChange dc : querySnapshots.getDocumentChanges()) {
                        DocumentSnapshot doc = dc.getDocument();
                        String origin = doc.getString("originDeviceId");
                        // Do not re-process rules originating from this device
                        if (myDeviceId.equals(origin))
                            continue;
                        // Website mirrors are never incrementally unblocked: the canonical policy
                        // listener reconciles them.
                        if (origin == null || "web-dashboard".equals(origin))
                            continue;

                        String target = doc.getString("target");
                        String type = doc.getString("type");
                        String action = doc.getString("action");
                        String category = doc.getString("threatCategory");
                        Boolean enabled = doc.getBoolean("enabled");

                        if (target == null || target.isEmpty())
                            continue;

                        SecurityBlocklistManager blm = SecurityBlocklistManager.getInstance(mContext);
                        if (dc.getType() == DocumentChange.Type.REMOVED || (enabled != null && !enabled)) {
                            Log.i(TAG, "Cross-device rule removed: " + target);
                            blm.unblock(target);
                        } else if (dc.getType() == DocumentChange.Type.ADDED
                                || dc.getType() == DocumentChange.Type.MODIFIED) {
                            if ("DROP".equalsIgnoreCase(action) || "BLOCK".equalsIgnoreCase(action)) {
                                String reason = "Blocked by user";
                                if (category != null && !category.isEmpty()
                                        && !category.equalsIgnoreCase("Custom Rule")) {
                                    reason = "Blocked by user (" + category + ")";
                                }
                                String source = "Mesh:" + (origin != null ? origin : "Web Dashboard");
                                if ("IP_BLOCK".equalsIgnoreCase(type)) {
                                    blm.blockIp(target, reason, source);
                                } else {
                                    blm.blockDomain(target, reason, source);
                                }
                                Log.i(TAG, "Cross-device rule applied locally: " + target + " [" + type + "]");
                            } else if ("ALLOW".equalsIgnoreCase(action)) {
                                blm.unblock(target);
                            }
                        }
                    }
                });

        // One authoritative, atomic dashboard snapshot. Acknowledge only after local
        // application.
        mDashboardPolicyListener = db.collection(COL_USERS).document(uid).addSnapshotListener((doc, error) -> {
            if (error != null || doc == null || !doc.exists())
                return;
            Object schema = doc.get("policySchemaVersion");
            if (!(schema instanceof Number) || ((Number) schema).intValue() != 2)
                return;
            Object raw = doc.get("cloudFirewallRules");
            String version = doc.getString("rulesVersion");
            if (!(raw instanceof List) || version == null || version.isEmpty())
                return;
            mExecutor.execute(() -> {
                FirebaseUser active = FirebaseAuth.getInstance().getCurrentUser();
                if (active == null || !uid.equals(active.getUid()))
                    return;
                Map<String, Object> acknowledgement = new HashMap<>();
                acknowledgement.put("version", version);
                try {
                    int count = DashboardPolicyStore.apply(mContext, uid, (List<?>) raw);
                    acknowledgement.put("status", "applied");
                    acknowledgement.put("ruleCount", count);
                    acknowledgement.put("appliedAt", FieldValue.serverTimestamp());
                } catch (Exception invalid) {
                    acknowledgement.put("status", "failed");
                }
                Map<String, Object> update = new HashMap<>();
                update.put("policySync", acknowledgement);
                db.collection(COL_USERS).document(uid).collection(COL_DEVICES).document(myDeviceId).set(update,
                        SetOptions.merge());
            });
        });
    }

    public synchronized void stopAllMeshListeners() {
        if (mDashboardPolicyListener != null) {
            mDashboardPolicyListener.remove();
            mDashboardPolicyListener = null;
        }
        if (mCommandListener != null) {
            mCommandListener.remove();
            mCommandListener = null;
        }
        if (mDeviceLoginListener != null) {
            mDeviceLoginListener.remove();
            mDeviceLoginListener = null;
        }
        if (mRulesListener != null) {
            mRulesListener.remove();
            mRulesListener = null;
        }
    }
}
