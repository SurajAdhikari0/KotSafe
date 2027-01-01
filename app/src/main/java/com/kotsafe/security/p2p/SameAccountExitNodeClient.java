package com.kotsafe.security.p2p;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;

import androidx.preference.PreferenceManager;

import com.google.android.gms.tasks.Tasks;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.kotsafe.security.Log;
import com.kotsafe.security.model.backend.BackendProviderFactory;

import org.json.JSONObject;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Registers or removes an opted-in exit node on the account backend so devices
 * signed into the same verified Firebase account can claim it without a QR code.
 * Never logs pairing bundles or bearer tokens.
 */
public final class SameAccountExitNodeClient {
    private static final String TAG = "SameAcctExitNode";
    private static final String API_BASE = "https://kotsafe.com/api/v1/me/exit-nodes";
    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();

    private SameAccountExitNodeClient() {}

    public static String normalizeCountryCode(String raw) {
        if (raw == null) return "";
        String clean = raw.trim().toUpperCase(Locale.ROOT);
        return clean.matches("[A-Z]{2}") ? clean : "";
    }

    public static JSONObject buildRegisterPayload(String deviceUid,
                                                  String deviceName,
                                                  String countryCode,
                                                  String controlUrl,
                                                  boolean allowSameAccount,
                                                  String pairingBundle) throws Exception {
        String cleanUid = deviceUid == null ? "" : deviceUid.trim();
        if (!cleanUid.matches("[A-Za-z0-9._:-]{8,128}")) {
            throw new IllegalArgumentException("Invalid device UID");
        }
        String cleanName = deviceName == null || deviceName.trim().isEmpty()
                ? "KotSafe Exit Node"
                : deviceName.trim();
        if (cleanName.length() > 100) cleanName = cleanName.substring(0, 100);
        String cleanControl = controlUrl == null || controlUrl.trim().isEmpty()
                ? "https://relay.kotsafe.com"
                : controlUrl.trim();
        while (cleanControl.endsWith("/")) {
            cleanControl = cleanControl.substring(0, cleanControl.length() - 1);
        }

        JSONObject body = new JSONObject()
                .put("device_uid", cleanUid)
                .put("name", cleanName)
                .put("country_code", normalizeCountryCode(countryCode))
                .put("control_url", cleanControl)
                .put("allow_same_account", allowSameAccount);

        if (allowSameAccount) {
            if (pairingBundle == null || !pairingBundle.startsWith("kotsafe-gateway://pair?")) {
                throw new IllegalArgumentException("Valid pairing bundle is required");
            }
            body.put("pairing_bundle", pairingBundle);
        }
        return body;
    }

    public static void syncIfOptedInAsync(Context context, String pairingBundle) {
        if (context == null) return;
        Context app = context.getApplicationContext();
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(app);
        if (!prefs.getBoolean(GatewayPreferenceKeys.HOST_ALLOW_SAME_ACCOUNT, false)) {
            return;
        }
        String controlUrl = BackendProviderFactory.getEffectiveControlUrl(app);
        String country = prefs.getString("p2p_last_egress_country", "");
        syncAsync(app, true, pairingBundle, controlUrl, country);
    }

    public static void syncAsync(Context context,
                                 boolean allowSameAccount,
                                 String pairingBundle,
                                 String controlUrl,
                                 String countryCode) {
        if (context == null) return;
        Context app = context.getApplicationContext();
        EXECUTOR.execute(() -> {
            HttpURLConnection conn = null;
            try {
                FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
                if (user == null) return;
                String idToken = Tasks.await(user.getIdToken(false), 15, TimeUnit.SECONDS).getToken();
                if (idToken == null || idToken.isEmpty()) return;

                String deviceUid = P2PLicenseManager.getInstance(app).getOrCreateDeviceId();
                String modelName = ((Build.MANUFACTURER != null ? Build.MANUFACTURER + " " : "")
                        + (Build.MODEL != null ? Build.MODEL : "Android")).trim();
                JSONObject payload = buildRegisterPayload(
                        deviceUid, modelName, countryCode, controlUrl, allowSameAccount, pairingBundle);

                conn = (HttpURLConnection) new URL(API_BASE + "/register").openConnection();
                conn.setRequestMethod("POST");
                conn.setConnectTimeout(10000);
                conn.setReadTimeout(10000);
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json");
                conn.setRequestProperty("Accept", "application/json");
                conn.setRequestProperty("Authorization", "Bearer " + idToken);
                conn.setRequestProperty("X-KotSafe-Device-Id", deviceUid);
                try (OutputStream out = conn.getOutputStream()) {
                    out.write(payload.toString().getBytes(StandardCharsets.UTF_8));
                }
                int code = conn.getResponseCode();
                if (code < 200 || code >= 300) {
                    Log.w(TAG, "Exit node sync failed (HTTP " + code + ")");
                }
            } catch (Exception e) {
                Log.w(TAG, "Exit node sync skipped: " + e.getClass().getSimpleName());
            } finally {
                if (conn != null) conn.disconnect();
            }
        });
    }

    public static void removeAsync(Context context) {
        if (context == null) return;
        Context app = context.getApplicationContext();
        EXECUTOR.execute(() -> {
            HttpURLConnection conn = null;
            try {
                FirebaseUser user = FirebaseAuth.getInstance().getCurrentUser();
                if (user == null) return;
                String idToken = Tasks.await(user.getIdToken(false), 15, TimeUnit.SECONDS).getToken();
                if (idToken == null || idToken.isEmpty()) return;

                String deviceUid = P2PLicenseManager.getInstance(app).getOrCreateDeviceId();
                String encodedUid = URLEncoder.encode(deviceUid, "UTF-8");
                conn = (HttpURLConnection) new URL(API_BASE + "/" + encodedUid).openConnection();
                conn.setRequestMethod("DELETE");
                conn.setConnectTimeout(10000);
                conn.setReadTimeout(10000);
                conn.setRequestProperty("Accept", "application/json");
                conn.setRequestProperty("Authorization", "Bearer " + idToken);
                conn.setRequestProperty("X-KotSafe-Device-Id", deviceUid);
                int code = conn.getResponseCode();
                if (code < 200 || code >= 300) {
                    Log.w(TAG, "Exit node remove failed (HTTP " + code + ")");
                }
            } catch (Exception e) {
                Log.w(TAG, "Exit node remove skipped: " + e.getClass().getSimpleName());
            } finally {
                if (conn != null) conn.disconnect();
            }
        });
    }
}
