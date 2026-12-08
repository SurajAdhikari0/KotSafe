package com.kotsafe.security.model;

import android.Manifest;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.location.Location;
import android.location.LocationManager;
import android.media.AudioAttributes;
import android.media.Ringtone;
import android.media.RingtoneManager;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.BatteryManager;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import androidx.core.content.ContextCompat;
import androidx.preference.PreferenceManager;

import java.util.HashMap;
import java.util.Map;

/**
 * Helper for KotSafe Find My Device: opt-in location/battery/network reporting,
 * remote ring (alarm audio), and remote screen lock.
 */
public final class FindMyDeviceHelper {
    private static final String TAG = "FindMyDeviceHelper";
    public static final String PREF_FIND_MY_DEVICE = "pref_find_my_device";

    private FindMyDeviceHelper() {}

    public static boolean isEnabled(Context context) {
        if (context == null) return false;
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context.getApplicationContext());
        return prefs.getBoolean(PREF_FIND_MY_DEVICE, false);
    }

    public static void setEnabled(Context context, boolean enabled) {
        if (context == null) return;
        PreferenceManager.getDefaultSharedPreferences(context.getApplicationContext())
                .edit()
                .putBoolean(PREF_FIND_MY_DEVICE, enabled)
                .apply();
    }

    public static Map<String, Object> buildStatusPayload(Context context) {
        Map<String, Object> payload = new HashMap<>();
        boolean enabled = isEnabled(context);
        payload.put("enabled", enabled);
        payload.put("batteryPct", getBatteryPercent(context));
        payload.put("networkType", getNetworkType(context));
        payload.put("updatedAt", System.currentTimeMillis());

        if (!enabled || context == null) {
            return payload;
        }

        boolean hasFine = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
        boolean hasCoarse = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_COARSE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
        if (!hasFine && !hasCoarse) {
            payload.put("locationPermission", false);
            return payload;
        }

        payload.put("locationPermission", true);
        try {
            LocationManager lm = (LocationManager) context.getSystemService(Context.LOCATION_SERVICE);
            if (lm != null) {
                Location best = null;
                for (String provider : lm.getProviders(true)) {
                    Location loc = lm.getLastKnownLocation(provider);
                    if (loc != null && (best == null || loc.getTime() > best.getTime())) {
                        best = loc;
                    }
                }
                if (best != null) {
                    payload.put("lat", best.getLatitude());
                    payload.put("lon", best.getLongitude());
                    payload.put("accuracyMeters", best.getAccuracy());
                    payload.put("locationTime", best.getTime());
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to read last known location: " + e.getMessage());
        }
        return payload;
    }

    public static void requestFreshLocationAndReport(Context context, java.util.function.Consumer<Map<String, Object>> onReady) {
        if (context == null || onReady == null) return;
        Map<String, Object> immediate = buildStatusPayload(context);
        onReady.accept(immediate);
        if (!isEnabled(context)) return;
        boolean hasFine = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
        boolean hasCoarse = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_COARSE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
        if (!hasFine && !hasCoarse) return;
        try {
            LocationManager lm = (LocationManager) context.getSystemService(Context.LOCATION_SERVICE);
            if (lm == null) return;
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
                for (String p : new String[]{LocationManager.NETWORK_PROVIDER, LocationManager.GPS_PROVIDER}) {
                    if (!lm.isProviderEnabled(p)) continue;
                    lm.getCurrentLocation(p, null, ContextCompat.getMainExecutor(context), loc -> {
                        if (loc != null) {
                            Map<String, Object> updated = buildStatusPayload(context);
                            updated.put("lat", loc.getLatitude());
                            updated.put("lon", loc.getLongitude());
                            updated.put("accuracyMeters", loc.getAccuracy());
                            updated.put("locationTime", loc.getTime());
                            onReady.accept(updated);
                        }
                    });
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Fresh location request failed: " + e.getMessage());
        }
    }

    public static int getBatteryPercent(Context context) {
        if (context == null) return -1;
        try {
            Intent status = context.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (status == null) return -1;
            int level = status.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = status.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
            if (level < 0 || scale <= 0) return -1;
            return Math.round((level * 100f) / scale);
        } catch (Exception e) {
            return -1;
        }
    }

    public static String getNetworkType(Context context) {
        if (context == null) return "Unknown";
        try {
            ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return "Unknown";
            NetworkCapabilities caps = cm.getNetworkCapabilities(cm.getActiveNetwork());
            if (caps == null) return "Offline";
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                android.net.wifi.WifiManager wm = (android.net.wifi.WifiManager)
                        context.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
                String ssid = null;
                String ip = null;
                if (wm != null && wm.getConnectionInfo() != null) {
                    int ipInt = wm.getConnectionInfo().getIpAddress();
                    if (ipInt != 0) {
                        ip = android.text.format.Formatter.formatIpAddress(ipInt);
                    }
                    if (ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION)
                            == PackageManager.PERMISSION_GRANTED) {
                        String rawSsid = wm.getConnectionInfo().getSSID();
                        if (rawSsid != null) {
                            rawSsid = rawSsid.replaceAll("^\"|\"$", "");
                            if (!rawSsid.isEmpty() && !"<unknown ssid>".equalsIgnoreCase(rawSsid)) {
                                ssid = rawSsid;
                            }
                        }
                    }
                }
                if (ssid != null && ip != null) return "Wi-Fi (" + ssid + ", " + ip + ")";
                if (ssid != null) return "Wi-Fi (" + ssid + ")";
                if (ip != null) return "Wi-Fi (" + ip + ")";
                return "Wi-Fi";
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "Cellular";
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return "Ethernet";
            return "Connected";
        } catch (Exception e) {
            return "Unknown";
        }
    }

    private static android.media.Ringtone sActiveRingtone;
    private static final Handler sRingHandler = new Handler(Looper.getMainLooper());
    private static final Runnable sStopRingRunnable = FindMyDeviceHelper::stopRingSound;

    public static void playRingSound(Context context) {
        if (context == null) return;
        try {
            stopRingSound();
            android.media.AudioManager am = (android.media.AudioManager) context.getSystemService(Context.AUDIO_SERVICE);
            if (am != null) {
                int maxVol = am.getStreamMaxVolume(android.media.AudioManager.STREAM_ALARM);
                am.setStreamVolume(android.media.AudioManager.STREAM_ALARM, maxVol, 0);
            }
            Uri alarmUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM);
            if (alarmUri == null) {
                alarmUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE);
            }
            Ringtone ringtone = RingtoneManager.getRingtone(context.getApplicationContext(), alarmUri);
            if (ringtone == null) return;
            ringtone.setAudioAttributes(new AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_ALARM)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build());
            sActiveRingtone = ringtone;
            ringtone.play();
            sRingHandler.postDelayed(sStopRingRunnable, 180_000L);
        } catch (Exception e) {
            Log.w(TAG, "Failed to play Find My Device ring: " + e.getMessage());
        }
    }

    public static void stopRingSound() {
        sRingHandler.removeCallbacks(sStopRingRunnable);
        if (sActiveRingtone != null) {
            try {
                if (sActiveRingtone.isPlaying()) sActiveRingtone.stop();
            } catch (Exception ignored) {}
            sActiveRingtone = null;
        }
    }

    public static boolean lockDevice(Context context) {
        if (context == null) return false;
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm != null && dpm.isAdminActive(new android.content.ComponentName(
                    context.getPackageName(),
                    context.getPackageName() + ".receivers.KotSafeDeviceAdminReceiver"))) {
                dpm.lockNow();
                return true;
            }
        } catch (Exception e) {
            Log.w(TAG, "Device lock skipped: " + e.getMessage());
        }
        return false;
    }
}
