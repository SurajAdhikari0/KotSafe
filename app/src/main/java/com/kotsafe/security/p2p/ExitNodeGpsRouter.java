/*
 * This file is part of KotSafe.
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.p2p;

import android.app.AppOpsManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.location.Criteria;
import android.location.Location;
import android.location.LocationManager;
import android.os.Build;
import android.os.SystemClock;

import androidx.preference.PreferenceManager;

import com.kotsafe.security.BuildConfig;
import com.kotsafe.security.CaptureService;
import com.kotsafe.security.Log;

/**
 * ExitNodeGpsRouter — Full-Power Edition GPS Geo-Matching & Anti-Tracking Router.
 *
 * Intercepts Android OS Location Framework via Android Mock Location Provider test hooks.
 * Injects genuine physical GPS coordinates streamed from the paired Exit Node into
 * {@link LocationManager#GPS_PROVIDER} and {@link LocationManager#NETWORK_PROVIDER}.
 *
 * When any other app on the client phone queries location, the Android OS delivers
 * the Exit Node's coordinates instead of the client's physical location.
 *
 * Active ONLY in the Full-Power edition (disabled in standard builds for Play Store compliance).
 */
public final class ExitNodeGpsRouter {

    private static final String TAG = "ExitNodeGpsRouter";
    public static final String PREF_ROUTE_EXIT_NODE_GPS = "pref_p2p_route_exit_node_gps";

    private static volatile ExitNodeGpsRouter sInstance;

    private final Context mContext;
    private final SharedPreferences mPrefs;
    private final LocationManager mLocationManager;
    private volatile boolean mIsActive = false;
    private volatile Location mLastRoutedLocation = null;

    public static ExitNodeGpsRouter getInstance() {
        if (sInstance == null) {
            try {
                CaptureService cs = CaptureService.requireInstance();
                if (cs != null) {
                    return getInstance(cs);
                }
            } catch (Exception ignored) {}
        }
        return sInstance;
    }

    public static ExitNodeGpsRouter getInstance(Context context) {
        if (sInstance == null) {
            synchronized (ExitNodeGpsRouter.class) {
                if (sInstance == null) {
                    sInstance = new ExitNodeGpsRouter(context.getApplicationContext());
                }
            }
        }
        return sInstance;
    }

    private ExitNodeGpsRouter(Context context) {
        mContext = context;
        mPrefs = PreferenceManager.getDefaultSharedPreferences(context);
        mLocationManager = (LocationManager) context.getSystemService(Context.LOCATION_SERVICE);
    }

    /**
     * Checks if running under the Full-Power edition.
     */
    public static boolean isFullPowerEdition() {
        return "fullPower".equalsIgnoreCase(BuildConfig.FLAVOR);
    }

    /**
     * Checks if the user has enabled Exit Node GPS Routing.
     */
    public boolean isGpsRoutingEnabled() {
        return isFullPowerEdition() && mPrefs.getBoolean(PREF_ROUTE_EXIT_NODE_GPS, false);
    }

    /**
     * Checks if KotSafe has been selected as the Mock Location App in Android Developer Options.
     */
    public boolean isMockLocationGranted() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                AppOpsManager appOps = (AppOpsManager) mContext.getSystemService(Context.APP_OPS_SERVICE);
                if (appOps != null) {
                    int mode = appOps.checkOpNoThrow(
                            AppOpsManager.OPSTR_MOCK_LOCATION,
                            android.os.Process.myUid(),
                            mContext.getPackageName()
                    );
                    return mode == AppOpsManager.MODE_ALLOWED;
                }
            } catch (Exception e) {
                Log.d(TAG, "checkOpNoThrow mock location error: " + e.getMessage());
            }
        }
        return false;
    }

    /**
     * Registers test providers for GPS and Network location spoofing.
     */
    public synchronized boolean startMockLocationProvider() {
        if (!isFullPowerEdition()) return false;
        if (!isMockLocationGranted()) {
            Log.w(TAG, "startMockLocationProvider aborted: KotSafe not selected as Mock Location app in Developer Options");
            return false;
        }
        if (mIsActive) return true;
        if (mLocationManager == null) return false;

        try {
            // Register GPS Provider test hook
            try {
                mLocationManager.addTestProvider(
                        LocationManager.GPS_PROVIDER,
                        false, false, false, false, true, true, true,
                        Criteria.POWER_LOW, Criteria.ACCURACY_FINE
                );
            } catch (IllegalArgumentException ignored) {}
            mLocationManager.setTestProviderEnabled(LocationManager.GPS_PROVIDER, true);

            // Register Network Provider test hook
            try {
                mLocationManager.addTestProvider(
                        LocationManager.NETWORK_PROVIDER,
                        false, false, false, false, true, true, true,
                        Criteria.POWER_LOW, Criteria.ACCURACY_COARSE
                );
            } catch (IllegalArgumentException ignored) {}
            mLocationManager.setTestProviderEnabled(LocationManager.NETWORK_PROVIDER, true);

            mIsActive = true;
            Log.i(TAG, "ExitNodeGpsRouter test providers registered successfully");
            return true;
        } catch (SecurityException se) {
            Log.w(TAG, "Mock location not permitted: " + se.getMessage());
            mIsActive = false;
            return false;
        } catch (Exception e) {
            Log.e(TAG, "Failed to start mock location provider: " + e.getMessage());
            mIsActive = false;
            return false;
        }
    }

    /**
     * Safely unregisters test providers and restores standard Android hardware GPS.
     */
    public synchronized void stopMockLocationProvider() {
        if (!mIsActive || mLocationManager == null) return;
        try {
            mLocationManager.clearTestProviderEnabled(LocationManager.GPS_PROVIDER);
            mLocationManager.removeTestProvider(LocationManager.GPS_PROVIDER);
        } catch (Exception ignored) {}

        try {
            mLocationManager.clearTestProviderEnabled(LocationManager.NETWORK_PROVIDER);
            mLocationManager.removeTestProvider(LocationManager.NETWORK_PROVIDER);
        } catch (Exception ignored) {}

        mIsActive = false;
        mLastRoutedLocation = null;
        Log.i(TAG, "ExitNodeGpsRouter test providers removed");
    }

    /**
     * Injects Exit Node GPS coordinates into the Android Location Framework.
     */
    public synchronized void onExitNodeGpsReceived(double lat, double lng, double alt, float acc, float speed, float bearing, long time) {
        if (!isFullPowerEdition() || !isGpsRoutingEnabled()) {
            if (mIsActive) stopMockLocationProvider();
            return;
        }

        if (!mIsActive) {
            boolean started = startMockLocationProvider();
            if (!started) return;
        }

        try {
            long nowRealtime = SystemClock.elapsedRealtimeNanos();
            long nowTime = time > 0 ? time : System.currentTimeMillis();

            // 1. Inject GPS_PROVIDER location
            Location gpsLoc = new Location(LocationManager.GPS_PROVIDER);
            gpsLoc.setLatitude(lat);
            gpsLoc.setLongitude(lng);
            gpsLoc.setAltitude(alt);
            gpsLoc.setAccuracy(acc > 0 ? acc : 5.0f);
            gpsLoc.setSpeed(speed);
            gpsLoc.setBearing(bearing);
            gpsLoc.setTime(nowTime);
            gpsLoc.setElapsedRealtimeNanos(nowRealtime);
            mLocationManager.setTestProviderLocation(LocationManager.GPS_PROVIDER, gpsLoc);

            // 2. Inject NETWORK_PROVIDER location
            Location netLoc = new Location(LocationManager.NETWORK_PROVIDER);
            netLoc.setLatitude(lat);
            netLoc.setLongitude(lng);
            netLoc.setAltitude(alt);
            netLoc.setAccuracy(acc > 0 ? acc : 15.0f);
            netLoc.setSpeed(speed);
            netLoc.setBearing(bearing);
            netLoc.setTime(nowTime);
            netLoc.setElapsedRealtimeNanos(nowRealtime);
            mLocationManager.setTestProviderLocation(LocationManager.NETWORK_PROVIDER, netLoc);

            mLastRoutedLocation = gpsLoc;
            Log.d(TAG, "Injected Exit Node GPS location: (" + lat + ", " + lng + ") acc=" + acc + "m");
        } catch (Exception e) {
            Log.w(TAG, "Error injecting Exit Node GPS coordinates: " + e.getMessage());
        }
    }

    public boolean isActive() {
        return mIsActive;
    }

    public Location getLastRoutedLocation() {
        return mLastRoutedLocation;
    }
}
