/*
 * KotSafe - Regional Jurisdiction & Geofence Access Policy
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.model;

import android.app.Activity;
import android.content.Context;
import android.os.Build;
import android.telephony.TelephonyManager;
import android.text.TextUtils;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;

import com.kotsafe.security.Log;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Enforces regional jurisdiction compliance, geofencing guards, and country affinity.
 * Strictly restricts service access, account authentication, and P2P mesh hosting for
 * prohibited jurisdictions (Pakistan, Bangladesh, China, Afghanistan), while permitting
 * India, United States, European Union, and affluent Gulf regions (UAE, Qatar, Saudi Arabia, Kuwait).
 */
public final class GeofenceAccessPolicy {
    private static final String TAG = "GeofenceAccessPolicy";

    // Strictly prohibited country codes (ISO 3166-1 alpha-2)
    public static final Set<String> RESTRICTED_COUNTRY_CODES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("PK", "BD", "CN", "AF"))
    );

    // Strictly prohibited international telephone dial prefixes
    public static final Set<String> RESTRICTED_PHONE_PREFIXES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("+92", "+880", "+86", "+93", "92", "880", "86", "93"))
    );

    // Strictly prohibited top-level domain extensions for account registration
    public static final Set<String> RESTRICTED_TLDS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(".pk", ".bd", ".cn", ".af"))
    );

    // Affluent Gulf / Middle Eastern country codes explicitly permitted alongside global tiers
    public static final Set<String> PERMITTED_GULF_CODES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("AE", "QA", "SA", "KW", "BH", "OM"))
    );

    private GeofenceAccessPolicy() {}

    /**
     * Checks if the given 2-letter ISO country code is restricted.
     */
    public static boolean isCountryRestricted(@Nullable String countryCode) {
        if (countryCode == null) return false;
        String clean = countryCode.trim().toUpperCase(Locale.ROOT);
        return RESTRICTED_COUNTRY_CODES.contains(clean);
    }

    /**
     * Checks if a phone number starts with a restricted international dial code.
     */
    public static boolean isPhoneRestricted(@Nullable String phoneNumber) {
        if (phoneNumber == null) return false;
        String digitsOnly = phoneNumber.replaceAll("[^0-9+]", "");
        for (String prefix : RESTRICTED_PHONE_PREFIXES) {
            if (digitsOnly.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks if an account email address originates from a restricted country TLD.
     */
    public static boolean isEmailRestricted(@Nullable String email) {
        if (email == null) return false;
        String lower = email.trim().toLowerCase(Locale.ROOT);
        for (String tld : RESTRICTED_TLDS) {
            if (lower.endsWith(tld)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks if the device's SIM card or active cellular network operator matches a restricted jurisdiction.
     */
    public static boolean isSimOrNetworkRestricted(@NonNull Context context) {
        try {
            TelephonyManager tm = (TelephonyManager) context.getSystemService(Context.TELEPHONY_SERVICE);
            if (tm != null) {
                String simCountry = tm.getSimCountryIso();
                if (!TextUtils.isEmpty(simCountry) && isCountryRestricted(simCountry)) {
                    Log.w(TAG, "Restricted SIM country detected: " + simCountry);
                    return true;
                }
                String networkCountry = tm.getNetworkCountryIso();
                if (!TextUtils.isEmpty(networkCountry) && isCountryRestricted(networkCountry)) {
                    Log.w(TAG, "Restricted network operator country detected: " + networkCountry);
                    return true;
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "Telephony check error: " + t.getMessage());
        }
        return false;
    }

    /**
     * Evaluates comprehensive device-level geofence signals (SIM, Network, System Locale).
     */
    public static boolean isDeviceRestricted(@NonNull Context context) {
        if (isSimOrNetworkRestricted(context)) {
            return true;
        }
        try {
            String localeCountry = Locale.getDefault().getCountry();
            if (!TextUtils.isEmpty(localeCountry) && isCountryRestricted(localeCountry)) {
                Log.w(TAG, "Restricted system locale detected: " + localeCountry);
                return true;
            }
        } catch (Throwable ignored) {}
        return false;
    }

    /**
     * Returns a Unicode flag emoji corresponding to the ISO country code.
     */
    @NonNull
    public static String getCountryEmoji(@Nullable String countryCode) {
        if (countryCode == null || countryCode.trim().length() != 2) {
            return "🌐";
        }
        String clean = countryCode.trim().toUpperCase(Locale.ROOT);
        switch (clean) {
            case "IN": return "🇮🇳";
            case "US": return "🇺🇸";
            case "AE": return "🇦🇪";
            case "QA": return "🇶🇦";
            case "SA": return "🇸🇦";
            case "KW": return "🇰🇼";
            case "BH": return "🇧🇭";
            case "OM": return "🇴🇲";
            case "GB": return "🇬🇧";
            case "DE": return "🇩🇪";
            case "FR": return "🇫🇷";
            case "NL": return "🇳🇱";
            case "SG": return "🇸🇬";
            case "JP": return "🇯🇵";
            case "CA": return "🇨🇦";
            case "AU": return "🇦🇺";
            case "PK": return "🇵🇰";
            case "BD": return "🇧🇩";
            case "CN": return "🇨🇳";
            case "AF": return "🇦🇫";
            default:
                // Universal dynamic regional indicator computation
                int firstChar = Character.codePointAt(clean, 0) - 0x41 + 0x1F1E6;
                int secondChar = Character.codePointAt(clean, 1) - 0x41 + 0x1F1E6;
                return new String(Character.toChars(firstChar)) + new String(Character.toChars(secondChar));
        }
    }

    /**
     * Returns human-readable country name for key regions.
     */
    @NonNull
    public static String getCountryDisplayName(@Nullable String countryCode) {
        if (countryCode == null || countryCode.trim().isEmpty()) {
            return "Global Mesh";
        }
        String clean = countryCode.trim().toUpperCase(Locale.ROOT);
        switch (clean) {
            case "IN": return "India";
            case "US": return "United States";
            case "AE": return "United Arab Emirates";
            case "QA": return "Qatar";
            case "SA": return "Saudi Arabia";
            case "KW": return "Kuwait";
            case "BH": return "Bahrain";
            case "OM": return "Oman";
            case "GB": return "United Kingdom";
            case "DE": return "Germany";
            case "FR": return "France";
            case "SG": return "Singapore";
            case "JP": return "Japan";
            case "CA": return "Canada";
            case "AU": return "Australia";
            case "PK": return "Pakistan";
            case "BD": return "Bangladesh";
            case "CN": return "China";
            case "AF": return "Afghanistan";
            default:
                try {
                    return new Locale("", clean).getDisplayCountry(Locale.ENGLISH);
                } catch (Exception e) {
                    return clean;
                }
        }
    }

    /**
     * Displays a non-dismissible regulatory dialog when an operation or device is in a restricted region.
     */
    public static void showRestrictedJurisdictionDialog(@NonNull Activity activity) {
        if (activity.isFinishing() || activity.isDestroyed()) return;
        new AlertDialog.Builder(activity)
                .setTitle("⚠️ Service Restricted in this Jurisdiction")
                .setMessage("KotSafe Security services, account authentication, and P2P mesh network routing are not supported in your jurisdiction (PK, BD, CN, AF) pursuant to regional network security and regulatory compliance policies.")
                .setCancelable(false)
                .setPositiveButton("Exit App", (dialog, which) -> {
                    dialog.dismiss();
                    activity.finishAffinity();
                })
                .show();
    }
}

