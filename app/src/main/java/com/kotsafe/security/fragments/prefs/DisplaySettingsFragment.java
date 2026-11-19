/*
 * This file is part of KotSafe.
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.fragments.prefs;

import android.content.SharedPreferences;
import android.os.Bundle;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.preference.Preference;
import androidx.preference.PreferenceManager;
import androidx.preference.SwitchPreferenceCompat;

import com.kotsafe.security.R;

public class DisplaySettingsFragment extends SettingsSubFragment {

    public static final String KEY_PILL_FIREWALL = "pref_display_pill_firewall";
    public static final String KEY_PILL_ANTIVIRUS = "pref_display_pill_antivirus";
    public static final String KEY_PILL_SOC_ML = "pref_display_pill_soc_ml";
    public static final String KEY_PILL_ASK_AI = "pref_display_pill_ask_ai";
    public static final String KEY_PILL_P2P_MESH = "pref_display_pill_p2p_mesh";
    public static final String KEY_PILL_VPN_ONLY = "pref_display_pill_vpn_only";

    public static final String KEY_ACTION_APP_RULES = "pref_display_action_app_rules";
    public static final String KEY_ACTION_HTTP_LOG = "pref_display_action_http_log";
    public static final String KEY_ACTION_APP_GATE = "pref_display_action_app_gate";
    public static final String KEY_ACTION_PCAP_LOGS = "pref_display_action_pcap_logs";

    public static final String KEY_CARD_P2P_MESH = "pref_display_card_p2p_mesh";
    public static final String KEY_NAV_P2P = "pref_display_nav_p2p";

    private static final String[] ALL_DISPLAY_KEYS = new String[] {
            KEY_PILL_FIREWALL,
            KEY_PILL_ANTIVIRUS,
            KEY_PILL_SOC_ML,
            KEY_PILL_ASK_AI,
            KEY_PILL_P2P_MESH,
            KEY_PILL_VPN_ONLY,
            KEY_ACTION_APP_RULES,
            KEY_ACTION_HTTP_LOG,
            KEY_ACTION_APP_GATE,
            KEY_ACTION_PCAP_LOGS,
            KEY_CARD_P2P_MESH,
            KEY_NAV_P2P
    };

    @Override
    public void onCreatePreferences(Bundle savedInstanceState, String rootKey) {
        setPreferencesFromResource(R.xml.pref_display_customization, rootKey);

        Preference resetPref = findPreference("pref_display_reset_defaults");
        if (resetPref != null) {
            resetPref.setOnPreferenceClickListener(pref -> {
                if (getContext() == null) return true;
                new AlertDialog.Builder(requireContext())
                        .setTitle("Reset Display Settings")
                        .setMessage("Restore all home security status indicators, workbench quick tools and navigation shortcuts?")
                        .setPositiveButton("Reset", (dialog, which) -> resetDefaults())
                        .setNegativeButton(android.R.string.cancel, null)
                        .show();
                return true;
            });
        }
    }

    private void resetDefaults() {
        if (getContext() == null) return;
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(requireContext());
        SharedPreferences.Editor editor = prefs.edit();
        for (String key : ALL_DISPLAY_KEYS) {
            editor.putBoolean(key, true);
            Preference p = findPreference(key);
            if (p instanceof SwitchPreferenceCompat) {
                ((SwitchPreferenceCompat) p).setChecked(true);
            }
        }
        editor.apply();
        Toast.makeText(requireContext(), "Home & interface display reset to default", Toast.LENGTH_SHORT).show();
    }
}

