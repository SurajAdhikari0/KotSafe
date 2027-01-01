package com.kotsafe.security.ai;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Local choices for a future ChatGPT connector, separate from the in-app AI provider.
 * These preferences are not OAuth grants and must never authorize remote operations.
 * A connector must additionally verify user/device identity, server scopes and OS policy.
 */
public final class ChatGptAccessSettings {
    public enum Capability {
        STATUS("status"),
        TRAFFIC("traffic"),
        LOCAL_AI("local_ai"),
        REPORTS("reports"),
        FIREWALL("firewall"),
        VPN("vpn"),
        EXIT_NODES("exit_nodes"),
        SCANS("scans"),
        THREAT_INTELLIGENCE("threat_intelligence"),
        DNS("dns"),
        APP_POLICIES("app_policies"),
        DIAGNOSTICS("diagnostics"),
        CAPTURE_TOOLS("capture_tools"),
        AUTOMATION("automation"),
        QUARANTINE("quarantine");

        private final String key;

        Capability(String key) { this.key = key; }

        public String key() { return key; }

        public String preferenceKey() { return "chatgpt_access_" + key; }

        public static Capability fromKey(String key) {
            if (key == null) return null;
            for (Capability capability : values()) {
                if (capability.key.equals(key)) return capability;
            }
            return null;
        }
    }

    private static final String PREF_AUTO_APPROVE_WRITES = "chatgpt_auto_approve_writes";
    private final Context context;
    private final SharedPreferences preferences;

    public ChatGptAccessSettings(Context context) {
        this.context = context.getApplicationContext();
        preferences = this.context
                .getSharedPreferences("chatgpt_access_choices", Context.MODE_PRIVATE);
    }

    public boolean isSelected(Capability capability) {
        return preferences.getBoolean(capability.preferenceKey(), false);
    }

    public void setSelected(Capability capability, boolean selected) {
        if (!selected && capability == Capability.STATUS) ProtectionTimeline.clear(context);
        if (!selected && capability == Capability.REPORTS) ScanReportHandoff.clear(context);
        preferences.edit().putBoolean(capability.preferenceKey(), selected).apply();
    }

    /** Snapshot of known categories, deliberately not a wildcard for future features. */
    public void setAllSelected(boolean selected) {
        SharedPreferences.Editor editor = preferences.edit();
        for (Capability capability : Capability.values()) {
            editor.putBoolean(capability.preferenceKey(), selected);
        }
        if (!selected) {
            ProtectionTimeline.clear(context);
            ScanReportHandoff.clear(context);
            editor.remove(PREF_AUTO_APPROVE_WRITES);
        }
        editor.apply();
    }

    public boolean isAutoApproveWritesEnabled() {
        return preferences.getBoolean(PREF_AUTO_APPROVE_WRITES, false);
    }

    public void setAutoApproveWritesEnabled(boolean enabled) {
        SharedPreferences.Editor editor = preferences.edit();
        if (enabled) {
            editor.putBoolean(PREF_AUTO_APPROVE_WRITES, true);
        } else {
            editor.remove(PREF_AUTO_APPROVE_WRITES);
        }
        editor.apply();
    }

    public int selectedCount() {
        int count = 0;
        for (Capability capability : Capability.values()) {
            if (isSelected(capability)) count++;
        }
        return count;
    }

    public boolean areAllSelected() {
        return selectedCount() == Capability.values().length;
    }
}
