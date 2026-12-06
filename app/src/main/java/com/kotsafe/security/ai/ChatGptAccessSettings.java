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

        public String preferenceKey() { return "chatgpt_access_" + key; }
    }

    private final SharedPreferences preferences;

    public ChatGptAccessSettings(Context context) {
        preferences = context.getApplicationContext()
                .getSharedPreferences("chatgpt_access_choices", Context.MODE_PRIVATE);
    }

    public boolean isSelected(Capability capability) {
        return preferences.getBoolean(capability.preferenceKey(), false);
    }

    public void setSelected(Capability capability, boolean selected) {
        preferences.edit().putBoolean(capability.preferenceKey(), selected).apply();
    }

    /** Snapshot of known categories, deliberately not a wildcard for future features. */
    public void setAllSelected(boolean selected) {
        SharedPreferences.Editor editor = preferences.edit();
        for (Capability capability : Capability.values()) {
            editor.putBoolean(capability.preferenceKey(), selected);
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
