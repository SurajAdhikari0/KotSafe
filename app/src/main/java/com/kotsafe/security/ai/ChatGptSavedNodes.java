package com.kotsafe.security.ai;

import android.content.Context;
import android.content.SharedPreferences;
import androidx.preference.PreferenceManager;
import com.kotsafe.security.model.GeofenceAccessPolicy;
import com.kotsafe.security.p2p.GatewayPreferenceKeys;
import com.kotsafe.security.p2p.GatewayProfileManager;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;

/** Read-only projection; existing gateway getters can perform migration and change active routing. */
final class ChatGptSavedNodes {
    static final class Node {
        final String id, name, exitIp, country;
        Node(String id, String name, String exitIp, String country) {
            this.id = id; this.name = name; this.exitIp = exitIp; this.country = country;
        }
    }

    static List<Node> read(Context context) throws Exception {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        String raw = prefs.getString("personal_gateway_saved_profiles", "[]");
        if (raw.length() > 131072) throw new IllegalStateException("Saved-node data exceeds the connector budget");
        JSONArray profiles = new JSONArray(raw);
        List<Node> result = new ArrayList<>();
        boolean strict = prefs.getBoolean(GatewayPreferenceKeys.PREF_STRICT_COUNTRY_LOCK, false);
        String preferred = prefs.getString(GatewayPreferenceKeys.PREF_PREFERRED_COUNTRY, "");
        if (strict && preferred.isEmpty()) {
            String active = GatewayProfileManager.getActiveProfileId(context);
            for (int i = 0; i < profiles.length(); i++) {
                JSONObject profile = profiles.getJSONObject(i);
                if (active.equals(profile.optString("id"))) {
                    preferred = profile.optString("countryCode", "");
                    break;
                }
            }
            // Unknown jurisdiction cannot broaden a strict-country recommendation.
            if (preferred.isEmpty()) return result;
        }
        for (int i = 0; i < profiles.length() && result.size() < 30; i++) {
            JSONObject profile = profiles.getJSONObject(i);
            String id = profile.optString("id", "");
            String country = profile.optString("countryCode", "");
            if (!id.matches("[A-Za-z0-9_-]{1,64}") || country.length() > 2
                    || GeofenceAccessPolicy.isCountryRestricted(country)
                    || (strict && !preferred.isEmpty() && !preferred.equalsIgnoreCase(country))) continue;
            String name = profile.optString("name", "");
            String ip = profile.optString("exitIp", "");
            result.add(new Node(id, name.substring(0, Math.min(80, name.length())),
                    ip.length() <= 64 ? ip : "", country));
        }
        return result;
    }
}
