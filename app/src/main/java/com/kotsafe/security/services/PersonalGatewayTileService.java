/*
 * KotSafe - Personal Gateway Quick Settings Shade Tile
 */

package com.kotsafe.security.services;

import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.drawable.Icon;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.widget.Toast;

import androidx.annotation.RequiresApi;
import androidx.preference.PreferenceManager;

import com.kotsafe.security.R;
import com.kotsafe.security.model.Prefs;
import com.kotsafe.security.p2p.GatewayFeatureGate;
import com.kotsafe.security.p2p.GatewayPreferenceKeys;
import com.kotsafe.security.p2p.GatewayTelemetry;

@RequiresApi(api = Build.VERSION_CODES.N)
public class PersonalGatewayTileService extends TileService {

    @Override
    public void onStartListening() {
        super.onStartListening();
        updateTileState();
    }

    @Override
    public void onClick() {
        super.onClick();
        Context ctx = getApplicationContext();
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ctx);

        boolean clientEnabled = prefs.getBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, false);
        boolean exitEnabled = prefs.getBoolean(GatewayPreferenceKeys.EXIT_ENABLED, false);

        if (exitEnabled) {
            Toast.makeText(ctx, "Exit Node hosting is active. Turn off Host mode before connecting as Client.", Toast.LENGTH_LONG).show();
            updateTileState();
            return;
        }

        if (clientEnabled) {
            // Stop client mode
            prefs.edit()
                    .putBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, false)
                    .putBoolean(Prefs.PREF_SOCKS5_ENABLED_KEY, false)
                    .apply();
            Toast.makeText(ctx, "Personal Gateway tunnel disconnected", Toast.LENGTH_SHORT).show();

            // Restart VPN capture without SOCKS5 tunnel
            if (com.kotsafe.security.CaptureService.isServiceActive()) {
                com.kotsafe.security.model.CaptureSettings settings = com.kotsafe.security.CaptureService.getCaptureSettings();
                com.kotsafe.security.CaptureService.stopService();
                if (settings != null) {
                    new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(() -> {
                        android.content.Intent intent = new android.content.Intent(ctx, com.kotsafe.security.CaptureService.class);
                        intent.putExtra("settings", settings);
                        androidx.core.content.ContextCompat.startForegroundService(ctx, intent);
                    }, 500);
                }
            }
        } else {
            // Check if pairing exists
            String bundle = prefs.getString(GatewayPreferenceKeys.PAIRING_BUNDLE, "");
            String token = prefs.getString(Prefs.PREF_P2P_BACKEND_PAIRING, "");
            if (bundle.isEmpty() && token.isEmpty()) {
                Toast.makeText(ctx, "Pair with an Exit Node in P2P Hub or Settings first", Toast.LENGTH_LONG).show();
                updateTileState();
                return;
            }

            // Start client mode
            prefs.edit()
                    .putBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, true)
                    .putBoolean(Prefs.PREF_SOCKS5_ENABLED_KEY, true)
                    .putString(Prefs.PREF_SOCKS5_PROXY_IP_KEY, "127.0.0.1")
                    .putString(Prefs.PREF_SOCKS5_PROXY_HOST_KEY, "127.0.0.1")
                    .putString(Prefs.PREF_SOCKS5_PROXY_PORT_KEY, "8095")
                    .putBoolean(Prefs.PREF_SOCKS5_AUTH_ENABLED_KEY, false)
                    .apply();

            com.kotsafe.security.p2p.GatewayProfile activeProfile =
                    com.kotsafe.security.p2p.GatewayProfileManager.getActiveProfile(ctx);
            String nodeName = activeProfile != null && activeProfile.name != null ? activeProfile.name : "Exit Node";
            Toast.makeText(ctx, "Personal Gateway connected: " + nodeName, Toast.LENGTH_SHORT).show();

            // Auto-start or restart CaptureService to route traffic through local SOCKS5 tunnel
            if (com.kotsafe.security.CaptureService.isServiceActive()) {
                com.kotsafe.security.model.CaptureSettings settings = com.kotsafe.security.CaptureService.getCaptureSettings();
                com.kotsafe.security.CaptureService.stopService();
                new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(() -> {
                    com.kotsafe.security.model.CaptureSettings s = settings != null ? settings :
                            new com.kotsafe.security.model.CaptureSettings(ctx, prefs);
                    android.content.Intent intent = new android.content.Intent(ctx, com.kotsafe.security.CaptureService.class);
                    intent.putExtra("settings", s);
                    androidx.core.content.ContextCompat.startForegroundService(ctx, intent);
                }, 500);
            } else {
                com.kotsafe.security.model.CaptureSettings settings =
                        new com.kotsafe.security.model.CaptureSettings(ctx, prefs);
                android.content.Intent intent = new android.content.Intent(ctx, com.kotsafe.security.CaptureService.class);
                intent.putExtra("settings", settings);
                androidx.core.content.ContextCompat.startForegroundService(ctx, intent);
            }
        }

        updateTileState();
    }

    private void updateTileState() {
        Tile tile = getQsTile();
        if (tile == null) return;

        Context ctx = getApplicationContext();
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ctx);
        boolean clientEnabled = prefs.getBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, false);
        boolean exitEnabled = prefs.getBoolean(GatewayPreferenceKeys.EXIT_ENABLED, false);

        tile.setIcon(Icon.createWithResource(ctx, R.drawable.ic_bolt));
        tile.setLabel(getString(R.string.p2p_exit_node_title));

        if (exitEnabled) {
            // Exit node hosting is active; client cannot be enabled
            tile.setState(Tile.STATE_UNAVAILABLE);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tile.setSubtitle("Exit Node Hosting Active");
            }
        } else if (clientEnabled) {
            tile.setState(Tile.STATE_ACTIVE);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                com.kotsafe.security.p2p.GatewayProfile active =
                        com.kotsafe.security.p2p.GatewayProfileManager.getActiveProfile(ctx);
                boolean direct = GatewayTelemetry.getInstance().isDirectP2PActive();
                String name = active != null && active.name != null && !active.name.isEmpty()
                        ? active.name
                        : "Connected";
                tile.setSubtitle(name + (direct ? " • Direct P2P" : " • Relay"));
            }
        } else {
            tile.setState(Tile.STATE_INACTIVE);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tile.setSubtitle("Disconnected");
            }
        }

        tile.updateTile();
    }
}
