package com.kotsafe.security.p2p;

import android.app.AlertDialog;
import com.kotsafe.security.model.UnifiedIncidentTimeline;
import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.Toast;
import com.kotsafe.security.model.backend.CustomHttpProvider;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Local policy for ordered paired relay streams only. No network or MCP setters. */
public final class RelayPolicy {
    private static final String ALIAS = "kotsafe.relay.strict.v1";
    private static volatile String mode = "LOCKED";
    private static byte[] extra;
    private static String boundRoom;
    private static volatile long generation;
    private static volatile boolean udp;
    private static volatile String peerRoom = "", peerAddress = "";
    private static volatile int peerPort;
    public static com.kotsafe.security.model.Candidate peer(String room) {
        if (!udpEnabled() || !peerRoom.equals(room) || peerAddress.isEmpty()) return null;
        return new com.kotsafe.security.model.Candidate(
                com.kotsafe.security.model.Candidate.Type.LAN, peerAddress, peerPort);
    }
    private static SharedPreferences transport;

    public static boolean udpEnabled() {
        return udp && !standard() && !"LOCKED".equals(mode) && transport != null &&
                !"relay_only".equalsIgnoreCase(transport.getString(GatewayPreferenceKeys.TRANSPORT_MODE,"automatic"));
    }

    public static String mode() { return mode; }
    public static long generation() { return generation; }
    public static boolean standard() { return "Standard".equals(mode); }

    private static SecretKey wrappingKey(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (create && !store.containsAlias(ALIAS)) {
            KeyGenerator gen = KeyGenerator.getInstance("AES", "AndroidKeyStore");
            gen.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT |
                    KeyProperties.PURPOSE_DECRYPT).setKeySize(256).setBlockModes("GCM")
                    .setEncryptionPaddings("NoPadding").build());
            return gen.generateKey();
        }
        return (SecretKey)store.getKey(ALIAS, null);
    }

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(ALIAS, Context.MODE_PRIVATE);
    }

    public static synchronized void load(Context c) {
        generation++;
        mode = "LOCKED";
        if (extra != null) Arrays.fill(extra, (byte)0);
        extra = null;
        try {
            SharedPreferences p = prefs(c);
            transport = androidx.preference.PreferenceManager.getDefaultSharedPreferences(c);
            peerAddress = p.getString("address","");
            peerRoom = p.getString("addressRoom","");
            peerPort = p.getInt("addressPort",8092);
            udp = p.getBoolean("udp",false);
            String requested = p.getString("mode", "Standard");
            if ("Strict".equals(requested)) {
                boundRoom = p.getString("room", "");
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, wrappingKey(false),
                        new GCMParameterSpec(128, Base64.decode(p.getString("iv",""), Base64.NO_WRAP)));
                cipher.updateAAD(boundRoom.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                extra = cipher.doFinal(Base64.decode(p.getString("wrapped",""), Base64.NO_WRAP));
                if (extra.length != 32) return;
            } else if (!"Standard".equals(requested) && !"Hybrid".equals(requested)) return;
            mode = requested;
        } catch (Exception ignored) { /* Keep locked on key invalidation. */ }
    }

    public static synchronized HybridChannel open(boolean host, TunnelCipher pairing, String id)
            throws Exception {
        if (pairing == null || standard() || "LOCKED".equals(mode))
            throw new java.io.IOException("Pairing required");
        if ("Strict".equals(mode) && (extra == null || !pairing.getRoom().equals(boundRoom)))
            throw new java.io.IOException("Strict key required for this room");
        return pairing.channel(host, id, mode, extra);
    }

    public static void choose(Context c, Runnable refresh) {
        new AlertDialog.Builder(c).setTitle("Paired relay protection")
                .setItems(new String[]{"Standard • existing protocol", "Hybrid • trusts pairing service",
                        "Strict • generate or replace private key", "Strict • enter peer key",
                        udp ? "Disable hybrid UDP" : "Enable hybrid UDP (experimental)",
                        "Direct host address (client only)"}, (d,i) -> {
                    if (i == 5) {
                        TunnelCipher pairing = CustomHttpProvider.getTunnelCipher();
                        if (pairing == null || !udpEnabled()) {
                            toast(c,"Pair and enable hybrid UDP first. Check relay-only settings.");
                            return;
                        }
                        EditText address = new EditText(c);
                        address.setHint("Host IP and UDP port");
                        address.setSingleLine(true);
                        if (peer(pairing.getRoom()) != null) address.setText(peerAddress + " " + peerPort);
                        new AlertDialog.Builder(c).setTitle("Direct host address")
                                .setMessage("Enter a trusted numeric IPv4 or IPv6 address, a space and the host UDP port " +
                                        "(gateway port + 2, normally 8092). Leave blank for automatic discovery. " +
                                        "Saving closes current streams. Restart the client gateway.")
                                .setView(address).setNegativeButton("Cancel",null).setPositiveButton("Save",(a,b) -> {
                                    try {
                                        String value = address.getText().toString().trim();
                                        SharedPreferences.Editor edit = prefs(c).edit();
                                        if (value.isEmpty()) edit.remove("address").remove("addressRoom").remove("addressPort");
                                        else {
                                            String[] parts = value.split(" +");
                                            if (parts.length != 2 || !android.util.Patterns.IP_ADDRESS.matcher(parts[0]).matches()
                                                    && !parts[0].matches("[a-fA-F0-9:]*:[a-fA-F0-9:]+"))
                                                throw new IllegalArgumentException();
                                            java.net.InetAddress ip = java.net.InetAddress.getByName(parts[0]);
                                            int port = Integer.parseInt(parts[1]);
                                            if (ip.isAnyLocalAddress() || ip.isLoopbackAddress() || ip.isMulticastAddress() ||
                                                    ip.isLinkLocalAddress() || port < 1024 || port > 65535) throw new IllegalArgumentException();
                                            edit.putString("address",ip.getHostAddress()).putInt("addressPort",port)
                                                    .putString("addressRoom",pairing.getRoom());
                                        }
                                        if (!edit.commit()) throw new java.io.IOException();
                                        load(c);
                                        CustomHttpProvider.resetPolicyStreams();
                                        DirectPunchCoordinator.getInstance().stop();
                                        audit(c,"Direct host address " + (value.isEmpty() ? "cleared" : "updated"));
                                        refresh.run();
                                    } catch (Exception e) { toast(c,"Check the host IP and UDP port (1024–65535)"); }
                                }).show();
                        return;
                    }
                    if (i == 4) {
                        if (standard() || "LOCKED".equals(mode)) {
                            toast(c,"Select Hybrid or Strict first");
                            return;
                        }
                        boolean enable = !udp;
                        new AlertDialog.Builder(c).setTitle(enable ? "Enable hybrid UDP?" : "Disable hybrid UDP?")
                                .setMessage("Closes active streams. Enable on both peers for direct TLS handshakes and bulk transfers. " +
                                        "The relay can carry discovery and fallback traffic. " +
                                        "Relay-only transport overrides this option. Direct traffic reveals your IP to the peer.")
                                .setNegativeButton("Cancel",null).setPositiveButton("Apply",(a,b) -> {
                                    if (!prefs(c).edit().putBoolean("udp",enable)
                                            .putLong("changed",System.currentTimeMillis()).commit()) {
                                        toast(c,"Could not save UDP preference");
                                        return;
                                    }
                                    load(c);
                                    CustomHttpProvider.resetPolicyStreams();
                                    audit(c,"Hybrid UDP " + (enable ? "enabled" : "disabled"));
                                    refresh.run();
                                }).show();
                        return;
                    }
                    if (i < 2) {
                        String selected = i == 0 ? "Standard" : "Hybrid";
                        new AlertDialog.Builder(c).setTitle("Switch to " + selected + "?")
                                .setMessage("Both peers must match. This closes streams and resets Strict keys and optional hybrid UDP. " +
                                        (i == 0 ? "Standard allows direct UDP and has no hybrid TLS." :
                                        "Hybrid requires relay TLS 1.3 X25519MLKEM768. The pairing service knows the authentication secret."))
                                .setNegativeButton("Cancel",null).setPositiveButton("Switch",
                                        (a,b) -> save(c,selected,null,null,refresh)).show();
                    } else {
                        TunnelCipher pairing = CustomHttpProvider.getTunnelCipher();
                        if (pairing == null) { toast(c,"Pair the gateway first"); return; }
                        EditText input = new EditText(c);
                        input.setSaveEnabled(false);
                        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT |
                                android.text.InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD |
                                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
                        if (android.os.Build.VERSION.SDK_INT >= 26)
                            input.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
                        if (i == 2) {
                            byte[] random = new byte[32];
                            new SecureRandom().nextBytes(random);
                            input.setText(org.bouncycastle.util.encoders.Hex.toHexString(random));
                            Arrays.fill(random, (byte)0);
                            input.setFocusable(false);
                            input.setLongClickable(false);
                        }
                        AlertDialog dialog = new AlertDialog.Builder(c).setTitle("Strict • hybrid TLS")
                                .setMessage("Use only the generated 64 hex characters. Transfer privately in person. " +
                                        "Saving replaces this room’s key, closes streams and disables direct UDP for relay traffic. " +
                                        "Both devices must match. Other VPN routes are outside this setting.")
                                .setView(input).setNegativeButton("Cancel",null).setPositiveButton("Use Strict",
                                        (a,b) -> save(c,"Strict",pairing.getRoom(),input.getText().toString(),refresh)).create();
                        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
                        dialog.show();
                    }
                }).show();
    }

    private static void toast(Context c, String text) {
        Toast.makeText(c, text, Toast.LENGTH_LONG).show();
    }

    private static void save(Context c, String selected, String room, String value, Runnable refresh) {
        try {
            SharedPreferences.Editor edit = prefs(c).edit().clear().putString("mode",selected)
                    .putLong("changed",System.currentTimeMillis());
            if ("Strict".equals(selected)) {
                if (!value.matches("[a-fA-F0-9]{64}") || value.matches("(.)\\1{63}"))
                    throw new IllegalArgumentException();
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, wrappingKey(true));
                cipher.updateAAD(room.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                byte[] raw = org.bouncycastle.util.encoders.Hex.decode(value);
                try {
                    edit.putString("room", room).putString("iv", Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                            .putString("wrapped",Base64.encodeToString(cipher.doFinal(raw), Base64.NO_WRAP));
                } finally { Arrays.fill(raw, (byte)0); }
            }
            if (!edit.commit()) throw new java.io.IOException();
            String before = mode;
            load(c);
            CustomHttpProvider.resetPolicyStreams();
            audit(c,before + " to " + mode + ("Strict".equals(mode) ? " • key installed" : ""));
            refresh.run();
            if (!selected.equals(mode)) toast(c,"Relay locked. Reconfigure both peers.");
        } catch (Exception e) { toast(c,"Could not save protection. Check key and device storage."); }
    }

    private static void audit(Context c, String message) {
            try {
                UnifiedIncidentTimeline.getInstance(c).record(new UnifiedIncidentTimeline.IncidentEvent.Builder()
                        .type(UnifiedIncidentTimeline.EventType.DEVICE_POSTURE_CHANGE)
                        .severity(UnifiedIncidentTimeline.Severity.INFO).risk(0)
                        .title("Paired relay protection changed")
                        .detail(message));
            } catch (RuntimeException e) { toast(c,"Timeline entry unavailable"); }
    }
}
