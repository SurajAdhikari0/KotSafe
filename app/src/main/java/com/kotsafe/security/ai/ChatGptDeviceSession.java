package com.kotsafe.security.ai;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import com.kotsafe.security.BuildConfig;
import com.kotsafe.security.model.KotSafeUserManager;

import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Device credential is encrypted under Android Keystore; never a ChatGPT user token. */
public final class ChatGptDeviceSession {
    private static final String ALIAS = "kotsafe-chatgpt-device-v1";
    private final Context context;
    private final SharedPreferences prefs;

    public ChatGptDeviceSession(Context context) {
        this.context = context.getApplicationContext();
        prefs = this.context.getSharedPreferences("chatgpt_device_session", Context.MODE_PRIVATE);
    }

    public static boolean isConfigured() {
        return BuildConfig.CHATGPT_CONNECTOR_URL.matches("https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?");
    }

    private SecretKey key() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (!store.containsAlias(ALIAS)) {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            generator.generateKey();
        }
        return (SecretKey) store.getKey(ALIAS, null);
    }

    static boolean shouldResetChoicesForAccount(String previousUid, String newUid, boolean resetRequested) {
        if (resetRequested) return true;
        return previousUid == null || previousUid.isEmpty() || newUid == null || !previousUid.equals(newUid);
    }

    public synchronized void save(JSONObject response) throws Exception {
        save(response, true);
    }

    public synchronized void save(JSONObject response, boolean resetChoices) throws Exception {
        String id = response.getString("device_id");
        String token = response.getString("device_token");
        long expiry = response.getLong("expires_at");
        String currentUid = KotSafeUserManager.getUid(context);
        if (!isConfigured() || !KotSafeUserManager.isUserAuthenticated(context)
                || !id.matches("[a-f0-9]{32}") || !token.matches("[A-Za-z0-9_-]{43}")
                || expiry <= System.currentTimeMillis() / 1000L
                || expiry > System.currentTimeMillis() / 1000L + 31L * 86400) {
            throw new IllegalStateException("Invalid device enrollment");
        }
        String previousUid = prefs.getString("account_uid", "");
        boolean mustReset = shouldResetChoicesForAccount(previousUid, currentUid, resetChoices);
        JSONObject payload = new JSONObject().put("device_id", id).put("token", token)
                .put("expires_at", expiry).put("origin", BuildConfig.CHATGPT_CONNECTOR_URL);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        String iv = Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP);
        String ciphertext = Base64.encodeToString(cipher.doFinal(payload.toString().getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
        if (!prefs.edit().putString("iv", iv).putString("ciphertext", ciphertext)
                .putString("account_uid", currentUid).commit()) {
            throw new IllegalStateException("Cannot persist device enrollment");
        }
        // Always wipe permissions on fresh pair or account switch; preserve local prefs on same-account renewal.
        if (mustReset) {
            new ChatGptAccessSettings(context).setAllSelected(false);
        }
    }

    private synchronized JSONObject stored() throws Exception {
        if (!isConfigured() || !KotSafeUserManager.isUserAuthenticated(context)
                || !KotSafeUserManager.getUid(context).equals(prefs.getString("account_uid", ""))) return null;
        String encoded = prefs.getString("ciphertext", "");
        if (encoded.isEmpty()) return null;
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128,
                Base64.decode(prefs.getString("iv", ""), Base64.NO_WRAP)));
        JSONObject value = new JSONObject(new String(cipher.doFinal(Base64.decode(encoded, Base64.NO_WRAP)), StandardCharsets.UTF_8));
        if (!BuildConfig.CHATGPT_CONNECTOR_URL.equals(value.getString("origin"))) return null;
        return value;
    }

    public JSONObject read() throws Exception {
        JSONObject value = stored();
        return value != null && value.getLong("expires_at") > System.currentTimeMillis() / 1000L ? value : null;
    }

    /** Includes expired links for the current account and connector only. */
    public String enrolledId() {
        try {
            JSONObject value = stored();
            return value == null ? null : value.getString("device_id");
        } catch (Exception unavailable) {
            return null;
        }
    }

    public boolean isPaired() {
        try { return read() != null; } catch (Exception failure) { return false; }
    }

    public synchronized void clear() {
        String account = prefs.getString("account_uid", "");
        if (!account.isEmpty()) context.getSharedPreferences("chatgpt_exit_measurements", Context.MODE_PRIVATE)
                .edit().remove("samples:" + account).remove("attempt:" + account).commit();
        prefs.edit().clear().commit();
        new ChatGptAccessSettings(context).setAllSelected(false);
    }
}
