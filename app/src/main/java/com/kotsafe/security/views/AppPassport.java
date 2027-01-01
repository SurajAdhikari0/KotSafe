package com.kotsafe.security.views;

import android.app.Activity;
import android.content.Context;
import android.widget.Toast;
import androidx.appcompat.app.AlertDialog;
import com.kotsafe.security.model.AppIntegrityEngine;
import java.util.Date;
import org.json.JSONObject;

/** Current, local observations. Never assigns historical events by package name alone. */
public final class AppPassport {
    private AppPassport() {}

    private static String field(JSONObject data,String key) {
        return data.isNull(key) ? "Unknown" : data.optString(key);
    }
    private static String date(JSONObject data,String key) {
        long time = data.optLong(key,0);
        return time > 0 ? new Date(time).toString() : "Unknown";
    }

    public static void show(Activity a,String pkg) {
        if (pkg == null || pkg.isEmpty()) return;
        Context ctx = a.getApplicationContext();
        Toast.makeText(ctx,"Checking the current installation…",Toast.LENGTH_SHORT).show();
        new Thread(() -> {
            try {
                JSONObject p = AppIntegrityEngine.passport(ctx,pkg);
                String message = pkg + "\nObserved " + new Date()
                        + "\nIdentity · " + field(p,"identity")
                        + "\nPublisher reference · " + field(p,"reference_match")
                        + "\nVersion code · " + field(p,"version")
                        + "\nInstalled · " + date(p,"installed_ms")
                        + "\nLast update · " + date(p,"updated_ms")
                        + "\nInstaller · " + field(p,"installer")
                        + "\n\nCurrent signer SHA-256\n" + field(p,"signers_sha256")
                        + "\nAndroid signing history\n" + field(p,"platform_lineage")
                        + "\n\nBase APK SHA-256\n" + field(p,"base_apk_sha256")
                        + "\nCached hash verdict · " + field(p,"cached_hash_verdict")
                        + "\nChecked · " + date(p,"hash_checked_ms")
                        + "\n\nSelected sensitive permissions requested\n" + field(p,"sensitive_requested")
                        + "\n\nTLS contexts in the last day · " + field(p,"contexts")
                        + "\nRecurring TLS fingerprints by context · " + field(p,"recurring_stacks")
                        + "\nThree observations at least six hours apart. Expires after seven days of inactivity."
                        + " Recurrence never grants trust."
                        + "\nRecent TLS findings linked to this version · " + field(p,"findings")
                        + "\n\nA signer identifies an installation. It does not verify publisher reputation."
                        + " Counts cover available observations only. A matching package name cannot establish historical ownership.";
                a.runOnUiThread(() -> {
                    if (a.isFinishing() || a.isDestroyed()) return;
                    new AlertDialog.Builder(a).setTitle("Security passport").setMessage(message)
                            .setPositiveButton("Close",null)
                            .setNeutralButton("Refresh",(d,i) -> show(a,pkg))
                            .setNegativeButton("TLS investigations",(d,i) -> TlsReviewDialog.show(a)).show();
                });
            } catch (Exception unavailable) {
                a.runOnUiThread(() -> Toast.makeText(ctx,"App information unavailable",Toast.LENGTH_SHORT).show());
            }
        },"KotSafe-passport").start();
    }
}
