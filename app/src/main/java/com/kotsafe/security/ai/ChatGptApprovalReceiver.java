package com.kotsafe.security.ai;

import android.app.NotificationManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Handles Approve / Reject notification button taps for background ChatGPT requests.
 */
public final class ChatGptApprovalReceiver extends BroadcastReceiver {
    public static final String ACTION_APPROVE = "com.kotsafe.security.ai.ACTION_CHATGPT_APPROVE";
    public static final String ACTION_REJECT = "com.kotsafe.security.ai.ACTION_CHATGPT_REJECT";
    public static final String EXTRA_OPERATION_ID = "operation_id";
    public static final String EXTRA_NONCE = "approval_nonce";
    public static final String EXTRA_NOTIF_ID = "notification_id";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        boolean approved;
        if (ACTION_APPROVE.equals(action)) {
            approved = true;
        } else if (ACTION_REJECT.equals(action)) {
            approved = false;
        } else {
            return;
        }
        String opId = intent.getStringExtra(EXTRA_OPERATION_ID);
        String nonce = intent.getStringExtra(EXTRA_NONCE);
        int notifId = intent.getIntExtra(EXTRA_NOTIF_ID, 0);
        if (notifId != 0) {
            NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(notifId);
        }
        if (opId != null && nonce != null) {
            ChatGptDeviceAgent.onNotificationApprovalDecision(opId, nonce, approved);
        }
    }
}
