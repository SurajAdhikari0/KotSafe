package com.kotsafe.security.ai;

import android.content.Context;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.preference.PreferenceViewHolder;
import androidx.test.core.app.ApplicationProvider;

import com.google.android.material.button.MaterialButton;
import com.kotsafe.security.R;
import com.kotsafe.security.TestKotSafe;
import com.kotsafe.security.ai.ChatGptConnectionCardPreference.CardVisualState;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.lang.reflect.Constructor;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application = TestKotSafe.class)
public class ChatGptConnectionCardPreferenceTest {
    private Context context;
    private ChatGptConnectionCardPreference pref;
    private View itemView;
    private PreferenceViewHolder holder;

    @Before
    public void setUp() throws Exception {
        context = ApplicationProvider.getApplicationContext();
        context.setTheme(R.style.AppTheme);
        pref = new ChatGptConnectionCardPreference(context);
        itemView = LayoutInflater.from(context).inflate(R.layout.pref_chatgpt_hero_card, new LinearLayout(context), false);
        Constructor<PreferenceViewHolder> ctor = PreferenceViewHolder.class.getDeclaredConstructor(View.class);
        ctor.setAccessible(true);
        holder = ctor.newInstance(itemView);
    }

    @Test
    public void disconnectedCardShowsConnectAndCodeFallbackAndHidesDisconnect() {
        pref.bindState(CardVisualState.DISCONNECTED, "Ready to link",
                "Connect with ChatGPT", "Link phone telemetry", "Connect with ChatGPT",
                true, false, false, "0/15", "Ask Phone", false, "Standby", false, false);
        pref.onBindViewHolder(holder);

        MaterialButton primary = itemView.findViewById(R.id.chatgpt_btn_primary);
        MaterialButton pairCode = itemView.findViewById(R.id.chatgpt_btn_pair_code);
        View disconnect = itemView.findViewById(R.id.chatgpt_btn_disconnect);
        View metrics = itemView.findViewById(R.id.chatgpt_hero_metrics_row);
        View features = itemView.findViewById(R.id.chatgpt_hero_features_row);

        assertEquals("Connect with ChatGPT", primary.getText().toString());
        assertEquals(View.VISIBLE, pairCode.getVisibility());
        assertEquals(View.GONE, disconnect.getVisibility());
        assertEquals(View.GONE, metrics.getVisibility());
        assertEquals(View.VISIBLE, features.getVisibility());
    }

    @Test
    public void connectedCardShowsMetricsOpenRefreshAndDisconnectButton() {
        AtomicInteger disconnectedClicks = new AtomicInteger();
        AtomicInteger primaryClicks = new AtomicInteger();
        AtomicInteger refreshClicks = new AtomicInteger();
        pref.setActionsListener(new ChatGptConnectionCardPreference.ActionsListener() {
            @Override public void onPrimaryActionClicked() { primaryClicks.incrementAndGet(); }
            @Override public void onRefreshClicked() { refreshClicks.incrementAndGet(); }
            @Override public void onPairCodeClicked() {}
            @Override public void onDisconnectClicked() { disconnectedClicks.incrementAndGet(); }
        });

        pref.bindState(CardVisualState.CONNECTED, "Connected",
                "Connected to ChatGPT", "SM-S931B • Last check-in: Now", "Open ChatGPT",
                true, false, true, "15/15", "Auto", true, "Active", true, true);
        pref.onBindViewHolder(holder);

        MaterialButton primary = itemView.findViewById(R.id.chatgpt_btn_primary);
        MaterialButton refresh = itemView.findViewById(R.id.chatgpt_btn_refresh);
        MaterialButton pairCode = itemView.findViewById(R.id.chatgpt_btn_pair_code);
        TextView disconnect = itemView.findViewById(R.id.chatgpt_btn_disconnect);
        TextView perms = itemView.findViewById(R.id.chatgpt_metric_perms_val);
        TextView writes = itemView.findViewById(R.id.chatgpt_metric_writes_val);
        TextView fw = itemView.findViewById(R.id.chatgpt_metric_fw_val);

        assertEquals("Open ChatGPT", primary.getText().toString());
        assertEquals(View.VISIBLE, refresh.getVisibility());
        assertEquals(View.GONE, pairCode.getVisibility());
        assertEquals(View.VISIBLE, disconnect.getVisibility());
        assertEquals("15/15", perms.getText().toString());
        assertEquals("Auto", writes.getText().toString());
        assertEquals("Active", fw.getText().toString());

        primary.performClick();
        refresh.performClick();
        disconnect.performClick();
        assertEquals(1, primaryClicks.get());
        assertEquals(1, refreshClicks.get());
        assertEquals(1, disconnectedClicks.get());
    }
}
