package com.kotsafe.security.ai;

import android.content.Context;
import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.kotsafe.security.TestKotSafe;
import com.kotsafe.security.ai.ChatGptAccessSettings.Capability;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application = TestKotSafe.class)
public class ChatGptAccessSettingsTest {
    private Context context;
    private ChatGptAccessSettings settings;

    @Before
    public void setUp() {
        context = ApplicationProvider.getApplicationContext();
        context.getSharedPreferences("chatgpt_access_choices", Context.MODE_PRIVATE)
                .edit().clear().commit();
        settings = new ChatGptAccessSettings(context);
    }

    @Test
    public void existingInAppAiPermissionDoesNotGrantChatGptAccess() {
        PreferenceManager.getDefaultSharedPreferences(context).edit()
                .putBoolean(AiConfig.PREF_AI_ENABLED, true)
                .putBoolean(AiConfig.PREF_ACCESS_STATUS, true).commit();
        assertTrue(new AiConfig(context).canAccessStatus());
        assertEquals(0, settings.selectedCount());
        assertFalse(settings.areAllSelected());
    }

    @Test
    public void individualChoicesPersistWithoutSelectingOtherCategories() {
        settings.setSelected(Capability.LOCAL_AI, true);
        ChatGptAccessSettings reloaded = new ChatGptAccessSettings(context);
        assertTrue(reloaded.isSelected(Capability.LOCAL_AI));
        assertFalse(reloaded.isSelected(Capability.TRAFFIC));
        assertFalse(reloaded.isSelected(Capability.FIREWALL));
        assertEquals(1, reloaded.selectedCount());
    }

    @Test
    public void allowAllWritesExplicitChoicesAndSupportsIndividualOptOut() {
        settings.setAllSelected(true);
        assertTrue(settings.areAllSelected());
        assertEquals(Capability.values().length,
                context.getSharedPreferences("chatgpt_access_choices", Context.MODE_PRIVATE)
                        .getAll().size());
        settings.setSelected(Capability.CAPTURE_TOOLS, false);
        assertFalse(settings.areAllSelected());
        assertFalse(new ChatGptAccessSettings(context).isSelected(Capability.CAPTURE_TOOLS));
        assertTrue(settings.isSelected(Capability.STATUS));
    }

    @Test
    public void resetClearsChoicesWithoutChangingInAppAiOrProtection() {
        android.content.SharedPreferences defaults = PreferenceManager.getDefaultSharedPreferences(context);
        defaults.edit().putBoolean(AiConfig.PREF_AI_ENABLED, true)
                .putBoolean("malware_detection", true).commit();
        settings.setAllSelected(true);
        settings.setAllSelected(false);
        assertEquals(0, new ChatGptAccessSettings(context).selectedCount());
        assertTrue(defaults.getBoolean(AiConfig.PREF_AI_ENABLED, false));
        assertTrue(defaults.getBoolean("malware_detection", false));
    }

    @Test
    public void autoApproveWritesStartsOffAndResetsWithChoices() {
        assertFalse(settings.isAutoApproveWritesEnabled());
        assertTrue(ChatGptDeviceAgent.requiresLocalApproval("start_scan", settings));
        assertTrue(ChatGptDeviceAgent.requiresLocalApproval("set_firewall_state", settings));
        assertFalse(ChatGptDeviceAgent.requiresLocalApproval("get_device_status", settings));

        settings.setAutoApproveWritesEnabled(true);
        assertTrue(settings.isAutoApproveWritesEnabled());
        assertFalse(settings.areAllSelected());
        assertFalse(ChatGptDeviceAgent.requiresLocalApproval("start_scan", settings));
        assertFalse(ChatGptDeviceAgent.requiresLocalApproval("set_firewall_state", settings));
        assertTrue(ChatGptDeviceAgent.requiresLocalApproval("start_scan", null));

        settings.setAllSelected(false);
        assertFalse(settings.isAutoApproveWritesEnabled());
        assertTrue(ChatGptDeviceAgent.requiresLocalApproval("start_scan", settings));
    }

    @Test
    public void capabilityKeyRoundTripsCleanly() {
        for (Capability capability : Capability.values()) {
            assertEquals(capability, Capability.fromKey(capability.key()));
        }
        assertNull(Capability.fromKey("unknown_cap"));
        assertNull(Capability.fromKey(null));
    }

    @Test
    public void openChatGptPrefersInstalledAppAndFallsBackToWeb() {
        android.content.Intent webFallback = com.kotsafe.security.fragments.prefs.ChatGptSettingsFragment
                .createChatGptLaunchIntent(context);
        assertEquals(android.content.Intent.ACTION_VIEW, webFallback.getAction());
        assertEquals("https://chatgpt.com", String.valueOf(webFallback.getData()));

        android.content.pm.PackageInfo pkg = new android.content.pm.PackageInfo();
        pkg.packageName = "com.openai.chatgpt";
        android.content.Intent launch = new android.content.Intent(android.content.Intent.ACTION_MAIN);
        launch.addCategory(android.content.Intent.CATEGORY_LAUNCHER);
        launch.setPackage("com.openai.chatgpt");
        launch.setClassName("com.openai.chatgpt", "com.openai.chatgpt.MainActivity");
        org.robolectric.Shadows.shadowOf(context.getPackageManager()).installPackage(pkg);
        org.robolectric.Shadows.shadowOf(context.getPackageManager())
                .addResolveInfoForIntent(new android.content.Intent(android.content.Intent.ACTION_MAIN)
                        .addCategory(android.content.Intent.CATEGORY_LAUNCHER)
                        .setPackage("com.openai.chatgpt"), new android.content.pm.ResolveInfo() {{
                    activityInfo = new android.content.pm.ActivityInfo();
                    activityInfo.packageName = "com.openai.chatgpt";
                    activityInfo.name = "com.openai.chatgpt.MainActivity";
                }});
        android.content.Intent appIntent = com.kotsafe.security.fragments.prefs.ChatGptSettingsFragment
                .createChatGptLaunchIntent(context);
        assertEquals("com.openai.chatgpt", appIntent.getComponent().getPackageName());
    }
}
