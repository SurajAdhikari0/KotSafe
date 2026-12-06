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
}
