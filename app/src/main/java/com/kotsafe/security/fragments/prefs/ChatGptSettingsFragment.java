package com.kotsafe.security.fragments.prefs;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.widget.EditText;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.preference.Preference;
import androidx.preference.PreferenceCategory;
import androidx.preference.SwitchPreferenceCompat;

import com.kotsafe.security.R;
import com.kotsafe.security.Utils;
import com.kotsafe.security.ai.ChatGptAccessSettings;
import com.kotsafe.security.ai.ChatGptAccessSettings.Capability;
import com.kotsafe.security.ai.ChatGptDeviceAgent;
import com.kotsafe.security.ai.ChatGptDeviceSession;
import com.kotsafe.security.model.KotSafeUserManager;
import com.kotsafe.security.BuildConfig;

import java.util.EnumMap;
import java.util.Map;

/** Per-device enrollment and local consent choices for the optional MCP connector. */
public class ChatGptSettingsFragment extends SettingsSubFragment {
    private ChatGptAccessSettings settings;
    private SwitchPreferenceCompat allowAll;
    private Preference accessSummary;
    private Preference reset;
    private final Map<Capability, SwitchPreferenceCompat> toggles = new EnumMap<>(Capability.class);

    @Override
    public void onCreatePreferences(Bundle savedInstanceState, String rootKey) {
        settings = new ChatGptAccessSettings(requireContext());
        setPreferencesFromResource(R.xml.pref_chatgpt, rootKey);
        toggles.clear();
        allowAll = findPreference("chatgpt_allow_all");
        accessSummary = findPreference("chatgpt_access_summary");
        reset = findPreference("chatgpt_reset_access");

        Preference connect = findPreference("chatgpt_connect");
        connect.setOnPreferenceClickListener(preference -> {
            showSetup();
            return true;
        });
        Preference disconnect = findPreference("chatgpt_disconnect");
        disconnect.setOnPreferenceClickListener(preference -> {
            new AlertDialog.Builder(requireContext()).setTitle(R.string.chatgpt_disconnect_title)
                    .setMessage(R.string.chatgpt_disconnect_confirm)
                    .setPositiveButton(R.string.chatgpt_disconnect_title, (dialog, which) ->
                            ChatGptDeviceAgent.disconnect(requireContext().getApplicationContext(), revoked -> {
                                if (!isAdded()) return;
                                render();
                                Toast.makeText(requireContext(), revoked ? R.string.chatgpt_disconnected : R.string.chatgpt_local_disconnected,
                                        Toast.LENGTH_LONG).show();
                            }))
                    .setNegativeButton(android.R.string.cancel, null).show();
            return true;
        });

        addToggle("chatgpt_view_access", Capability.STATUS, R.string.chatgpt_status_title, R.string.chatgpt_status_summary);
        addToggle("chatgpt_view_access", Capability.TRAFFIC, R.string.chatgpt_traffic_title, R.string.chatgpt_traffic_summary);
        addToggle("chatgpt_view_access", Capability.LOCAL_AI, R.string.chatgpt_local_ai_title, R.string.chatgpt_local_ai_summary);
        addToggle("chatgpt_view_access", Capability.REPORTS, R.string.chatgpt_reports_title, R.string.chatgpt_reports_summary);
        addToggle("chatgpt_view_access", Capability.DIAGNOSTICS, R.string.chatgpt_diagnostics_title, R.string.chatgpt_diagnostics_summary);

        addToggle("chatgpt_control_access", Capability.FIREWALL, R.string.chatgpt_firewall_title, R.string.chatgpt_firewall_summary);
        addToggle("chatgpt_control_access", Capability.VPN, R.string.chatgpt_vpn_title, R.string.chatgpt_vpn_summary);
        addToggle("chatgpt_control_access", Capability.EXIT_NODES, R.string.chatgpt_exit_nodes_title, R.string.chatgpt_exit_nodes_summary);
        addToggle("chatgpt_control_access", Capability.SCANS, R.string.chatgpt_scans_title, R.string.chatgpt_scans_summary);
        addToggle("chatgpt_control_access", Capability.THREAT_INTELLIGENCE, R.string.chatgpt_threat_intel_title, R.string.chatgpt_threat_intel_summary);
        addToggle("chatgpt_control_access", Capability.DNS, R.string.chatgpt_dns_title, R.string.chatgpt_dns_summary);
        addToggle("chatgpt_control_access", Capability.APP_POLICIES, R.string.chatgpt_app_policies_title, R.string.chatgpt_app_policies_summary);

        addToggle("chatgpt_advanced_access", Capability.CAPTURE_TOOLS, R.string.chatgpt_capture_title, R.string.chatgpt_capture_summary);
        addToggle("chatgpt_advanced_access", Capability.AUTOMATION, R.string.chatgpt_automation_title, R.string.chatgpt_automation_summary);
        addToggle("chatgpt_advanced_access", Capability.QUARANTINE, R.string.chatgpt_quarantine_title, R.string.chatgpt_quarantine_summary);

        allowAll.setOnPreferenceChangeListener((preference, value) -> {
            if ((Boolean) value) {
                new AlertDialog.Builder(requireContext())
                        .setTitle(R.string.chatgpt_allow_all_title)
                        .setMessage(R.string.chatgpt_allow_all_message)
                        .setPositiveButton(R.string.chatgpt_select_all, (dialog, which) -> {
                            settings.setAllSelected(true);
                            render();
                        })
                        .setNegativeButton(android.R.string.cancel, null)
                        .show();
            } else {
                settings.setAllSelected(false);
                render();
            }
            return false;
        });

        reset.setOnPreferenceClickListener(preference -> {
            new AlertDialog.Builder(requireContext())
                    .setTitle(R.string.chatgpt_reset_title)
                    .setMessage(R.string.chatgpt_reset_message)
                    .setPositiveButton(R.string.chatgpt_reset_title, (dialog, which) -> {
                        settings.setAllSelected(false);
                        render();
                    })
                    .setNegativeButton(android.R.string.cancel, null)
                    .show();
            return true;
        });
        render();
    }

    private void addToggle(String categoryKey, Capability capability, int title, int summary) {
        PreferenceCategory category = findPreference(categoryKey);
        SwitchPreferenceCompat toggle = new SwitchPreferenceCompat(requireContext());
        toggle.setKey(capability.preferenceKey());
        toggle.setTitle(title);
        toggle.setSummary(summary);
        toggle.setIconSpaceReserved(false);
        // Use the dedicated choices store, never the in-app AI provider preferences.
        toggle.setPersistent(false);
        toggle.setOnPreferenceChangeListener((preference, value) -> {
            settings.setSelected(capability, (Boolean) value);
            render();
            return false;
        });
        category.addPreference(toggle);
        toggles.put(capability, toggle);
    }

    @Override
    public void onResume() {
        super.onResume();
        render();
        ChatGptDeviceAgent.resume(requireActivity());
    }

    @Override
    public void onPause() {
        ChatGptDeviceAgent.pause(requireActivity());
        super.onPause();
    }

    private void showSetup() {
        if (!ChatGptDeviceSession.isConfigured()) {
            new AlertDialog.Builder(requireContext()).setTitle(R.string.chatgpt_connect_title)
                    .setMessage(R.string.chatgpt_setup_message)
                    .setPositiveButton(R.string.chatgpt_open, (dialog, which) -> openChatGpt())
                    .setNegativeButton(android.R.string.cancel, null).show();
            return;
        }
        if (new ChatGptDeviceSession(requireContext()).isPaired()) {
            new AlertDialog.Builder(requireContext()).setTitle(R.string.chatgpt_connect_title)
                    .setMessage(getString(R.string.chatgpt_link_instructions, BuildConfig.CHATGPT_CONNECTOR_URL + "/mcp"))
                    .setPositiveButton(R.string.chatgpt_open, (dialog, which) -> openChatGpt())
                    .setNegativeButton(android.R.string.cancel, null).show();
            return;
        }
        if (!KotSafeUserManager.isUserAuthenticated(requireContext())) {
            KotSafeUserManager.redirectToLoginWithNotice(requireActivity(), getString(R.string.chatgpt_connect_title));
            return;
        }
        EditText input = new EditText(requireContext());
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setSingleLine(true);
        input.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(43)});
        input.setHint(R.string.chatgpt_pairing_code);
        AlertDialog prompt = new AlertDialog.Builder(requireContext()).setTitle(R.string.chatgpt_pair_device)
                .setMessage(R.string.chatgpt_pairing_instructions).setView(input)
                .setPositiveButton(R.string.chatgpt_pair_device, null)
                .setNegativeButton(android.R.string.cancel, null).create();
        prompt.setOnShowListener(ignored -> prompt.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            String code = input.getText().toString().trim();
            if (!code.matches("[A-Za-z0-9_-]{43}")) { input.setError(getString(R.string.chatgpt_invalid_pairing)); return; }
            input.setText("");
            enrollDevice(code);
            prompt.dismiss();
        }));
        prompt.show();
    }

    private void openChatGpt() {
        Utils.startActivity(requireContext(), new Intent(Intent.ACTION_VIEW, Uri.parse("https://chatgpt.com/plugins")));
    }

    private void enrollDevice(String code) {
        ChatGptDeviceAgent.enroll(requireContext().getApplicationContext(), code, success -> {
            if (!isAdded()) return;
            render();
            if (success) ChatGptDeviceAgent.resume(requireActivity());
            Toast.makeText(requireContext(), success ? R.string.chatgpt_paired : R.string.chatgpt_pair_failed,
                    Toast.LENGTH_LONG).show();
        });
    }

    private void render() {
        if (settings == null || allowAll == null) return;
        for (Map.Entry<Capability, SwitchPreferenceCompat> entry : toggles.entrySet()) {
            entry.getValue().setChecked(settings.isSelected(entry.getKey()));
        }
        int selected = settings.selectedCount();
        allowAll.setChecked(settings.areAllSelected());
        accessSummary.setSummary(getString(R.string.chatgpt_selection_summary,
                selected, Capability.values().length));
        reset.setEnabled(selected > 0);
        boolean paired = new ChatGptDeviceSession(requireContext()).isPaired();
        Preference status = findPreference("chatgpt_connection_status");
        status.setTitle(paired ? R.string.chatgpt_paired : R.string.chatgpt_not_connected);
        status.setSummary(!ChatGptDeviceSession.isConfigured() ? R.string.chatgpt_pending_summary :
                paired ? R.string.chatgpt_paired_summary : R.string.chatgpt_ready_summary);
        findPreference("chatgpt_disconnect").setEnabled(paired);
        ChatGptDeviceAgent.refresh();
    }
}
