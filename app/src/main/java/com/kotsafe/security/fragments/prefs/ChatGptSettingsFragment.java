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

import com.kotsafe.security.CaptureService;
import com.kotsafe.security.R;
import com.kotsafe.security.Utils;
import com.kotsafe.security.ai.ChatGptAccessSettings;
import com.kotsafe.security.ai.ChatGptAccessSettings.Capability;
import com.kotsafe.security.ai.ChatGptConnectionCardPreference;
import com.kotsafe.security.ai.ChatGptConnectionCardPreference.CardVisualState;
import com.kotsafe.security.ai.ChatGptDeviceAgent;
import com.kotsafe.security.ai.ProtectionTimeline;
import com.kotsafe.security.ai.ChatGptDeviceSession;
import com.kotsafe.security.model.KotSafeUserManager;
import com.kotsafe.security.ai.ChatGptDeviceAgent.LinkState;

import java.util.EnumMap;
import java.util.Map;

/** Per-device enrollment and local consent choices for the optional MCP connector. */
public class ChatGptSettingsFragment extends SettingsSubFragment {
    public static final String ARG_HANDOFF = "chatgpt_handoff";
    public static final String ARG_PAIR_ERROR = "chatgpt_pair_error";
    public static final String MCP_GUIDE_URL = "https://github.com/SurajAdhikari0/KotSafe/blob/main/docs/CHATGPT_MCP_SETUP.md";
    private ChatGptAccessSettings settings;
    private ChatGptConnectionCardPreference heroCard;
    private SwitchPreferenceCompat allowAll;
    private SwitchPreferenceCompat autoApproveWrites;
    private Preference accessSummary;
    private Preference reset;
    private boolean enrolling;
    private boolean checking;
    private final Map<Capability, SwitchPreferenceCompat> toggles = new EnumMap<>(Capability.class);

    @Override
    public void onCreatePreferences(Bundle savedInstanceState, String rootKey) {
        settings = new ChatGptAccessSettings(requireContext());
        setPreferencesFromResource(R.xml.pref_chatgpt, rootKey);
        SwitchPreferenceCompat history = findPreference("chatgpt_protection_history");
        history.setOnPreferenceChangeListener((pref, value) -> {
            if (Boolean.TRUE.equals(value)) ProtectionTimeline.enable(requireContext());
            else ProtectionTimeline.clear(requireContext());
            return true;
        });
        toggles.clear();
        heroCard = findPreference("chatgpt_hero_card");
        allowAll = findPreference("chatgpt_allow_all");
        autoApproveWrites = findPreference("chatgpt_auto_approve_writes");
        accessSummary = findPreference("chatgpt_access_summary");
        reset = findPreference("chatgpt_reset_access");

        if (heroCard != null) {
            heroCard.setActionsListener(new ChatGptConnectionCardPreference.ActionsListener() {
                @Override public void onPrimaryActionClicked() {
                    ChatGptDeviceSession session = new ChatGptDeviceSession(requireContext());
                    if (session.isPaired() && linkState(session, session.enrolledId()) == LinkState.CONNECTED) {
                        showSetup();
                    } else {
                        requireBetaConsent(ChatGptSettingsFragment.this::showSetup);
                    }
                }
                @Override public void onRefreshClicked() {
                    if (!new ChatGptDeviceSession(requireContext()).isPaired()) return;
                    checking = true;
                    render();
                    ChatGptDeviceAgent.refresh();
                }
                @Override public void onPairCodeClicked() {
                    if (!ChatGptDeviceSession.isConfigured()) { showSetup(); return; }
                    if (!KotSafeUserManager.isUserAuthenticated(requireContext())) {
                        KotSafeUserManager.redirectToLoginWithNotice(requireActivity(), getString(R.string.chatgpt_connect_title));
                        return;
                    }
                    requireBetaConsent(ChatGptSettingsFragment.this::showManualPairingDialog);
                }
                @Override public void onDisconnectClicked() { confirmDisconnect(); }
            });
        }
        Preference guidePref = findPreference("chatgpt_mcp_guide");
        if (guidePref != null) {
            guidePref.setOnPreferenceClickListener(preference -> {
                openMcpGuide();
                return true;
            });
        }
        Preference diagPref = findPreference("chatgpt_diagnostics");
        if (diagPref != null) {
            diagPref.setOnPreferenceClickListener(preference -> {
                showDiagnosticsDialog();
                return true;
            });
        }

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
                            ChatGptDeviceAgent.refresh();
                            render();
                        })
                        .setNegativeButton(android.R.string.cancel, null)
                        .show();
            } else {
                settings.setAllSelected(false);
                ChatGptDeviceAgent.refresh();
                render();
            }
            return false;
        });

        autoApproveWrites.setOnPreferenceChangeListener((preference, value) -> {
            if ((Boolean) value) {
                new AlertDialog.Builder(requireContext())
                        .setTitle(R.string.chatgpt_auto_approve_writes_title)
                        .setMessage(R.string.chatgpt_auto_approve_writes_message)
                        .setPositiveButton(R.string.chatgpt_auto_approve_writes_confirm, (dialog, which) -> {
                            settings.setAutoApproveWritesEnabled(true);
                            ChatGptDeviceAgent.refresh();
                            render();
                        })
                        .setNegativeButton(android.R.string.cancel, null)
                        .show();
            } else {
                settings.setAutoApproveWritesEnabled(false);
                ChatGptDeviceAgent.refresh();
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
                        ChatGptDeviceAgent.refresh();
                        render();
                    })
                    .setNegativeButton(android.R.string.cancel, null)
                    .show();
            return true;
        });
        render();
        ChatGptDeviceAgent.checkIns().observe(this, check -> {
            checking = false;
            if (isAdded()) render();
        });
        consumeDeepLinkArguments();
    }

    private void consumeDeepLinkArguments() {
        Bundle args = getArguments();
        if (args == null) return;
        String handoff = args.getString(ARG_HANDOFF);
        String pairError = args.getString(ARG_PAIR_ERROR);
        args.remove(ARG_HANDOFF);
        args.remove(ARG_PAIR_ERROR);
        if (handoff != null && handoff.matches("[A-Za-z0-9_-]{43}")) {
            completeHandoff(handoff);
        } else if (pairError != null) {
            Toast.makeText(requireContext(), R.string.chatgpt_pair_failed, Toast.LENGTH_LONG).show();
        }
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
            ChatGptDeviceAgent.refresh();
            render();
            return false;
        });
        category.addPreference(toggle);
        toggles.put(capability, toggle);
    }

    @Override
    public void onResume() {
        super.onResume();
        ChatGptDeviceAgent.resume(requireActivity());
        checking = new ChatGptDeviceSession(requireContext()).isPaired();
        render();
        if (checking) ChatGptDeviceAgent.refresh();
    }

    @Override
    public void onPause() {
        ChatGptDeviceAgent.pause(requireActivity());
        super.onPause();
    }

    public static void showBetaConsentDialog(android.content.Context ctx, Runnable onAccepted) {
        int pad = Math.round(20 * ctx.getResources().getDisplayMetrics().density);
        android.widget.LinearLayout container = new android.widget.LinearLayout(ctx);
        container.setOrientation(android.widget.LinearLayout.VERTICAL);
        container.setPadding(pad, Math.round(8 * ctx.getResources().getDisplayMetrics().density), pad, 0);

        android.widget.CheckBox consentBox = new android.widget.CheckBox(ctx);
        consentBox.setText(R.string.chatgpt_beta_consent_checkbox);
        container.addView(consentBox);

        AlertDialog dialog = new AlertDialog.Builder(ctx)
                .setTitle(R.string.chatgpt_beta_consent_title)
                .setMessage(R.string.chatgpt_beta_consent_message)
                .setView(container)
                .setPositiveButton(R.string.chatgpt_beta_consent_continue, (d, w) -> onAccepted.run())
                .setNeutralButton(R.string.chatgpt_mcp_guide_btn, (d, w) -> {
                    try {
                        ctx.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(MCP_GUIDE_URL)));
                    } catch (Exception ignored) {}
                })
                .setNegativeButton(android.R.string.cancel, null)
                .create();
        dialog.setOnShowListener(d -> {
            android.widget.Button okBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            if (okBtn != null) {
                okBtn.setEnabled(false);
                consentBox.setOnCheckedChangeListener((buttonView, isChecked) -> okBtn.setEnabled(isChecked));
            }
        });
        dialog.show();
    }

    private void requireBetaConsent(Runnable onAccepted) {
        showBetaConsentDialog(requireContext(), onAccepted);
    }

    private void openMcpGuide() {
        try {
            startActivity(new android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(MCP_GUIDE_URL)));
        } catch (Exception ignored) {}
    }

    private void showSetup() {
        if (!ChatGptDeviceSession.isConfigured()) {
            new AlertDialog.Builder(requireContext()).setTitle(R.string.chatgpt_connect_title)
                    .setMessage(R.string.chatgpt_setup_message)
                    .setPositiveButton(R.string.chatgpt_open, (dialog, which) -> openChatGpt())
                    .setNegativeButton(android.R.string.cancel, null).show();
            return;
        }
        ChatGptDeviceSession session = new ChatGptDeviceSession(requireContext());
        String deviceId = session.enrolledId();
        if (deviceId != null) {
            LinkState state = linkState(session, deviceId);
            if (state == LinkState.RECONNECT) {
                selfPair(true);
            } else if (state == LinkState.CONNECTED) {
                openChatGpt();
            } else {
                checking = true;
                render();
                ChatGptDeviceAgent.refresh();
            }
            return;
        }
        if (!KotSafeUserManager.isUserAuthenticated(requireContext())) {
            KotSafeUserManager.redirectToLoginWithNotice(requireActivity(), getString(R.string.chatgpt_connect_title));
            return;
        }
        new AlertDialog.Builder(requireContext())
                .setTitle(R.string.chatgpt_connect_title)
                .setMessage(R.string.chatgpt_connect_auto_message)
                .setPositiveButton(R.string.chatgpt_connect_allow_all, (dialog, which) -> selfPair(false))
                .setNeutralButton(R.string.chatgpt_enter_code_fallback, (dialog, which) -> showManualPairingDialog())
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void selfPair(boolean reconnect) {
        java.util.EnumSet<Capability> capabilities = java.util.EnumSet.allOf(Capability.class);
        if (reconnect) capabilities.removeIf(cap -> !settings.isSelected(cap));
        selfPairWithCapabilities(capabilities, reconnect);
    }

    private void selfPairWithCapabilities(java.util.Collection<Capability> capabilities, boolean preserveChoices) {
        if (enrolling) return;
        enrolling = true;
        render();
        Toast.makeText(requireContext(), R.string.chatgpt_finishing_pair, Toast.LENGTH_SHORT).show();
        String deviceName = android.os.Build.MODEL != null && !android.os.Build.MODEL.trim().isEmpty()
                ? android.os.Build.MODEL.trim() : "KotSafe Android";
        ChatGptDeviceAgent.selfEnroll(requireContext().getApplicationContext(), deviceName,
                capabilities, preserveChoices, success -> {
                    enrolling = false;
                    if (!isAdded()) return;
                    render();
                    if (success) {
                        ChatGptDeviceAgent.resume(requireActivity());
                        ChatGptDeviceAgent.refresh();
                        checking = true;
                        render();
                    } else {
                        String err = ChatGptDeviceAgent.getDiagnostics(requireContext()).lastError;
                        String msg = (err != null && !err.isEmpty())
                                ? getString(R.string.chatgpt_pair_failed) + " (" + err + ")"
                                : getString(R.string.chatgpt_pair_failed);
                        Toast.makeText(requireContext(), msg, Toast.LENGTH_LONG).show();
                    }
                });
    }

    private void completeHandoff(String handoff) {
        Toast.makeText(requireContext(), R.string.chatgpt_finishing_pair, Toast.LENGTH_SHORT).show();
        ChatGptDeviceAgent.completeHandoff(requireContext().getApplicationContext(), handoff, success -> {
            if (!isAdded()) return;
            render();
            if (success) {
                ChatGptDeviceAgent.resume(requireActivity());
                ChatGptDeviceAgent.refresh();
                checking = true;
                render();
            } else {
                Toast.makeText(requireContext(), R.string.chatgpt_pair_failed, Toast.LENGTH_LONG).show();
            }
        });
    }

    private void showManualPairingDialog() {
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

    public static Intent createChatGptLaunchIntent(android.content.Context context) {
        Intent appIntent = context.getPackageManager().getLaunchIntentForPackage("com.openai.chatgpt");
        if (appIntent != null) {
            appIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            return appIntent;
        }
        return new Intent(Intent.ACTION_VIEW, Uri.parse("https://chatgpt.com"));
    }

    private void openChatGpt() {
        Utils.startActivity(requireContext(), createChatGptLaunchIntent(requireContext()));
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
        allowAll.setEnabled(!enrolling);
        if (autoApproveWrites != null) {
            autoApproveWrites.setEnabled(!enrolling);
            autoApproveWrites.setChecked(settings.isAutoApproveWritesEnabled());
        }
        for (Map.Entry<Capability, SwitchPreferenceCompat> entry : toggles.entrySet()) {
            entry.getValue().setEnabled(!enrolling);
            entry.getValue().setChecked(settings.isSelected(entry.getKey()));
        }
        int selected = settings.selectedCount();
        allowAll.setChecked(settings.areAllSelected());
        accessSummary.setSummary(getString(R.string.chatgpt_selection_summary,
                selected, Capability.values().length));
        reset.setEnabled(!enrolling && (selected > 0 || settings.isAutoApproveWritesEnabled()));
        ChatGptDeviceSession session = new ChatGptDeviceSession(requireContext());
        String id = session.enrolledId();
        LinkState state = id == null ? null : linkState(session, id);
        SwitchPreferenceCompat history = findPreference("chatgpt_protection_history");
        history.setEnabled(session.isPaired() && settings.isSelected(Capability.STATUS));
        history.setChecked(ProtectionTimeline.enabled(requireContext()));
        if (heroCard == null) return;

        int totalCaps = Capability.values().length;
        String permsMetric = selected + "/" + totalCaps;
        boolean autoWrites = settings.isAutoApproveWritesEnabled();
        String writeMetric = getString(autoWrites ? R.string.chatgpt_metric_write_auto : R.string.chatgpt_metric_write_ask);
        boolean fwOn = CaptureService.isFirewallRunning();
        String fwMetric = getString(fwOn ? R.string.chatgpt_metric_fw_on : R.string.chatgpt_metric_fw_off);
        String deviceModel = android.os.Build.MODEL != null && !android.os.Build.MODEL.trim().isEmpty()
                ? android.os.Build.MODEL.trim() : "KotSafe Android";

        CardVisualState visualState;
        String badge;
        String titleText;
        String subtitleText;
        String primaryText;
        boolean primaryEnabled;
        boolean showProgress = false;

        if (!ChatGptDeviceSession.isConfigured() && id == null) {
            visualState = CardVisualState.UNCONFIGURED;
            badge = getString(R.string.chatgpt_badge_unavailable);
            titleText = getString(R.string.chatgpt_not_connected);
            subtitleText = getString(R.string.chatgpt_pending_summary);
            primaryText = getString(R.string.chatgpt_open);
            primaryEnabled = !enrolling;
        } else if (enrolling || (id != null && state == null)) {
            visualState = CardVisualState.CHECKING;
            badge = getString(R.string.chatgpt_badge_checking);
            titleText = getString(R.string.chatgpt_checking);
            subtitleText = getString(R.string.chatgpt_verifying);
            primaryText = getString(R.string.chatgpt_checking);
            primaryEnabled = false;
            showProgress = true;
        } else if (state == LinkState.CONNECTED) {
            long time = ChatGptDeviceAgent.checkIns().getValue().lastSuccess;
            String formattedTime = java.text.DateFormat.getDateTimeInstance(
                    java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT).format(new java.util.Date(time));
            visualState = CardVisualState.CONNECTED;
            badge = getString(R.string.chatgpt_badge_connected);
            titleText = getString(R.string.chatgpt_hero_connected_title);
            subtitleText = getString(R.string.chatgpt_hero_connected_desc, deviceModel, formattedTime);
            primaryText = getString(R.string.chatgpt_open);
            primaryEnabled = true;
        } else if (state == LinkState.RECONNECT) {
            visualState = CardVisualState.RECONNECT;
            badge = getString(R.string.chatgpt_badge_reconnect);
            titleText = getString(R.string.chatgpt_link_inactive);
            subtitleText = getString(R.string.chatgpt_reconnect_summary);
            primaryText = getString(R.string.chatgpt_reconnect);
            primaryEnabled = true;
        } else if (state == LinkState.RETRY) {
            visualState = CardVisualState.RETRY;
            badge = getString(R.string.chatgpt_badge_retry);
            titleText = getString(R.string.chatgpt_check_failed);
            subtitleText = getString(R.string.chatgpt_retry_summary);
            primaryText = getString(R.string.chatgpt_retry);
            primaryEnabled = true;
        } else {
            visualState = CardVisualState.DISCONNECTED;
            badge = getString(R.string.chatgpt_badge_ready);
            titleText = getString(R.string.chatgpt_connect_title);
            subtitleText = getString(R.string.chatgpt_hero_disconnected_desc);
            primaryText = getString(R.string.chatgpt_connect_title);
            primaryEnabled = !enrolling;
        }

        heroCard.bindState(
                visualState,
                badge,
                titleText,
                subtitleText,
                primaryText,
                primaryEnabled,
                showProgress,
                id != null,
                permsMetric,
                writeMetric,
                autoWrites,
                fwMetric,
                fwOn,
                !enrolling && id != null);
    }

    private void confirmDisconnect() {
        new AlertDialog.Builder(requireContext())
                .setTitle(R.string.chatgpt_disconnect_title)
                .setMessage(R.string.chatgpt_disconnect_confirm)
                .setPositiveButton(R.string.chatgpt_disconnect_title, (dialog, which) ->
                        ChatGptDeviceAgent.disconnect(requireContext().getApplicationContext(), revoked -> {
                            if (!isAdded()) return;
                            render();
                            Toast.makeText(requireContext(),
                                    revoked ? R.string.chatgpt_disconnected : R.string.chatgpt_local_disconnected,
                                    Toast.LENGTH_LONG).show();
                        }))
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private LinkState linkState(ChatGptDeviceSession session, String id) {
        if (!session.isPaired()) return LinkState.RECONNECT;
        if (checking) return null;
        ChatGptDeviceAgent.CheckIn check = ChatGptDeviceAgent.checkIns().getValue();
        if (check == null || !id.equals(check.deviceId)) return null;
        if (check.state == LinkState.CONNECTED && System.currentTimeMillis() - check.lastSuccess > 75000)
            return LinkState.RETRY;
        return check.state;
    }

    private void showDiagnosticsDialog() {
        ChatGptDeviceAgent.ConnectionDiagnostics diag = ChatGptDeviceAgent.getDiagnostics(requireContext());
        String lastHb = diag.lastHeartbeatMs > 0
                ? java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.MEDIUM)
                        .format(new java.util.Date(diag.lastHeartbeatMs))
                : "Never";
        String err = (diag.lastError == null || diag.lastError.isEmpty()) ? "None" : diag.lastError;
        String retry = diag.nextRetryInSeconds > 0 ? (diag.nextRetryInSeconds + "s") : "Ready";
        String body = "Registration: " + diag.registrationStatus
                + "\nAuth: " + diag.authStatus
                + "\nLast heartbeat: " + lastHb
                + "\nServer: " + diag.serverUrl
                + "\nFailures: " + diag.consecutiveFailures + " (next retry: " + retry + ")"
                + "\nLast error: " + err;
        new androidx.appcompat.app.AlertDialog.Builder(requireContext())
                .setTitle(R.string.chatgpt_diagnostics_title)
                .setMessage(body)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(R.string.chatgpt_recovery_button, (d, w) ->
                        requireBetaConsent(() -> new androidx.appcompat.app.AlertDialog.Builder(requireContext())
                                .setTitle(R.string.chatgpt_recovery_confirm_title)
                                .setMessage(R.string.chatgpt_recovery_confirm_body)
                                .setPositiveButton(R.string.chatgpt_recovery_button, (d2, w2) -> {
                                    java.util.EnumSet<Capability> preserved = java.util.EnumSet.noneOf(Capability.class);
                                    for (Capability cap : Capability.values()) {
                                        if (settings.isSelected(cap)) preserved.add(cap);
                                    }
                                    java.util.EnumSet<Capability> targetCaps = preserved.isEmpty()
                                            ? ChatGptDeviceAgent.defaultExitNodeCapabilities()
                                            : preserved;
                                    new ChatGptDeviceSession(requireContext()).clear();
                                    selfPairWithCapabilities(targetCaps, false);
                                })
                                .setNegativeButton(android.R.string.cancel, null)
                                .show()))
                .show();
    }
}
