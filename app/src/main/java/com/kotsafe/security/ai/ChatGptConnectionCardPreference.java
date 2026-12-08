package com.kotsafe.security.ai;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.util.AttributeSet;
import android.view.View;
import android.widget.ImageView;
import android.widget.ProgressBar;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.core.widget.ImageViewCompat;
import androidx.preference.Preference;
import androidx.preference.PreferenceViewHolder;

import com.google.android.material.button.MaterialButton;
import com.kotsafe.security.R;

/**
 * Custom hero connection card rendered at the top of Connect with ChatGPT settings.
 * Displays live connection state, metrics strip, primary action, check-in refresh,
 * and a clear destructive Disconnect action once connected.
 */
public class ChatGptConnectionCardPreference extends Preference {
    public enum CardVisualState {
        UNCONFIGURED, DISCONNECTED, CHECKING, CONNECTED, RETRY, RECONNECT
    }

    public interface ActionsListener {
        void onPrimaryActionClicked();
        void onRefreshClicked();
        void onPairCodeClicked();
        void onDisconnectClicked();
    }

    private CardVisualState visualState = CardVisualState.DISCONNECTED;
    private String badgeText = "";
    private String heroTitle = "";
    private String heroSubtitle = "";
    private String primaryLabel = "";
    private boolean primaryEnabled = true;
    private boolean showProgress = false;
    private boolean showMetrics = false;
    private boolean showRefresh = false;
    private boolean showPairCode = false;
    private boolean showDisconnect = false;
    private String permsMetric = "0/15";
    private String writeModeMetric = "";
    private boolean autoApproveActive = false;
    private String protectionMetric = "";
    private boolean firewallActive = false;
    private ActionsListener listener;

    public ChatGptConnectionCardPreference(@NonNull Context context, @Nullable AttributeSet attrs, int defStyleAttr, int defStyleRes) {
        super(context, attrs, defStyleAttr, defStyleRes);
        setLayoutResource(R.layout.pref_chatgpt_hero_card);
        setSelectable(false);
    }

    public ChatGptConnectionCardPreference(@NonNull Context context, @Nullable AttributeSet attrs, int defStyleAttr) {
        this(context, attrs, defStyleAttr, 0);
    }

    public ChatGptConnectionCardPreference(@NonNull Context context, @Nullable AttributeSet attrs) {
        this(context, attrs, 0);
    }

    public ChatGptConnectionCardPreference(@NonNull Context context) {
        this(context, null);
    }

    public void setActionsListener(@Nullable ActionsListener listener) {
        this.listener = listener;
    }

    public void bindState(CardVisualState state, String badge, String title, String subtitle,
                          String primaryBtnText, boolean primaryBtnEnabled, boolean progress,
                          boolean paired, String permsVal, String writeVal, boolean autoWrites,
                          String fwVal, boolean fwOn, boolean canDisconnect) {
        this.visualState = state;
        this.badgeText = badge;
        this.heroTitle = title;
        this.heroSubtitle = subtitle;
        this.primaryLabel = primaryBtnText;
        this.primaryEnabled = primaryBtnEnabled;
        this.showProgress = progress;
        this.showMetrics = paired;
        this.permsMetric = permsVal;
        this.writeModeMetric = writeVal;
        this.autoApproveActive = autoWrites;
        this.protectionMetric = fwVal;
        this.firewallActive = fwOn;
        this.showRefresh = paired && !progress && (state == CardVisualState.CONNECTED || state == CardVisualState.RETRY);
        this.showPairCode = !paired && state == CardVisualState.DISCONNECTED;
        this.showDisconnect = canDisconnect;
        notifyChanged();
    }

    @Override
    public void onBindViewHolder(@NonNull PreferenceViewHolder holder) {
        super.onBindViewHolder(holder);
        Context ctx = getContext();

        View container = holder.findViewById(R.id.chatgpt_hero_container);
        View iconBg = holder.findViewById(R.id.chatgpt_hero_icon_bg);
        ImageView icon = (ImageView) holder.findViewById(R.id.chatgpt_hero_icon);
        ProgressBar progress = (ProgressBar) holder.findViewById(R.id.chatgpt_hero_progress);
        TextView badge = (TextView) holder.findViewById(R.id.chatgpt_hero_status_badge);
        TextView title = (TextView) holder.findViewById(R.id.chatgpt_hero_title);
        TextView subtitle = (TextView) holder.findViewById(R.id.chatgpt_hero_subtitle);
        View featuresRow = holder.findViewById(R.id.chatgpt_hero_features_row);
        View metricsRow = holder.findViewById(R.id.chatgpt_hero_metrics_row);
        TextView permsVal = (TextView) holder.findViewById(R.id.chatgpt_metric_perms_val);
        TextView writesVal = (TextView) holder.findViewById(R.id.chatgpt_metric_writes_val);
        TextView fwVal = (TextView) holder.findViewById(R.id.chatgpt_metric_fw_val);
        MaterialButton btnPrimary = (MaterialButton) holder.findViewById(R.id.chatgpt_btn_primary);
        MaterialButton btnRefresh = (MaterialButton) holder.findViewById(R.id.chatgpt_btn_refresh);
        MaterialButton btnPairCode = (MaterialButton) holder.findViewById(R.id.chatgpt_btn_pair_code);
        TextView btnDisconnect = (TextView) holder.findViewById(R.id.chatgpt_btn_disconnect);

        if (container == null || btnPrimary == null) return;

        int accentColor;
        int badgeBgRes;
        int badgeTextColor;
        int primaryBg;
        int primaryText = Color.WHITE;
        int iconTint;
        int strokeColor;

        switch (visualState) {
            case CONNECTED:
                accentColor = ContextCompat.getColor(ctx, R.color.ks_accent);
                badgeBgRes = R.drawable.ks_bg_badge_green;
                badgeTextColor = ContextCompat.getColor(ctx, R.color.ks_accent);
                primaryBg = ContextCompat.getColor(ctx, R.color.tacticalGreen);
                primaryText = Color.WHITE;
                iconTint = ContextCompat.getColor(ctx, R.color.ks_accent);
                strokeColor = ContextCompat.getColor(ctx, R.color.ks_accent);
                break;
            case RETRY:
            case RECONNECT:
                accentColor = ContextCompat.getColor(ctx, R.color.ks_amber);
                badgeBgRes = R.drawable.ks_bg_badge_amber;
                badgeTextColor = ContextCompat.getColor(ctx, R.color.ks_amber);
                primaryBg = Color.parseColor("#B45309");
                primaryText = Color.WHITE;
                iconTint = ContextCompat.getColor(ctx, R.color.ks_amber);
                strokeColor = ContextCompat.getColor(ctx, R.color.ks_amber);
                break;
            case CHECKING:
                accentColor = ContextCompat.getColor(ctx, R.color.ks_blue);
                badgeBgRes = R.drawable.ks_bg_badge_blue;
                badgeTextColor = ContextCompat.getColor(ctx, R.color.ks_blue);
                primaryBg = ContextCompat.getColor(ctx, R.color.ks_navy);
                primaryText = Color.WHITE;
                iconTint = ContextCompat.getColor(ctx, R.color.ks_blue);
                strokeColor = ContextCompat.getColor(ctx, R.color.ks_blue);
                break;
            case UNCONFIGURED:
                accentColor = ContextCompat.getColor(ctx, R.color.ks_grey);
                badgeBgRes = R.drawable.badge_pill_closed;
                badgeTextColor = ContextCompat.getColor(ctx, R.color.ks_grey);
                primaryBg = ContextCompat.getColor(ctx, R.color.ks_navy);
                primaryText = Color.WHITE;
                iconTint = ContextCompat.getColor(ctx, R.color.ks_grey);
                strokeColor = ContextCompat.getColor(ctx, R.color.ks_stroke);
                break;
            case DISCONNECTED:
            default:
                accentColor = ContextCompat.getColor(ctx, R.color.ks_blue);
                badgeBgRes = R.drawable.ks_bg_badge_blue;
                badgeTextColor = ContextCompat.getColor(ctx, R.color.ks_blue);
                primaryBg = Color.parseColor("#3D1F8A");
                primaryText = Color.WHITE;
                iconTint = ContextCompat.getColor(ctx, R.color.ks_blue);
                strokeColor = ContextCompat.getColor(ctx, R.color.ks_stroke);
                break;
        }

        if (container.getBackground() instanceof GradientDrawable) {
            GradientDrawable bg = (GradientDrawable) container.getBackground().mutate();
            int px = Math.round(1.5f * ctx.getResources().getDisplayMetrics().density);
            bg.setStroke(px, strokeColor);
        }
        if (iconBg != null && iconBg.getBackground() instanceof GradientDrawable) {
            GradientDrawable iconCircle = (GradientDrawable) iconBg.getBackground().mutate();
            iconCircle.setStroke(Math.round(ctx.getResources().getDisplayMetrics().density), accentColor);
        }
        if (icon != null) {
            ImageViewCompat.setImageTintList(icon, ColorStateList.valueOf(iconTint));
        }

        if (progress != null) progress.setVisibility(showProgress ? View.VISIBLE : View.GONE);
        if (badge != null) {
            badge.setText(badgeText);
            badge.setBackgroundResource(badgeBgRes);
            badge.setTextColor(badgeTextColor);
        }
        if (title != null) title.setText(heroTitle);
        if (subtitle != null) subtitle.setText(heroSubtitle);

        if (featuresRow != null) featuresRow.setVisibility(showMetrics ? View.GONE : View.VISIBLE);
        if (metricsRow != null) metricsRow.setVisibility(showMetrics ? View.VISIBLE : View.GONE);
        if (permsVal != null) permsVal.setText(permsMetric);
        if (writesVal != null) {
            writesVal.setText(writeModeMetric);
            writesVal.setTextColor(ContextCompat.getColor(ctx,
                    autoApproveActive ? R.color.ks_amber : R.color.ks_ink));
        }
        if (fwVal != null) {
            fwVal.setText(protectionMetric);
            fwVal.setTextColor(ContextCompat.getColor(ctx,
                    firewallActive ? R.color.ks_accent : R.color.ks_grey));
        }

        btnPrimary.setText(primaryLabel);
        btnPrimary.setEnabled(primaryEnabled);
        btnPrimary.setAlpha(primaryEnabled ? 1.0f : 0.65f);
        btnPrimary.setBackgroundTintList(ColorStateList.valueOf(primaryBg));
        btnPrimary.setTextColor(primaryText);
        btnPrimary.setOnClickListener(v -> {
            if (listener != null) listener.onPrimaryActionClicked();
        });

        if (btnRefresh != null) {
            btnRefresh.setVisibility(showRefresh ? View.VISIBLE : View.GONE);
            btnRefresh.setOnClickListener(v -> {
                if (listener != null) listener.onRefreshClicked();
            });
        }
        if (btnPairCode != null) {
            btnPairCode.setVisibility(showPairCode ? View.VISIBLE : View.GONE);
            btnPairCode.setOnClickListener(v -> {
                if (listener != null) listener.onPairCodeClicked();
            });
        }
        if (btnDisconnect != null) {
            btnDisconnect.setVisibility(showDisconnect ? View.VISIBLE : View.GONE);
            btnDisconnect.setEnabled(!showProgress);
            btnDisconnect.setOnClickListener(v -> {
                if (listener != null) listener.onDisconnectClicked();
            });
        }
    }
}
