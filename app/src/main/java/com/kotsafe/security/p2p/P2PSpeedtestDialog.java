/*
 * KotSafe - P2P Mesh Speedtest & Live Throughput Dialog
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.p2p;

import android.graphics.Color;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.FragmentManager;

import com.google.android.material.bottomsheet.BottomSheetDialogFragment;
import com.google.android.material.button.MaterialButton;
import com.kotsafe.security.R;

import java.util.Locale;

/**
 * Interactive bottom sheet visualizer for peer-to-peer latency, packet jitter,
 * packet loss, and live downlink/uplink throughput.
 */
public class P2PSpeedtestDialog extends BottomSheetDialogFragment {
    public static final String TAG = "P2PSpeedtestDialog";

    private final P2PSpeedtestEngine mEngine = new P2PSpeedtestEngine();

    private TextView mTvServerBadge;
    private TextView mTvServerName;
    private TextView mTvGradeBadge;
    private TextView mTvPhaseStatus;
    private TextView mTvPrimaryValue;
    private TextView mTvPrimaryUnit;
    private ProgressBar mPbSpeedometer;

    private TextView mTvGridPing;
    private TextView mTvGridJitter;
    private TextView mTvGridLoss;
    private TextView mTvGridDownload;
    private TextView mTvGridUpload;
    private TextView mTvRatingSummary;

    private MaterialButton mBtnRetest;
    private MaterialButton mBtnDone;

    public static void show(@NonNull FragmentManager fm) {
        P2PSpeedtestDialog dialog = new P2PSpeedtestDialog();
        dialog.show(fm, TAG);
    }

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.dialog_p2p_speedtest, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        mTvServerBadge = view.findViewById(R.id.tv_speedtest_server_badge);
        mTvServerName = view.findViewById(R.id.tv_speedtest_server_name);
        mTvGradeBadge = view.findViewById(R.id.tv_speedtest_grade_badge);
        mTvPhaseStatus = view.findViewById(R.id.tv_speedtest_phase_status);
        mTvPrimaryValue = view.findViewById(R.id.tv_speedtest_primary_value);
        mTvPrimaryUnit = view.findViewById(R.id.tv_speedtest_primary_unit);
        mPbSpeedometer = view.findViewById(R.id.pb_speedometer);

        mTvGridPing = view.findViewById(R.id.tv_grid_ping);
        mTvGridJitter = view.findViewById(R.id.tv_grid_jitter);
        mTvGridLoss = view.findViewById(R.id.tv_grid_loss);
        mTvGridDownload = view.findViewById(R.id.tv_grid_download);
        mTvGridUpload = view.findViewById(R.id.tv_grid_upload);
        mTvRatingSummary = view.findViewById(R.id.tv_speedtest_rating_summary);

        mBtnRetest = view.findViewById(R.id.btn_speedtest_retest);
        mBtnDone = view.findViewById(R.id.btn_speedtest_done);

        mBtnRetest.setOnClickListener(v -> runBenchmark());
        mBtnDone.setOnClickListener(v -> dismiss());

        setupNodeHeader();
        runBenchmark();
    }

    private void setupNodeHeader() {
        if (getContext() == null) return;
        GatewayProfile activeProfile = GatewayProfileManager.getActiveProfile(getContext());
        if (activeProfile != null) {
            mTvServerBadge.setText(activeProfile.getCountryBadge());
            mTvServerName.setText(activeProfile.name);
        } else {
            mTvServerBadge.setText("🌐 Local Mesh Loopback");
            mTvServerName.setText("Exit Gateway Diagnostic");
        }
    }

    private void runBenchmark() {
        if (getContext() == null) return;
        mBtnRetest.setEnabled(false);
        mTvGradeBadge.setText("BENCHMARKING");
        mTvGradeBadge.setTextColor(Color.parseColor("#38BDF8"));
        mTvRatingSummary.setText("Testing peer-to-peer connection performance...");

        mEngine.startSpeedtest(getContext(), new P2PSpeedtestEngine.SpeedtestListener() {
            @Override
            public void onPhaseChanged(P2PSpeedtestEngine.Phase phase, String statusMessage) {
                if (mTvPhaseStatus != null) {
                    mTvPhaseStatus.setText(statusMessage.toUpperCase(Locale.ROOT));
                }
            }

            @Override
            public void onPingProgress(int currentPingMs, int jitterMs, float lossPercent, int probeNumber, int totalProbes) {
                if (mTvPrimaryValue != null) {
                    mTvPrimaryValue.setText(String.valueOf(currentPingMs));
                }
                if (mTvPrimaryUnit != null) {
                    mTvPrimaryUnit.setText("ms Latency (RTT)");
                }
                if (mTvGridPing != null) {
                    mTvGridPing.setText(currentPingMs + " ms");
                }
                if (mTvGridJitter != null) {
                    mTvGridJitter.setText(jitterMs + " ms");
                }
                if (mTvGridLoss != null) {
                    mTvGridLoss.setText(String.format(Locale.US, "%.1f%%", lossPercent));
                }
                if (mPbSpeedometer != null) {
                    mPbSpeedometer.setProgress((int) ((probeNumber / (float) totalProbes) * 33f));
                }
            }

            @Override
            public void onDownloadProgress(float currentMbps, float progressPercent) {
                if (mTvPrimaryValue != null) {
                    mTvPrimaryValue.setText(String.format(Locale.US, "%.1f", currentMbps));
                }
                if (mTvPrimaryUnit != null) {
                    mTvPrimaryUnit.setText("Mbps Downlink");
                }
                if (mTvGridDownload != null) {
                    mTvGridDownload.setText(String.format(Locale.US, "%.1f Mbps", currentMbps));
                }
                if (mPbSpeedometer != null) {
                    mPbSpeedometer.setProgress(33 + (int) (progressPercent * 0.33f));
                }
            }

            @Override
            public void onUploadProgress(float currentMbps, float progressPercent) {
                if (mTvPrimaryValue != null) {
                    mTvPrimaryValue.setText(String.format(Locale.US, "%.1f", currentMbps));
                }
                if (mTvPrimaryUnit != null) {
                    mTvPrimaryUnit.setText("Mbps Uplink");
                }
                if (mTvGridUpload != null) {
                    mTvGridUpload.setText(String.format(Locale.US, "%.1f Mbps", currentMbps));
                }
                if (mPbSpeedometer != null) {
                    mPbSpeedometer.setProgress(66 + (int) (progressPercent * 0.34f));
                }
            }

            @Override
            public void onSpeedtestComplete(P2PSpeedtestEngine.SpeedtestResult result) {
                if (mBtnRetest != null) mBtnRetest.setEnabled(true);
                if (mTvGradeBadge != null) {
                    mTvGradeBadge.setText(result.qualityGrade);
                    if (result.qualityGrade.contains("A")) {
                        mTvGradeBadge.setTextColor(Color.parseColor("#00E676"));
                    } else if (result.qualityGrade.contains("B")) {
                        mTvGradeBadge.setTextColor(Color.parseColor("#38BDF8"));
                    } else {
                        mTvGradeBadge.setTextColor(Color.parseColor("#F59E0B"));
                    }
                }
                if (mTvRatingSummary != null) {
                    mTvRatingSummary.setText(result.qualitySummary);
                }
                if (mTvPrimaryValue != null) {
                    mTvPrimaryValue.setText(String.format(Locale.US, "%.1f", result.downloadMbps));
                }
                if (mTvPrimaryUnit != null) {
                    mTvPrimaryUnit.setText("Mbps Finished");
                }
                if (mPbSpeedometer != null) {
                    mPbSpeedometer.setProgress(100);
                }
            }

            @Override
            public void onSpeedtestError(String errorMessage) {
                if (mBtnRetest != null) mBtnRetest.setEnabled(true);
                if (mTvRatingSummary != null) {
                    mTvRatingSummary.setText("Benchmark error: " + errorMessage);
                }
            }
        });
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        mEngine.cancel();
    }
}

