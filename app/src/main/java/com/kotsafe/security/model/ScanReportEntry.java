/*
 * This file is part of KotSafe.
 * GPL-3.0 License — see <http://www.gnu.org/licenses/>
 */

package com.kotsafe.security.model;

import java.io.Serializable;

/**
 * Structured model representing the report summary of a completed scan
 * (either Daily Automatic Background Deep Scan or User-Initiated Manual Scan).
 */
public class ScanReportEntry implements Serializable {
    public long id;
    public String scanJobId, originOperationId, originType = "UNKNOWN";
    public String assessmentJson, findingsJson;
    public String runId = java.util.UUID.randomUUID().toString();
    public int signatureVersion;
    public int modelVersion;
    // Exclude local comparison data from fragment arguments and report sharing.
    transient String findingSnapshot, packageSnapshot;
    public String coverageNotes;
    public long timestamp;
    public String scanMode; // "DEEP", "FULL", "FAST"
    public boolean isBackground;
    public int securityScore;
    public int threatsDetected;
    public int suspiciousDetected;
    public int lowRiskCount;
    public int packagesScanned;
    public int splitsScanned;
    public int storageScanned;
    public int ipsScanned;
    public int urlsScanned;
    public long durationMs;
    public String summary;

    public boolean hasCoverage() {
        return AssessmentPolicy.hasCoverage(this);
    }

    public ScanReportEntry() {
        this.timestamp = System.currentTimeMillis();
        this.scanMode = "DEEP";
        this.securityScore = 100;
        this.summary = "";
    }

    public static ScanReportEntry fromScanResult(AntivirusScanEngine.ScanResult result, boolean isBackground, long durationMs) {
        ScanReportEntry entry = new ScanReportEntry();
        entry.timestamp = System.currentTimeMillis();
        entry.runId = result.runId;
        try { entry.assessmentJson = result.coverage.json().put("cache_statistics", result.cacheStatistics == null ? org.json.JSONObject.NULL : new org.json.JSONObject(result.cacheStatistics)).toString(); }
        catch (org.json.JSONException invalid) { throw new IllegalStateException(invalid); }
        entry.findingsJson = AssessmentPolicy.findings(result.evidenceList);
        entry.signatureVersion = AntivirusScanEngine.CURRENT_SIGNATURE_DB_VERSION;
        entry.modelVersion = AntivirusScanEngine.CURRENT_MODEL_VERSION;
        entry.packageSnapshot = result.packageSnapshot.encode();
        if (result.visiblePackages > 0 && result.totalPackagesScanned <= result.visiblePackages) {
            entry.coverageNotes = "Visible app checks " + result.totalPackagesScanned + "/" + result.visiblePackages
                    + " (" + (100L*result.totalPackagesScanned/result.visiblePackages) + "%, including "
                    + result.cachedPackages + " cache-only) · Unreadable apps " + result.unreadablePackages
                    + " · Unreadable splits " + result.unreadableSplits;
        }
        entry.findingSnapshot = ScanComparison.capture(result.evidenceList);
        entry.scanMode = result.scanMode != null ? result.scanMode.name() : "DEEP";
        entry.isBackground = isBackground;
        entry.securityScore = result.securityScore;
        entry.threatsDetected = result.threatsDetected;
        entry.suspiciousDetected = result.suspiciousDetected;
        entry.lowRiskCount = result.lowRiskCount;
        entry.packagesScanned = result.totalPackagesScanned > 0 ? result.totalPackagesScanned : result.userPackagesScanned + result.systemPackagesScanned;
        entry.splitsScanned = result.totalSplitsScanned;
        entry.storageScanned = result.totalStorageScanned;
        entry.ipsScanned = result.totalIpsScanned;
        entry.urlsScanned = result.totalUrlsScanned;
        entry.durationMs = durationMs;

        int totalAssets = entry.packagesScanned + entry.splitsScanned + entry.storageScanned + entry.ipsScanned + entry.urlsScanned;
        if (entry.threatsDetected > 0) {
            entry.summary = String.format(java.util.Locale.US,
                    "⚠️ %d Threat(s) detected across %d items (%s scan)",
                    entry.threatsDetected, totalAssets, entry.scanMode);
        } else if (entry.suspiciousDetected > 0) {
            entry.summary = entry.suspiciousDetected + " suspicious findings require review";
        } else if (totalAssets == 0) {
            entry.summary = "No coverage recorded. Scan outcome unknown.";
        } else {
            entry.summary = String.format(java.util.Locale.US,
                    "✓ 0 threats found across %d items (%s scan)",
                    totalAssets, entry.scanMode);
        }
        return entry;
    }
}
