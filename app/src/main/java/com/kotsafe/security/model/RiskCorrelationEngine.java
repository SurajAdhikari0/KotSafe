/*
 * This file is part of KotSafe.
 * GPL-3.0 License — see <http://www.gnu.org/licenses/>
 */

package com.kotsafe.security.model;

import android.content.Context;

import com.kotsafe.security.Log;
import com.kotsafe.security.Utils;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Correlates fresh, attributed evidence without equating repeated traffic with malware. */
public class RiskCorrelationEngine {
    private static final String TAG = "RiskCorrelationEngine";

    public static class CorrelationResult {
        public int finalRiskScore;
        public String verdict;
        public String packageName;
        public List<String> signals = new ArrayList<>();
        public String recommendation;

        public CorrelationResult(int score, String verdict) {
            this.finalRiskScore = score;
            this.verdict = verdict;
        }
    }

    private final Context mContext;
    private final SecurityDatabase mDb;

    public RiskCorrelationEngine(Context context) {
        mContext = context.getApplicationContext();
        mDb = SecurityDatabase.getInstance(context);
    }

    // ─── Correlate app behaviour ──────────────────────────────────────────────

    /**
     * Correlates all evidence for a given package name.
     * Returns a combined risk verdict.
     */
    public CorrelationResult correlateApp(String packageName) {
        if (packageName == null || packageName.isEmpty()) return new CorrelationResult(0, "UNKNOWN");
        long updated = 0;
        try {
            updated = mContext.getPackageManager().getPackageInfo(packageName,0).lastUpdateTime;
        } catch (Exception unavailable) { /* unknown installation */ }
        EvidenceCorrelationEngine.Assessment a = EvidenceCorrelationEngine.evaluate(packageName,
                FileHashDbHelper.getInstance(mContext).queryHashesByPackage(packageName),
                mDb.logs().getVisitsForPackage(packageName,50), System.currentTimeMillis(),updated,false,false);
        String verdict = "suspicious".equals(a.verdict) ? EvidenceDbHelper.VERDICT_SUSPICIOUS :
                "likely benign".equals(a.verdict) ? EvidenceDbHelper.VERDICT_SAFE : "UNKNOWN";
        CorrelationResult result = new CorrelationResult(a.score,verdict);
        result.packageName = packageName;
        result.signals.addAll(a.support);
        for (String gap : a.missing) result.signals.add("Missing · " + gap);
        result.recommendation = "UNKNOWN".equals(verdict) ? "Collect recent file and network evidence" :
                a.score > 0 ? "Review app identity and destination evidence" : "Continue monitoring";
        if (a.score >= 40) {
            String detail = String.join(" | ",result.signals);
            boolean duplicate = false;
            for (EvidenceDbHelper.EvidenceRecord row : mDb.evidence().getRecentEvidence(100)) {
                if (packageName.equals(row.packageName) && "CORRELATION_V2".equals(row.source)
                        && detail.equals(row.description) && row.timestamp >= System.currentTimeMillis()-1800000L) {
                    duplicate = true; break;
                }
            }
            if (!duplicate) mDb.evidence().insertEvidence("CORRELATION","App review · "+packageName,
                    detail,a.score,verdict,packageName,packageName,"APP","CORRELATION_V2");
        }
        return result;
    }

    /**
     * Correlates all evidence from the last scan.
     * Looks for cross-app signals (shared C2, shared SDK, etc.)
     */
    public List<CorrelationResult> correlateScanResults() {
        List<CorrelationResult> results = new ArrayList<>();

        // Cross-app correlation: find domains contacted by 3+ distinct apps
        Map<String, Set<String>> domainToApps = new HashMap<>();
        List<UrlVisitLog> recentVisits = mDb.logs().getRecentVisits(500);
        for (UrlVisitLog v : recentVisits) {
            if (v.domain == null || v.packageName == null) continue;
            domainToApps.computeIfAbsent(v.domain, k -> new HashSet<>()).add(v.packageName);
        }

        for (Map.Entry<String, Set<String>> e : domainToApps.entrySet()) {
            Set<String> apps = e.getValue();
            if (apps.size() >= 3) {
                // Multiple distinct apps sharing same domain — possible SDK tracking or malware C2
                String domain = e.getKey();
                HeuristicAnalyzer.HeuristicResult hr = HeuristicAnalyzer.analyzeConnection(
                        domain, null, 443, null);

                if (hr.isSuspicious || hr.isMalicious) {
                    int score = Math.min(60, 30 + hr.riskScore);
                    CorrelationResult cr = new CorrelationResult(score,
                            EvidenceDbHelper.VERDICT_SUSPICIOUS);
                    cr.signals.add("Domain " + domain + " contacted by " + apps.size() + " distinct apps");
                    cr.signals.addAll(hr.findings);
                    cr.recommendation = "Investigate shared domain: " + domain;
                    results.add(cr);

                    List<String> appList = new ArrayList<>(apps);
                    mDb.evidence().insertEvidence(
                            "CORRELATION",
                            "Shared suspicious domain: " + domain,
                            "Contacted by " + apps.size() + " distinct apps: " + appList.subList(0, Math.min(3, appList.size())),
                            score, cr.verdict, null, domain, "DOMAIN", "CORRELATION"
                    );
                }
            }
        }

        return results;
    }
}
