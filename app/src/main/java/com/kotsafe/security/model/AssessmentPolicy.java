package com.kotsafe.security.model;

import org.json.JSONObject;
import org.json.JSONArray;

/** Effective assessment, separate from immutable raw historical score and observations. */
public final class AssessmentPolicy {
    private AssessmentPolicy() {}
    public static boolean hasCoverage(ScanReportEntry r) {
        if(r.assessmentJson==null) return r.packagesScanned>0||r.splitsScanned>0||r.storageScanned>0||r.ipsScanned>0||r.urlsScanned>0;
        try { JSONObject data=new JSONObject(r.assessmentJson);JSONObject categories=data.getJSONObject("categories");
            java.util.Iterator<String> keys=categories.keys();long checked=0;
            while(keys.hasNext())checked+=categories.getJSONObject(keys.next()).optLong("checked",0);
            return data.optBoolean("validated",false)&&checked>0;
        }catch(Exception invalid){return false;}
    }
    public static boolean isPartial(ScanReportEntry r) {
        if(r.assessmentJson==null)return false; // Legacy evidence remains explicitly limited, not invented modern coverage.
        try{return new JSONObject(r.assessmentJson).optBoolean("partial",true);}catch(Exception invalid){return true;}
    }
    public static ScanReportEntry fromResult(AntivirusScanEngine.ScanResult result) {
        return ScanReportEntry.fromScanResult(result, false, 0);
    }
    public static boolean mayPublishCleanCompletion(AntivirusScanEngine.ScanResult result) {
        return "CLEAN".equals(outcome(fromResult(result)));
    }
    public static Integer score(ScanReportEntry r){return hasCoverage(r)?r.securityScore:null;}
    public static String scoreText(ScanReportEntry r){Integer score=score(r);return score==null?"Unknown":score+"/100";}
    public static String outcome(ScanReportEntry r) {
        if(r.threatsDetected>0)return "THREATS_DETECTED";
        if(!hasCoverage(r))return "UNKNOWN";
        if(r.suspiciousDetected>0)return "SUSPICIOUS";
        return isPartial(r)?"PARTIAL":"CLEAN";
    }
    public static JSONObject project(ScanReportEntry r) throws Exception {
        return new JSONObject().put("score",score(r)==null?JSONObject.NULL:score(r)).put("security_score",score(r)==null?JSONObject.NULL:score(r))
            .put("security_outcome",outcome(r)).put("error_code",hasCoverage(r)?JSONObject.NULL:"SCAN_NO_COVERAGE")
            .put("coverage_recorded",hasCoverage(r)).put("coverage",r.assessmentJson==null?JSONObject.NULL:new JSONObject(r.assessmentJson))
            .put("coverage_basis",r.assessmentJson==null?"LEGACY_RECORDED_COUNTS":"CURRENT_JOB_INSPECTIONS");
    }
    public static String findings(java.util.List<AntivirusEvidenceItem> items) {
        JSONArray out=new JSONArray();try { if(items!=null)for(AntivirusEvidenceItem item:items) {
            // Deliberately omit file paths, URLs, hashes and package identifiers from remote findings.
            if(item==null||AntivirusEvidenceItem.SEVERITY_CLEAN.equals(item.severity))continue;
            out.put(new JSONObject().put("severity",item.severity).put("category",item.type)
                .put("title",item.type+" inspection finding").put("resolved",item.isQuarantined||AntivirusEvidenceItem.SEVERITY_RESOLVED.equals(item.severity)));
        }}catch(Exception invalid){throw new IllegalStateException("Could not serialize evidence",invalid);}return out.toString();
    }
}
