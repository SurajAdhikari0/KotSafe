/*
 * This file is part of KotSafe.
 * GPL-3.0 License — see <http://www.gnu.org/licenses/>
 */

package com.kotsafe.security.model;

import android.content.Context;

import com.kotsafe.security.Log;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * ThreatIntelRouter — central dispatcher for all threat intelligence queries.
 *
 * Architecture:
 *   1. Check TiCacheDb first (no network call if cached and not expired).
 *   2. Route to all enabled providers in order.
 *   3. Merge matched indicator observations without multiplying overlapping votes.
 *   4. Store merged result in TiCacheDb for future lookups.
 *
 * Adding a new provider: implement ThreatIntelProvider, add to buildProviders().
 * No other code changes needed.
 *
 * Query methods:
 *   ThreatIntelRouter.queryHash(sha256)
 *   ThreatIntelRouter.queryIp(ip)
 *   ThreatIntelRouter.queryDomain(domain)
 *   ThreatIntelRouter.queryUrl(url)
 */
public class ThreatIntelRouter {
    private static final String TAG = "ThreatIntelRouter";

    private static ThreatIntelRouter sInstance;

    private final Context mContext;
    private final TiCacheDb mCache;
    private final List<ThreatIntelProvider> mProviders;

    public static synchronized ThreatIntelRouter getInstance(Context context) {
        if (sInstance == null) {
            sInstance = new ThreatIntelRouter(context.getApplicationContext());
        }
        return sInstance;
    }

    private ThreatIntelRouter(Context context) {
        mContext = context;
        mCache = TiCacheDb.getInstance(context);
        mProviders = new CopyOnWriteArrayList<>(buildProviders());
    }

    /** Builds the ordered list of providers. Edit here to add future providers. */
    private List<ThreatIntelProvider> buildProviders() {
        List<ThreatIntelProvider> list = new ArrayList<>();
        list.add(new KotSafeCloudProvider(mContext)); // Primary: Centralized KotSafe Cloud (Neon + OTX + MalwareBazaar + VT)
        list.add(new ThreatFoxProvider(mContext));
        list.add(new URLhausProvider(mContext));
        list.add(new MalwareBazaarProvider(mContext));
        list.add(new OTXProvider(mContext));
        list.add(new VirusTotalProvider(mContext));
        return list;
    }

    /** Force re-evaluation of which providers are available (e.g. after API key change). */
    public void refresh() {
        mProviders.clear();
        mProviders.addAll(buildProviders());
    }

    public boolean hasAnyProvider() {
        for (ThreatIntelProvider p : mProviders) {
            if (p.isAvailable()) return true;
        }
        return false;
    }

    // ─── Public query API ─────────────────────────────────────────────────────

    public ThreatIntelProvider.ThreatReport queryHash(String sha256) {
        if (sha256 == null || !sha256.trim().matches("(?i)[0-9a-f]{64}")) return null;
        String hash = sha256.trim().toLowerCase(java.util.Locale.ROOT);
        return route(hash, "HASH", p -> p.queryHash(hash));
    }

    public ThreatIntelProvider.ThreatReport queryIp(String ip) {
        if (!ThreatIntelAggregator.publicAddress(ip)) return null;
        return route(ip, "IP", p -> p.queryIp(ip));
    }

    public ThreatIntelProvider.ThreatReport queryDomain(String domain) {
        if (domain == null || domain.isEmpty()) return null;
        String host = ThreatIntelAggregator.host(domain);
        if (host == null) return null;
        if (android.util.Patterns.IP_ADDRESS.matcher(host).matches()) {
            return ThreatIntelManager.isPrivateOrLocalIp(host) ? null : queryIp(host);
        }
        return route(host, "DOMAIN", provider -> provider.queryDomain(host));
    }

    public ThreatIntelProvider.ThreatReport queryUrl(String url) {
        return queryDomain(url);
    }

    static String reputationHost(String value) {
        if (value == null || value.trim().isEmpty()) return null;
        String input = value.trim();
        try {
            java.net.URI uri = new java.net.URI(input.contains("://") ? input : "https://" + input);
            if (!"https".equalsIgnoreCase(uri.getScheme()) && !"http".equalsIgnoreCase(uri.getScheme())) return null;
            String host = uri.getHost();
            if (host == null) return null;
            if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
            return host.toLowerCase(java.util.Locale.ROOT);
        } catch (java.net.URISyntaxException invalid) {
            return null;
        }
    }

    // ─── Internal routing ─────────────────────────────────────────────────────

    private interface ProviderQuery {
        ThreatIntelProvider.ThreatReport query(ThreatIntelProvider provider);
    }

    private final java.util.Map<String,Long> nextQuery = new java.util.HashMap<>();
    private final java.util.Map<String,String> providerState = new java.util.concurrent.ConcurrentHashMap<>();

    private final java.util.Map<String,Integer> used = new java.util.HashMap<>();
    private synchronized boolean admit(String code) {
        long now = android.os.SystemClock.elapsedRealtime();
        if (nextQuery.getOrDefault(code,0L) <= now) {
            nextQuery.put(code, now + ("VT".equals(code) ? 15000L : 2000L));
            used.put(code,0);
        }
        int n = used.getOrDefault(code,0);
        if (n >= ("VT".equals(code) ? 1 : 2)) return false;
        used.put(code,n+1);
        return true;
    }

    public java.util.Map<String,String> status() {
        java.util.Map<String,String> out = new java.util.TreeMap<>();
        for (ThreatIntelProvider p : mProviders) {
            String code = p.getProviderCode();
            try {
                out.put(code, p.isAvailable() ? providerState.getOrDefault(code,"not checked") : "unavailable");
            } catch (RuntimeException failure) { out.put(code,"unknown"); }
        }
        return out;
    }

    private ThreatIntelProvider.ThreatReport route(String iocValue, String iocType, ProviderQuery queryFn) {
        long now = System.currentTimeMillis();
        TiCacheDb.CacheEntry cached = mCache.lookup(iocValue);
        if (cached != null && iocType.equals(cached.iocType) && now >= cached.fetchedAt &&
                now - cached.fetchedAt < ThreatIntelAggregator.TTL && cached.expiresAt > now
                && cached.details != null && cached.details.startsWith("TI-v2 | ")) {
            ThreatIntelProvider.ThreatReport report = cacheEntryToReport(cached);
            if (report.hasVerdict()) return report;
        }
        java.util.Map<String,ThreatIntelProvider.ThreatReport> inputs = new java.util.LinkedHashMap<>();
        boolean partial = false;
        java.util.Set<String> queried = new java.util.HashSet<>();
        for (ThreatIntelProvider provider : mProviders) {
            String code = provider.getProviderCode();
            if ("MB".equals(code) && !"HASH".equals(iocType)) continue;
            try {
                if (!provider.isAvailable() || !queried.add(code)) continue;
                if (!admit(code)) {
                    providerState.put(code,"rate limited");
                    partial = true;
                    continue;
                }
                ThreatIntelProvider.ThreatReport result = queryFn.query(provider);
                boolean usable = result != null && result.hasVerdict() && iocValue.equalsIgnoreCase(result.iocValue);
                providerState.put(code,usable ? "responded" : "no verdict");
                if (!usable) { partial = true; continue; }
                inputs.put(code,result);
                if (result.exactSampleMatch && "MB".equals(code)) break;
            } catch (Exception unavailable) {
                partial = true;
                providerState.put(code,"lookup failed");
            }
        }
        ThreatIntelProvider.ThreatReport merged = ThreatIntelAggregator.combine(iocValue,iocType,inputs);
        if (partial && merged.isVerifiedClean()) {
            merged.verdict = "UNKNOWN";
            merged.details = "Incomplete provider coverage";
        }
        if (merged.hasVerdict()) {
            merged.details = "TI-v2 | " + merged.details;
            mCache.store(iocValue,iocType,merged.provider,merged.isMalicious,merged.isSuspicious,
                    merged.riskScore,merged.verdict,merged.malwareFamily,merged.details,
                    partial ? 60000L : ThreatIntelAggregator.TTL);
        }
        return merged;
    }

    private ThreatIntelProvider.ThreatReport cacheEntryToReport(TiCacheDb.CacheEntry e) {
        ThreatIntelProvider.ThreatReport r = new ThreatIntelProvider.ThreatReport();
        r.provider = e.provider + " (cached)";
        r.iocValue = e.iocValue;
        r.iocType = e.iocType;
        r.isMalicious = e.isMalicious;
        r.exactSampleMatch = e.isMalicious && "HASH".equals(e.iocType);
        r.confidence = r.exactSampleMatch ? .95f : e.isSuspicious ? .40f : 0f;
        r.isSuspicious = e.isSuspicious;
        r.riskScore = e.riskScore;
        r.verdict = e.verdict;
        r.malwareFamily = e.malwareFamily;
        r.details = e.details;
        return r;
    }

    /** Returns list of provider names that are currently active. */
    public List<String> getActiveProviderNames() {
        List<String> names = new ArrayList<>();
        for (ThreatIntelProvider p : mProviders) {
            if (p.isAvailable()) names.add(p.getProviderName());
        }
        return names;
    }
}
