package com.kotsafe.security.model;

import android.content.Context;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Reconciles only dashboard-owned rules; manual and intelligence rules are retained. */
public final class DashboardPolicyStore {
    private DashboardPolicyStore() {}

    public static int apply(Context context, String userId, List<?> input) {
        if (userId == null || userId.isEmpty() || input.size() > 200) throw new IllegalArgumentException("Invalid dashboard policy");
        List<SecurityRulesDb.SecurityRule> next = new ArrayList<>();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Object item : input) {
            if (!(item instanceof Map)) throw new IllegalArgumentException("Invalid rule");
            Map<?, ?> value = (Map<?, ?>) item;
            if (!(value.get("domain") instanceof String) || !(value.get("action") instanceof String)) throw new IllegalArgumentException("Invalid rule fields");
            String domain = ((String) value.get("domain")).trim().toLowerCase(Locale.ROOT);
            String action = (String) value.get("action");
            String host = domain;
            if (host.length() > 253 || !host.contains(".") || !host.substring(host.lastIndexOf('.') + 1).matches("[a-z][a-z0-9-]*")
                    || !("ALLOW".equals(action) || "BLOCK".equals(action)) || !seen.add(domain)) throw new IllegalArgumentException("Invalid domain policy");
            for (String label : host.split("\\.", -1))
                if (!label.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) throw new IllegalArgumentException("Invalid domain label");
            if (value.containsKey("enabled") && !(value.get("enabled") instanceof Boolean)) throw new IllegalArgumentException("Invalid enabled flag");
            String protectedHost = domain.startsWith("*.") ? domain.substring(2) : domain;
            if ("BLOCK".equals(action)) for (String critical : new String[]{"kotsafe.com","google.com","android.com","googleapis.com","gstatic.com","firebaseio.com","firebaseapp.com","googleusercontent.com","1e100.net","cloudflare.com","cloudflare-dns.com"})
                if (protectedHost.equals(critical) || protectedHost.endsWith("." + critical)) throw new IllegalArgumentException("Protected service domain");
            if (Boolean.FALSE.equals(value.get("enabled"))) continue;
            SecurityRulesDb.SecurityRule rule = new SecurityRulesDb.SecurityRule();
            rule.type = SecurityRulesDb.TYPE_DOMAIN; rule.value = domain;
            rule.action = "ALLOW".equals(action) ? SecurityRulesDb.ACTION_ALLOW : SecurityRulesDb.ACTION_BLOCK;
            rule.scope = SecurityRulesDb.SCOPE_DOMAIN_WIDE; rule.source = "DashboardPolicy:" + userId;
            rule.reason = "Website policy from your account";
            rule.priority = "ALLOW".equals(action) ? SecurityRulesDb.PRIORITY_USER_ALLOW : SecurityRulesDb.PRIORITY_EXPLICIT_BLOCK;
            next.add(rule);
        }
        SecurityRulesDb db = SecurityRulesDb.getInstance(context);
        db.replaceDashboardRules(next);
        SecurityBlocklistManager manager = SecurityBlocklistManager.getInstance(context);
        manager.reloadCache(); manager.syncWithCaptureService();
        return next.size();
    }
}
