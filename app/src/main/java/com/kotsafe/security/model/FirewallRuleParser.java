package com.kotsafe.security.model;

import java.net.IDN;
import java.net.InetAddress;
import java.util.List;
import java.util.Locale;

/** Literal policy parsing. Hostnames are never sent through a DNS lookup to create IP rules. */
public final class FirewallRuleParser {
    private FirewallRuleParser() {}

    public static int[] uids(List<String> apps, java.util.function.ToIntFunction<String> resolvePackage) {
        java.util.Set<Integer> result = new java.util.LinkedHashSet<>();
        for (String app : apps) {
            if (app == null) throw new IllegalArgumentException("Missing app rule");
            app = app.trim();
            int uid;
            if (isAllDigits(app)) {
                uid = Integer.parseInt(app);
            } else {
                if (!isValidPackageName(app))
                    throw new IllegalArgumentException("Invalid app rule");
                uid = resolvePackage.applyAsInt(app);
            }
            // An uninstalled package contributes no UID; never invent an exception for it.
            if (uid >= 0) result.add(uid);
        }
        int[] values = new int[result.size()];
        int index = 0;
        for (int uid : result) values[index++] = uid;
        return values;
    }

    private static boolean isAllDigits(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    private static boolean isValidPackageName(String s) {
        if (s.isEmpty()) return false;
        int start = 0;
        int len = s.length();
        while (start <= len) {
            int dot = s.indexOf('.', start);
            int end = dot < 0 ? len : dot;
            if (end <= start) return false;
            char first = s.charAt(start);
            if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_')) {
                return false;
            }
            for (int i = start + 1; i < end; i++) {
                char c = s.charAt(i);
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9') || c == '_')) {
                    return false;
                }
            }
            if (dot < 0) break;
            start = dot + 1;
        }
        return true;
    }

    private static boolean isIpCharsOnly(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
            if (!ok) return false;
        }
        return true;
    }

    private static boolean isIpv4OrNumericDot(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || c == '.')) return false;
        }
        return true;
    }

    private static boolean isPureAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) >= 128) return false;
        }
        return true;
    }

    private static boolean isValidAsciiDomainLabels(String host) {
        int len = host.length();
        int start = 0;
        while (start <= len) {
            int dot = host.indexOf('.', start);
            int end = dot < 0 ? len : dot;
            int labelLen = end - start;
            if (labelLen < 1 || labelLen > 63) return false;
            char first = host.charAt(start);
            char last = host.charAt(end - 1);
            if (!isLowerAlnum(first) || !isLowerAlnum(last)) return false;
            for (int i = start + 1; i < end - 1; i++) {
                char c = host.charAt(i);
                if (!isLowerAlnum(c) && c != '-') return false;
            }
            if (dot < 0) break;
            start = dot + 1;
        }
        return true;
    }

    private static boolean isLowerAlnum(char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }

    public static String ip(String value) {
        if (value == null) return null;
        String trimmed = value.trim();
        int slash = trimmed.indexOf('/');
        if (slash >= 0 && trimmed.indexOf('/', slash + 1) >= 0) return null;
        String literal = slash >= 0 ? trimmed.substring(0, slash) : trimmed;
        if (literal.isEmpty() || !isIpCharsOnly(literal)) return null;
        int family;
        try {
            if (literal.indexOf(':') >= 0) {
                if (literal.indexOf('.') >= 0) return null; // Keep IPv4-mapped forms unambiguous.
                byte[] bytes = InetAddress.getByName(literal).getAddress();
                if (bytes.length != 16) return null;
                literal = InetAddress.getByAddress(bytes).getHostAddress();
                family = 6;
            } else {
                int dots = 0;
                int start = 0;
                int len = literal.length();
                while (start <= len) {
                    int dot = literal.indexOf('.', start);
                    int end = dot < 0 ? len : dot;
                    int octLen = end - start;
                    if (octLen < 1 || octLen > 3) return null;
                    if (octLen > 1 && literal.charAt(start) == '0') return null;
                    int val = 0;
                    for (int i = start; i < end; i++) {
                        char c = literal.charAt(i);
                        if (c < '0' || c > '9') return null;
                        val = val * 10 + (c - '0');
                    }
                    if (val > 255) return null;
                    if (dot < 0) break;
                    dots++;
                    start = dot + 1;
                }
                if (dots != 3) return null;
                family = 4;
            }
            int prefix = family == 4 ? 32 : 128;
            if (slash >= 0) {
                String pfx = trimmed.substring(slash + 1);
                if (pfx.isEmpty() || pfx.length() > 3 || !isAllDigits(pfx)) return null;
                prefix = Integer.parseInt(pfx);
                if (prefix > (family == 4 ? 32 : 128)) return null;
            }
            return literal + "/" + prefix;
        } catch (Exception invalid) {
            return null;
        }
    }

    public static String domain(String value) {
        if (value == null) return null;
        String host = value.trim();
        if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        if (host.isEmpty()) return null;
        if (isPureAscii(host)) {
            host = host.toLowerCase(Locale.ROOT);
        } else {
            try { host = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT); }
            catch (IllegalArgumentException invalid) { return null; }
        }
        if (host.isEmpty() || host.length() > 253) return null;
        if (!isValidAsciiDomainLabels(host)) return null;
        if (isIpv4OrNumericDot(host) && ip(host) != null) return null;
        return host;
    }

    private static boolean isWhitespace(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    public static void feedLine(String line, List<String> hosts, List<String> ips) {
        if (line == null) return;
        int hash = line.indexOf('#');
        int end = hash >= 0 ? hash : line.length();
        int start = 0;
        while (start < end && isWhitespace(line.charAt(start))) start++;
        while (end > start && isWhitespace(line.charAt(end - 1))) end--;
        if (start >= end) return;
        if (end - start >= 2 && line.charAt(start) == '/' && line.charAt(start + 1) == '/') return;

        int firstSpace = start;
        while (firstSpace < end && !isWhitespace(line.charAt(firstSpace))) firstSpace++;
        if (firstSpace < end) {
            String first = line.substring(start, firstSpace);
            if (first.equals("0.0.0.0") || first.equals("127.0.0.1") || first.equals("::")) {
                int pos = firstSpace;
                while (pos < end) {
                    while (pos < end && isWhitespace(line.charAt(pos))) pos++;
                    int tokEnd = pos;
                    while (tokEnd < end && !isWhitespace(line.charAt(tokEnd))) tokEnd++;
                    if (tokEnd > pos) {
                        String tok = line.substring(pos, tokEnd);
                        String host = domain(tok);
                        if (host != null && host.indexOf('.') >= 0) hosts.add(host);
                    }
                    pos = tokEnd;
                }
            }
            return;
        }

        String text = line.substring(start, end);
        boolean hasSlash = text.indexOf('/') >= 0;
        boolean maybeIp = isIpCharsOnly(text) || hasSlash;
        if (maybeIp) {
            String address = ip(text);
            if (address != null) {
                ips.add(address);
                return;
            }
            if (hasSlash || isIpv4OrNumericDot(text)) return;
        }
        String host = domain(text);
        // Do not turn a malformed numeric IP/CIDR into a domain rule.
        if (host != null && host.indexOf('.') >= 0 && !isIpv4OrNumericDot(text) && !hasSlash) {
            hosts.add(host);
        }
    }
}
