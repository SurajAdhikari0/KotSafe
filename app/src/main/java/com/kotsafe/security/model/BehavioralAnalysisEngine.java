package com.kotsafe.security.model;

import java.util.*;

/** Shadow analysis of already attributed, recent, flagged visits. No independent votes. */
final class BehavioralAnalysisEngine {
    private final Map<String,SortedSet<Long>> allowed = new TreeMap<>(), blocked = new TreeMap<>();

    void add(String host, long time, boolean denied) {
        (denied ? blocked : allowed).computeIfAbsent(host,k -> new TreeSet<>()).add(time);
    }

    private static boolean cluster(SortedSet<Long> times,int count,long span) {
        Deque<Long> recent = new ArrayDeque<>();
        for (long time : times) {
            while (!recent.isEmpty() && time - recent.peekFirst() > span) recent.removeFirst();
            // Coalesce near-simultaneous records for one destination.
            if (recent.isEmpty() || time - recent.peekLast() >= 1000) recent.addLast(time);
            if (recent.size() >= count) return true;
        }
        return false;
    }

    private boolean multipleHosts() {
        TreeMap<Long,Set<String>> events = new TreeMap<>();
        for (Map.Entry<String,SortedSet<Long>> group : allowed.entrySet())
            for (long time : group.getValue())
                events.computeIfAbsent(time,k -> new HashSet<>()).add(group.getKey());
        Map<String,Long> last = new HashMap<>();
        for (Map.Entry<Long,Set<String>> e : events.entrySet()) {
            long now = e.getKey();
            last.values().removeIf(t -> now - t > 300000);
            for (String host : e.getValue()) last.put(host,now);
            if (last.size() >= 4) return true;
        }
        return false;
    }

    void explain(EvidenceCorrelationEngine.Assessment a) {
        boolean periodic = false, burst = false;
        for (SortedSet<Long> times : allowed.values()) {
            periodic |= EvidenceCorrelationEngine.periodic(times);
            burst |= cluster(times,8,60000);
        }
        if (periodic) {
            a.support.add("Regular timing on a flagged destination, informational only");
            a.benign.add("Background sync or keep-alive traffic");
        }
        if (burst) {
            a.support.add("At least 8 visits to one flagged destination within a minute");
            a.benign.add("Automatic retries or loading multiple resources");
        }
        if (multipleHosts()) {
            a.support.add("At least 4 distinct flagged hosts within five minutes");
            a.benign.add("Redirects or shared third-party services");
        }
        for (SortedSet<Long> times : blocked.values()) if (cluster(times,5,120000)) {
            a.support.add("At least 5 blocked attempts to one flagged destination within two minutes");
            a.benign.add("A client may retry after firewall denial");
            a.missing.add("Blocked attempts do not establish successful contact");
            break;
        }
    }
}
