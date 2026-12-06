package com.kotsafe.security.ai;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Deterministic ranking of bounded HTTPS measurements, not predictions of link capacity. */
public final class ChatGptExitNodeRanker {
    public static final long FRESHNESS_SECONDS = 300;

    public static final class Sample {
        public final String nodeId, exitIp;
        public final long observedAt;
        public final int attempts, successes;
        public final double medianMs, jitterMs, downloadMbps, uploadMbps;

        public Sample(String nodeId, String exitIp, long observedAt, int attempts, int successes,
                      double medianMs, double jitterMs, double downloadMbps, double uploadMbps) {
            this.nodeId = nodeId; this.exitIp = exitIp; this.observedAt = observedAt;
            this.attempts = attempts; this.successes = successes;
            this.medianMs = medianMs; this.jitterMs = jitterMs;
            this.downloadMbps = downloadMbps; this.uploadMbps = uploadMbps;
        }

        public boolean eligible(long now) {
            return nodeId != null && !nodeId.isEmpty() && exitIp != null && !exitIp.isEmpty()
                    && observedAt > 0 && observedAt <= now && now - observedAt <= FRESHNESS_SECONDS
                    && attempts == 5 && successes >= 3 && successes <= attempts
                    && valid(medianMs) && medianMs > 0 && medianMs <= 30000
                    && valid(jitterMs) && jitterMs <= 30000
                    && valid(downloadMbps) && downloadMbps > 0 && downloadMbps <= 1000000
                    && valid(uploadMbps) && uploadMbps > 0 && uploadMbps <= 1000000;
        }
    }

    public static final class Ranked {
        public final Sample sample;
        public final double score;
        private Ranked(Sample sample, double score) { this.sample = sample; this.score = score; }
    }

    private ChatGptExitNodeRanker() {}

    private static boolean valid(double value) { return !Double.isNaN(value) && !Double.isInfinite(value) && value >= 0; }
    private static double clamp(double value) { return Math.max(0, Math.min(1, value)); }

    public static List<Ranked> rank(List<Sample> samples, Set<String> allowedNodeIds, long now, String goal) {
        if (!"gaming".equals(goal) && !"download".equals(goal)) throw new IllegalArgumentException("Unknown goal");
        Map<String, Sample> recent = new HashMap<>();
        for (Sample sample : samples) {
            if (sample == null || !allowedNodeIds.contains(sample.nodeId) || !sample.eligible(now)) continue;
            Sample prior = recent.get(sample.nodeId);
            if (prior == null || sample.observedAt > prior.observedAt) recent.put(sample.nodeId, sample);
        }
        List<Ranked> ranked = new ArrayList<>();
        for (Sample sample : recent.values()) {
            double latency = 1 - clamp(sample.medianMs / 1000);
            double reliability = sample.successes / (double) sample.attempts;
            double jitter = 1 - clamp(sample.jitterMs / 200);
            double bandwidth = clamp(sample.downloadMbps / 50);
            double score = "gaming".equals(goal)
                    ? 0.45 * latency + 0.25 * reliability + 0.20 * jitter + 0.10 * bandwidth
                    : 0.65 * bandwidth + 0.20 * reliability + 0.15 * latency;
            ranked.add(new Ranked(sample, score));
        }
        ranked.sort(Comparator.comparingDouble((Ranked r) -> r.score).reversed()
                .thenComparing(r -> r.sample.nodeId));
        return ranked;
    }
}
