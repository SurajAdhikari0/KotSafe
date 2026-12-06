package com.kotsafe.security.ai;

import org.junit.Test;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import static org.junit.Assert.*;

public class ChatGptExitNodeRankerTest {
    private static final long NOW = 1700000000L;
    private ChatGptExitNodeRanker.Sample sample(String id, long time, double latency, double speed) {
        return new ChatGptExitNodeRanker.Sample(id, "198.51.100.1", time, 5, 5, latency, 10, speed, 10);
    }
    private List<ChatGptExitNodeRanker.Ranked> rank(String goal, ChatGptExitNodeRanker.Sample... samples) {
        return ChatGptExitNodeRanker.rank(Arrays.asList(samples), new HashSet<>(Arrays.asList("a", "b")), NOW, goal);
    }

    @Test public void excludesStaleFutureUnknownAndNonFiniteEvidence() {
        assertTrue(rank("gaming", sample("a", NOW-301, 100, 10), sample("b", NOW+1, 100, 10),
                sample("other-user-node", NOW, 10, 100), sample("a", NOW, Double.NaN, 100)).isEmpty());
    }

    @Test public void insufficientOrImpossibleSamplesAreRejected() {
        assertTrue(rank("gaming", new ChatGptExitNodeRanker.Sample("a", "198.51.100.1", NOW, 5, 2, 100, 10, 20, 20)).isEmpty());
        assertTrue(rank("gaming", sample("a", NOW, 10, Double.POSITIVE_INFINITY)).isEmpty());
        assertTrue(rank("gaming", sample("a", NOW, 10, 0)).isEmpty());
    }

    @Test public void gamingAndDownloadGoalsCanPreferDifferentMeasuredNodes() {
        ChatGptExitNodeRanker.Sample fastLatency = sample("a", NOW, 50, 5);
        ChatGptExitNodeRanker.Sample highGoodput = sample("b", NOW, 500, 50);
        assertEquals("a", rank("gaming", fastLatency, highGoodput).get(0).sample.nodeId);
        assertEquals("b", rank("download", fastLatency, highGoodput).get(0).sample.nodeId);
    }

    @Test public void removedNodeCannotBeRecommendedEvenWithExcellentMeasurements() {
        assertTrue(ChatGptExitNodeRanker.rank(Collections.singletonList(sample("a", NOW, 1, 1000)),
                Collections.emptySet(), NOW, "download").isEmpty());
    }

    @Test public void latestSampleWinsAndTiesAreStable() {
        ChatGptExitNodeRanker.Sample old = sample("a", NOW-10, 1, 1000);
        ChatGptExitNodeRanker.Sample recent = sample("a", NOW, 100, 20);
        List<ChatGptExitNodeRanker.Ranked> ranked = rank("gaming", sample("b", NOW, 100, 20), old, recent);
        assertEquals(2, ranked.size());
        assertEquals("a", ranked.get(0).sample.nodeId);
        assertSame(recent, ranked.get(0).sample);
    }

    @Test(expected = IllegalArgumentException.class) public void unknownGoalDoesNotSilentlySelectAnAlgorithm() {
        rank("anything", sample("a", NOW, 100, 20));
    }
}
