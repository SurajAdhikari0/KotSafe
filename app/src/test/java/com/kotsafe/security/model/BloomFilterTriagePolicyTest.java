/*
 * This file is part of KotSafe.
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.model;

import android.content.Context;

import androidx.test.core.app.ApplicationProvider;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

@RunWith(RobolectricTestRunner.class)
public class BloomFilterTriagePolicyTest {

    private Context context;
    private SecurityBlocklistManager blocklistManager;
    private SecurityRulesDb rulesDb;
    private OfflineMalwareBloomFilter bloomFilter;

    // Synthetic test hash that we seed into Bloom filter
    private static final String TEST_BLOOM_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    private static final String TEST_CONFIRMED_BLOCK_HASH = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    @Before
    public void setup() {
        context = ApplicationProvider.getApplicationContext();
        rulesDb = SecurityRulesDb.getInstance(context);
        blocklistManager = SecurityBlocklistManager.getInstance(context);
        bloomFilter = OfflineMalwareBloomFilter.getInstance(context);

        // Ensure clean rules state for test hashes
        rulesDb.deleteRuleByValue(TEST_BLOOM_HASH);
        rulesDb.deleteRuleByValue(TEST_CONFIRMED_BLOCK_HASH);
        blocklistManager.reloadCache();

        // Seed Bloom filter with test hash
        bloomFilter.add(TEST_BLOOM_HASH);
    }

    @Test
    public void testBloomHitDoesNotTriggerHardBlock() {
        // Verify that the hash is recognized by the Bloom filter
        assertTrue("Bloom filter should contain seeded hash", bloomFilter.mightContain(TEST_BLOOM_HASH));

        // CRITICAL CHECK: isHashBlocked MUST NOT return true on Bloom filter hits alone
        assertFalse("Bloom filter match alone must NOT cause isHashBlocked to return true",
                blocklistManager.isHashBlocked(TEST_BLOOM_HASH));

        // CRITICAL CHECK: isFastBlocked MUST NOT return true on 64-char string solely from Bloom filter
        assertFalse("Bloom filter match alone must NOT cause isFastBlocked to return true",
                blocklistManager.isFastBlocked(TEST_BLOOM_HASH));

        // Advisory triage pre-filter method should indicate probability
        assertTrue("isHashProbableThreat should return true for Bloom filter match",
                blocklistManager.isHashProbableThreat(TEST_BLOOM_HASH));

        // Verify that no permanent block rule was created in SQLite
        assertNull("Bloom match must not automatically persist an entry in SecurityRulesDb",
                rulesDb.findBlockRule(TEST_BLOOM_HASH));
    }

    @Test
    public void testConfirmedBlockRuleStillBlocks() {
        // Explicitly block a hash in the authoritative database
        rulesDb.blockHash(TEST_CONFIRMED_BLOCK_HASH, "Confirmed Trojan.AndroidOS.Generic", SecurityRulesDb.SOURCE_TI);
        blocklistManager.reloadCache();

        // Must return true for confirmed block rule
        assertTrue("Confirmed rule in database must cause isHashBlocked to return true",
                blocklistManager.isHashBlocked(TEST_CONFIRMED_BLOCK_HASH));
    }
}
