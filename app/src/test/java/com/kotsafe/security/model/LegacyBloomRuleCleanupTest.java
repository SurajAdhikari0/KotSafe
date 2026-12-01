package com.kotsafe.security.model;

import android.content.Context;
import android.database.Cursor;
import androidx.test.core.app.ApplicationProvider;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
public class LegacyBloomRuleCleanupTest {
    @Test public void cleanupDisablesOnlyIdentifiedBloomBlocksAndPreservesHistory() {
        Context context = ApplicationProvider.getApplicationContext();
        SecurityRulesDb rules = SecurityRulesDb.getInstance(context);
        String bloom = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        String confirmed = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        String user = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        for (String hash : new String[]{bloom, confirmed, user}) rules.deleteRuleByValue(hash);
        String reason = "Threat Intelligence Hash Match (Offline Bloom Filter)";
        rules.blockHash(bloom, reason, SecurityRulesDb.SOURCE_TI);
        rules.blockHash(confirmed, "Exact confirmed test signature", SecurityRulesDb.SOURCE_TI);
        rules.blockHash(user, reason, SecurityRulesDb.SOURCE_USER);
        rules.purgeLegacyTiRules(rules.getWritableDatabase());
        rules.purgeLegacyTiRules(rules.getWritableDatabase());
        assertTrue(rules.findBlockRule(confirmed).enabled);
        assertTrue(rules.findBlockRule(user).enabled);
        try (Cursor cursor = rules.getReadableDatabase().query(SecurityRulesDb.TABLE_RULES,
                new String[]{SecurityRulesDb.COL_ENABLED, SecurityRulesDb.COL_REASON},
                SecurityRulesDb.COL_VALUE + "=?", new String[]{bloom}, null, null, null)) {
            assertTrue("History must remain", cursor.moveToFirst());
            assertEquals(0, cursor.getInt(0));
            assertEquals(reason, cursor.getString(1));
        }
    }
}
