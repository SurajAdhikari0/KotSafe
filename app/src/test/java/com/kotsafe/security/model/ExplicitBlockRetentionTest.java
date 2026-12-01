package com.kotsafe.security.model;
import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import static org.junit.Assert.*;
@RunWith(RobolectricTestRunner.class)
public class ExplicitBlockRetentionTest {
    @Test public void urlRuleDoesNotBlockEntireHost() {
        Context context = ApplicationProvider.getApplicationContext();
        SecurityRulesDb db = SecurityRulesDb.getInstance(context);
        String url = "https://scope-test.example/malicious";
        db.deleteRuleByValue(url); db.deleteRuleByValue("scope-test.example");
        SecurityBlocklistManager manager = SecurityBlocklistManager.getInstance(context);
        assertTrue(manager.blockUrl(url, "Exact URL test", SecurityRulesDb.SOURCE_TI) > 0);
        assertNotNull(db.findBlockRule(url));
        assertNull(db.findBlockRule("scope-test.example"));
        assertNull(db.findBlockRule("https://scope-test.example/safe"));
        assertFalse(manager.isFastBlocked("scope-test.example"));
        db.deleteRuleByValue(url); manager.reloadCache();
    }
    @Test public void explicitSourceCanBlockSharedHostingDomain() {
        Context context = ApplicationProvider.getApplicationContext();
        SecurityBlocklistManager manager = SecurityBlocklistManager.getInstance(context);
        String host = "malicious-test.firebaseapp.com";
        assertTrue(manager.blockDomain(host, "Exact evidence test", SecurityRulesDb.SOURCE_TI) > 0);
        assertTrue(manager.isBlocked(host));
        SecurityRulesDb.getInstance(context).deleteRuleByValue(host); manager.reloadCache();
    }
    @Test public void trustedDomainDoesNotEraseOrBypassExplicitBlock() {
        Context context = ApplicationProvider.getApplicationContext();
        SecurityRulesDb db = SecurityRulesDb.getInstance(context);
        String host = "example.firebaseapp.com";
        db.deleteRuleByValue(host);
        db.blockDomain(host, "Confirmed test evidence", SecurityRulesDb.SOURCE_TI);
        SecurityBlocklistManager manager = SecurityBlocklistManager.getInstance(context);
        manager.reloadCache();
        assertNotNull(db.findBlockRule(host));
        assertTrue(manager.isBlocked(host));
        assertTrue(manager.isFastBlocked(host));
        db.deleteRuleByValue(host);
        manager.reloadCache();
    }
}
