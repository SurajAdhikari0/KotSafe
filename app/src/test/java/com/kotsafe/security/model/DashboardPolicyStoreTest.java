package com.kotsafe.security.model;

import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import java.util.*;
import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
public class DashboardPolicyStoreTest {
    private Map<String,Object> rule(String domain,String action) { Map<String,Object> r=new HashMap<>();r.put("domain",domain);r.put("action",action);r.put("enabled",true);return r; }
    @Test public void removingPolicyRestoresIndependentIntelligenceAndManualRules() {
        Context c=ApplicationProvider.getApplicationContext();SecurityRulesDb db=SecurityRulesDb.getInstance(c);
        String host="dashboard-shadow.example";
        db.blockDomain(host,"Reviewed independent intelligence",SecurityRulesDb.SOURCE_TI);
        db.blockDomain("dashboard-independent.example","Manual decision",SecurityRulesDb.SOURCE_USER);
        assertEquals(1,DashboardPolicyStore.apply(c,"alice",Collections.singletonList(rule(host,"ALLOW"))));
        assertNull(db.findBlockRule(host));
        assertEquals(0,DashboardPolicyStore.apply(c,"alice",Collections.emptyList()));
        assertEquals(SecurityRulesDb.SOURCE_TI,db.findBlockRule(host).source);
        assertEquals(SecurityRulesDb.SOURCE_USER,db.findBlockRule("dashboard-independent.example").source);
    }
    @Test public void malformedSnapshotDoesNotPartiallyReplacePreviousPolicy() {
        Context c=ApplicationProvider.getApplicationContext();SecurityRulesDb db=SecurityRulesDb.getInstance(c);
        DashboardPolicyStore.apply(c,"alice",Collections.singletonList(rule("dashboard-valid.example","BLOCK")));
        List<Map<String,Object>> invalid=new ArrayList<>();invalid.add(rule("new-dashboard.example","BLOCK"));invalid.add(rule("invalid host","BLOCK"));
        assertThrows(IllegalArgumentException.class,()->DashboardPolicyStore.apply(c,"alice",invalid));
        assertNotNull(db.findBlockRule("dashboard-valid.example"));assertNull(db.findBlockRule("new-dashboard.example"));
    }
    @Test public void removingManagedPolicyDoesNotUndoNewerManualChanges() {
        Context c=ApplicationProvider.getApplicationContext();SecurityRulesDb db=SecurityRulesDb.getInstance(c);
        String host="dashboard-manual-override.example";db.blockDomain(host,"old TI",SecurityRulesDb.SOURCE_TI);
        DashboardPolicyStore.apply(c,"alice",Collections.singletonList(rule(host,"ALLOW")));
        db.blockDomain(host,"New manual decision",SecurityRulesDb.SOURCE_USER);
        DashboardPolicyStore.apply(c,"alice",Collections.emptyList());
        assertEquals(SecurityRulesDb.SOURCE_USER,db.findBlockRule(host).source);
    }
    @Test public void protectedInfrastructureCannotBeBlockedByDashboardPolicy() {
        Context c=ApplicationProvider.getApplicationContext();
        assertThrows(IllegalArgumentException.class,()->DashboardPolicyStore.apply(c,"alice",Collections.singletonList(rule("auth.kotsafe.com","BLOCK"))));
    }
}
