package com.kotsafe.security.model;

import android.app.Application;
import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import javax.crypto.spec.SecretKeySpec;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application = Application.class, sdk = 34, manifest = Config.NONE)
public class FingerprintHistoryTest {
    private static final String A = "t13d1516h2_8daaf6152771_e5627efa2ab1";
    private static final String B = "t13d1516h2_8daaf6152771_e5627efa2ab2";
    private static final String C = "q13d1516h3_8daaf6152771_e5627efa2ab3";

    private FingerprintHistory open(int keyId) {
        byte[] bytes = new byte[32];
        bytes[0] = (byte)keyId;
        return new FingerprintHistory(ApplicationProvider.getApplicationContext(),new SecretKeySpec(bytes,"HmacSHA256"));
    }

    @Test public void restartRetainsSeveralSamplesWithoutTrustOrRawIdentifiers() throws Exception {
        try (FingerprintHistory h = open(1)) {
            for (int i=0;i<5;i++) assertFalse(h.observe("installation","private.example",i%2==0?A:B,100+i));
        }
        try (FingerprintHistory h = open(1)) {
            assertFalse(h.observe("installation","private.example",B,120));
            for (int i=0;i<10;i++) assertTrue(h.observe("installation","private.example",C,130+i));
            assertEquals(1,h.contexts("installation",140));
            try (android.database.Cursor c = h.getReadableDatabase().rawQuery("SELECT scope,app,values_seen FROM observations",null)) {
                assertTrue(c.moveToFirst());
                assertFalse(c.getString(0).contains("private.example"));
                assertFalse(c.getString(1).contains("installation"));
                assertFalse(c.getString(2).contains(A));
            }
        }
        try (FingerprintHistory h = open(2)) {
            assertEquals(0,h.contexts("installation",141));
            assertFalse(h.observe("installation","private.example",C,141));
        }
    }

    @Test public void expiryClockRollbackAndNetworkChangeResetObservationOnly() throws Exception {
        try (FingerprintHistory h = open(1)) {
            for(int i=0;i<5;i++) h.observe("app","wifi",A,100+i);
            assertTrue(h.observe("app","wifi",B,105));
            assertFalse(h.observe("app","mobile",B,105));
            assertFalse(h.observe("app","vpn",B,105));
            assertFalse(h.observe("other","wifi",B,105));
            assertFalse(h.observe("app","wifi",B,90));
            assertEquals(0,h.contexts("app",90+FingerprintHistory.TTL));
            assertFalse(h.observe("app","wifi","invalid",100));
            assertEquals(0,h.contexts("app",100));
        }
    }

    @Test public void unknownIdentityAndUpdatesCannotInheritContext() throws Exception {
        JSONObject app = new JSONObject();
        assertNull(AppIntegrityEngine.installation("a.b",app));
        app.put("identity","observed").put("installed_ms",20).put("updated_ms",30)
                .put("uid",10030).put("signers_sha256",new JSONArray().put("first"))
                .put("os_api",34).put("version",100);
        String first = AppIntegrityEngine.installation("a.b",app);
        assertNotNull(first);
        assertNotEquals(first,AppIntegrityEngine.installation("a.c",app));
        for (String field : new String[]{"uid","installed_ms","updated_ms","version","os_api"}) {
            JSONObject changed = new JSONObject(app.toString()).put(field,app.getLong(field)+1);
            assertNotEquals(first,AppIntegrityEngine.installation("a.b",changed));
        }
        app.put("signers_sha256",new JSONArray().put("rotated"));
        assertNotEquals(first,AppIntegrityEngine.installation("a.b",app));
        app.put("signers_sha256",new JSONArray());
        assertNull(AppIntegrityEngine.installation("a.b",app));
    }

    @Test public void recurrenceSurvivesShortWindowButNeverGrantsTrust() throws Exception {
        long step = FingerprintHistory.STEP;
        try (FingerprintHistory h = open(3)) {
            for (int i=0;i<200;i++) h.observe("app","wifi",A,100+i);
            assertEquals(0,h.recurring("app",300));
            h.observe("app","wifi",A,100+step);
            h.observe("app","wifi",A,100+2*step);
            assertEquals(1,h.recurring("app",100+2*step));
        }
        try (FingerprintHistory h = open(3)) {
            long next = 100+FingerprintHistory.TTL;
            assertTrue(h.observe("app","wifi",B,next));
            assertFalse(h.observe("app","mobile",B,next));
            assertFalse(h.observe("updated","wifi",B,next));
            h.observe("app","wifi",B,next+step);
            h.observe("app","wifi",B,next+2*step);
            assertEquals(2,h.recurring("app",next+2*step));
            assertEquals(0,h.recurring("app",next+2*step+FingerprintHistory.RETENTION));
        }
    }

    @Test public void rollbackAndKeyLossInvalidateLearning() throws Exception {
        try (FingerprintHistory h = open(4)) {
            for(int i=0;i<3;i++) h.observe("app","wifi",A,100+i*FingerprintHistory.STEP);
            assertEquals(1,h.recurring("app",100+2*FingerprintHistory.STEP));
        }
        try (FingerprintHistory h = open(5)) {
            assertEquals(0,h.recurring("app",100+2*FingerprintHistory.STEP));
        }
        try (FingerprintHistory h = open(4)) {
            assertEquals(0,h.recurring("app",99));
            assertFalse(h.observe("app","wifi",B,100));
        }
    }

    @Test public void upgradePreservesV1EvidenceWithoutPromotingIt() throws Exception {
        try (FingerprintHistory h = open(6)) {
            for(int i=0;i<5;i++) h.observe("app","wifi",A,100+i);
            h.getWritableDatabase().execSQL("DROP TABLE learning");
            h.getWritableDatabase().setVersion(1);
        }
        try (FingerprintHistory h = open(6)) {
            assertEquals(2,h.getReadableDatabase().getVersion());
            assertEquals(1,h.contexts("app",110));
            assertEquals(0,h.recurring("app",110));
            assertTrue(h.observe("app","wifi",B,110));
        }
    }
}
