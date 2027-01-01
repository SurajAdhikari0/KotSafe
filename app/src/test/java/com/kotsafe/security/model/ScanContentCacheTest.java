package com.kotsafe.security.model;
import android.app.Application;
import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import org.junit.*;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import java.io.File;
import java.nio.file.Files;
import static org.junit.Assert.*;
@RunWith(RobolectricTestRunner.class)
@Config(application=Application.class,sdk=34,manifest=Config.NONE)
public class ScanContentCacheTest {
    File file;FileHashDbHelper db;
    final long NOW=1000000;
    @Before public void setup() throws Exception {
        Context ctx=ApplicationProvider.getApplicationContext();reset();ctx.deleteDatabase("file_hashes.db");db=FileHashDbHelper.getInstance(ctx);
        file=new File(ctx.getCacheDir(),"cache-test.apk");Files.write(file.toPath(),new byte[]{1,2,3});
    }
    @After public void reset() throws Exception {java.lang.reflect.Field f=FileHashDbHelper.class.getDeclaredField("sInstance");f.setAccessible(true);FileHashDbHelper old=(FileHashDbHelper)f.get(null);if(old!=null)old.close();f.set(null,null);}
    ScanContentCache cache(String policy,String rev){return new ScanContentCache(db,policy,rev,100000);}
    void seed() throws Exception {ScanContentCache c=cache("STANDARD","rule1");c.inspected(file,c.inspect(file,"identity1",NOW),NOW);}
    @Test public void validContentReuseStillRequiresCurrentInspection() throws Exception {
        seed();ScanContentCache c=cache("STANDARD","rule1");ScanContentCache.Content item=c.inspect(file,"identity1",NOW+1);assertTrue(item.reused);assertEquals(1,c.hits);assertEquals(0,c.freshInspections);
        c.inspected(file,item,NOW+1);assertEquals(1,c.freshInspections);assertFalse(c.json().getBoolean("verdict_reuse"));assertEquals(0,c.json().getInt("cache_only_inspections"));
    }
    @Test public void changedContentWithSameMtimeCannotReuseHash() throws Exception {
        seed();long mtime=file.lastModified();Files.write(file.toPath(),new byte[]{4,5,6});file.setLastModified(mtime);
        ScanContentCache c=cache("STANDARD","rule1");assertFalse(c.inspect(file,"identity1",NOW+1).reused);assertTrue(c.reasons.containsKey("CONTENT_CHANGED"));
    }
    @Test public void updateReinstallSignerOrSplitIdentityInvalidates() throws Exception {seed();for(String identity:new String[]{"new-version","new-install","new-signer","new-split-set"})assertFalse(cache("STANDARD","rule1").inspect(file,identity,NOW+1).reused);}
    @Test public void unavailableIdentityIsNeverTrusted() throws Exception {seed();assertFalse(cache("STANDARD","rule1").inspect(file,null,NOW+1).reused);}
    @Test public void currentRuleRevisionInvalidates() throws Exception {seed();assertFalse(cache("STANDARD","rule2").inspect(file,"identity1",NOW+1).reused);}
    @Test public void expirationAndClockRollbackInvalidate() throws Exception {seed();for(long time:new long[]{NOW-1,NOW+100001})assertFalse(cache("STANDARD","rule1").inspect(file,"identity1",time).reused);}
    @Test public void corruptHashCannotBecomeCoverage() throws Exception {seed();db.getWritableDatabase().execSQL("UPDATE scan_content_identity SET content_hash='broken'");ScanContentCache c=cache("STANDARD","rule1");assertFalse(c.inspect(file,"identity1",NOW+1).reused);assertEquals(1,c.corrupted);}
    @Test public void incompleteInspectionCannotBeReused() throws Exception {seed();db.getWritableDatabase().execSQL("UPDATE scan_content_identity SET complete=0");assertFalse(cache("STANDARD","rule1").inspect(file,"identity1",NOW+1).reused);}
    @Test public void freshPolicyDisablesContentReuse() throws Exception {seed();assertFalse(cache("FRESH","rule1").inspect(file,"identity1",NOW+1).reused);}
    @Test public void adaptivePolicySelectsByValidatedAge() throws Exception {seed();ScanContentCache recent=cache("ADAPTIVE","rule1"),older=cache("ADAPTIVE","rule1");assertTrue(recent.inspect(file,"identity1",NOW+1).reused);assertFalse(older.inspect(file,"identity1",NOW+60000).reused);assertTrue(older.reasons.containsKey("ADAPTIVE_AGE_REASSESSMENT"));}
    @Test public void missingFileFailsRatherThanCountingSuccessfulInspection() throws Exception {seed();File missing=new File(file.getParentFile(),"absent");ScanContentCache c=cache("STANDARD","rule1");assertThrows(java.io.IOException.class,()->c.inspect(missing,"identity1",NOW+1));assertEquals(1,c.validationFailures);assertEquals(0,c.freshInspections);}
    @Test public void inspectionNotMarkedCompleteUntilInspectionAcknowledged() throws Exception {ScanContentCache c=cache("STANDARD","rule1");c.inspect(file,"identity1",NOW);assertFalse(cache("STANDARD","rule1").inspect(file,"identity1",NOW+1).reused);}
}
