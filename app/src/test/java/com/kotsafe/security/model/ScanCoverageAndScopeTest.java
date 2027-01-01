package com.kotsafe.security.model;
import android.app.Application;
import android.content.Context;
import android.os.Environment;
import androidx.test.core.app.ApplicationProvider;
import org.json.*;
import org.junit.*;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import java.io.File;
import java.nio.file.Files;
import java.util.*;
import static org.junit.Assert.*;
@RunWith(RobolectricTestRunner.class)
@Config(application=Application.class,sdk=34,manifest=Config.NONE)
public class ScanCoverageAndScopeTest {
    Context context;
    @Before public void setup(){context=ApplicationProvider.getApplicationContext();}
    @Test public void allFourModesValidateAndInvalidModeFails(){for(String mode:new String[]{"QUICK","FULL","DEEP","CUSTOM"})assertNotNull(ScanConfiguration.parse(context,mode,"{}"));assertThrows(IllegalArgumentException.class,()->ScanConfiguration.parse(context,"INVALID","{}"));}
    @Test public void customCategoriesDriveEffectiveScope(){ScanConfiguration c=ScanConfiguration.parse(context,"CUSTOM","{\"applications\":false,\"split_apks\":false,\"network_indicators\":true,\"system_posture\":false}");assertFalse(c.applications);assertFalse(c.splits);assertTrue(c.network);assertFalse(c.posture);}
    @Test public void invalidConfigurationNeverSilentlyChangesMode(){for(String config:new String[]{"{\"applications\":false}","{\"storage_limit\":0}","{\"cache_max_age_ms\":1}","{\"unknown\":true}"})assertThrows(IllegalArgumentException.class,()->ScanConfiguration.parse(context,"FULL",config));}
    @Test public void customScopeCannotReadPrivateDirectories(){assertThrows(IllegalArgumentException.class,()->ScanConfiguration.parse(context,"CUSTOM","{\"storage_files\":true,\"paths\":[\"/data\"]}"));}
    @Test public void unknownCategoryCountsRemainNull() throws Exception {JSONObject category=new ScanCoverage().json().getJSONObject("categories").getJSONObject("storage_files");assertTrue(category.isNull("checked"));assertTrue(category.isNull("eligible"));}
    @Test public void observedEmptyScopeIsDistinctFromUnavailable() throws Exception {ScanCoverage coverage=new ScanCoverage();coverage.get("applications").available=true;coverage.get("applications").eligible=0L;assertTrue(coverage.json().getBoolean("explicit_empty_scope"));assertEquals(0,coverage.json().getJSONObject("categories").getJSONObject("applications").getInt("checked"));}
    @Test public void unreadableEvidenceMakesCoveragePartial() throws Exception {ScanCoverage coverage=new ScanCoverage();coverage.get("base_apks").checked=1;coverage.get("split_apks").unreadable=1;assertTrue(coverage.json().getBoolean("partial"));}
    @Test public void actualStorageTraversalIgnoresUnrelatedDatabaseRowsAndHonorsLimit() throws Exception {
        java.lang.reflect.Field singleton=FileHashDbHelper.class.getDeclaredField("sInstance");singleton.setAccessible(true);FileHashDbHelper previous=(FileHashDbHelper)singleton.get(null);if(previous!=null)previous.close();singleton.set(null,null);context.deleteDatabase("file_hashes.db");
        FileHashDbHelper db=FileHashDbHelper.getInstance(context);FileHashEntry unrelated=new FileHashEntry();unrelated.filePath="/missing/historical.apk";unrelated.sha256="a".repeat(64);db.upsertFileHash(unrelated);
        File root=new File(Environment.getExternalStorageDirectory(),"coverage-fixture-"+UUID.randomUUID());assertTrue(root.mkdirs());File first=new File(root,"one.sh"),second=new File(root,"two.sh");Files.write(first.toPath(),"echo fixture".getBytes());Files.write(second.toPath(),"echo fixture".getBytes());
        try {
            java.lang.reflect.Method scan=AntivirusScanEngine.class.getDeclaredMethod("scanStorageDirectory",Context.class,File.class,FileHashDbHelper.class,YaraRuleEngine.class,AntivirusScanEngine.ScanProgressListener.class,int.class,int.class,int.class,AntivirusScanEngine.ScanResult.class,ScanContentCache.class,List.class,Set.class);scan.setAccessible(true);
            AntivirusScanEngine.ScanResult result=new AntivirusScanEngine.ScanResult();List<FileHashEntry> inspected=new ArrayList<>();
            int count=(Integer)scan.invoke(null,context,root,db,YaraRuleEngine.getInstance(context),null,0,1,0,result,new ScanContentCache(db,"FRESH","fixture",60000),inspected,new HashSet<String>());
            assertEquals(1,count);assertEquals(1,result.coverage.get("storage_files").checked);assertEquals(1,inspected.size());assertNotEquals(unrelated.filePath,inspected.get(0).filePath);
        }finally{Files.deleteIfExists(first.toPath());Files.deleteIfExists(second.toPath());Files.deleteIfExists(root.toPath());db.close();singleton.set(null,null);}
    }
}
