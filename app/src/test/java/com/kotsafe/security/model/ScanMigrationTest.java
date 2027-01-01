package com.kotsafe.security.model;
import android.app.Application;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import androidx.test.core.app.ApplicationProvider;
import org.junit.*;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import static org.junit.Assert.*;
@RunWith(RobolectricTestRunner.class)
@Config(application=Application.class,sdk=34,manifest=Config.NONE)
public class ScanMigrationTest {
    Context context;
    @Before public void setup() throws Exception {context=ApplicationProvider.getApplicationContext();reset();context.deleteDatabase("scan_reports.db");}
    @After public void reset() throws Exception {java.lang.reflect.Field f=ScanReportDbHelper.class.getDeclaredField("sInstance");f.setAccessible(true);ScanReportDbHelper old=(ScanReportDbHelper)f.get(null);if(old!=null)old.close();f.set(null,null);}
    void migrate(int version) throws Exception {
        try(SQLiteDatabase db=context.openOrCreateDatabase("scan_reports.db",0,null)){
            db.execSQL("CREATE TABLE scan_reports(id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp INTEGER,scan_mode TEXT,is_background INTEGER,security_score INTEGER,threats_detected INTEGER,suspicious_detected INTEGER,low_risk_count INTEGER,packages_scanned INTEGER,splits_scanned INTEGER,storage_scanned INTEGER,ips_scanned INTEGER,urls_scanned INTEGER,duration_ms INTEGER,summary TEXT)");
            db.execSQL("INSERT INTO scan_reports VALUES(5,123,'QUICK',0,100,0,0,0,0,0,0,0,0,100,'original historical evidence')");
            String[] upgrades={"addSnapshotColumns","addCoverageColumns","addJobAndCorrelationColumns"};
            for(int i=0;i<version-1;i++){java.lang.reflect.Method method=ScanReportDbHelper.class.getDeclaredMethod(upgrades[i],SQLiteDatabase.class);method.setAccessible(true);method.invoke(null,db);}
            db.setVersion(version);
        }
        ScanReportDbHelper helper=ScanReportDbHelper.getInstance(context);ScanReportEntry row=helper.getLatestReport();
        assertEquals(5,row.id);assertEquals(100,row.securityScore);assertEquals("original historical evidence",row.summary);assertEquals("UNKNOWN",row.originType);assertNull(row.scanJobId);assertNull(row.originOperationId);
        assertTrue(AssessmentPolicy.project(row).isNull("security_score"));assertEquals(5,helper.getReadableDatabase().getVersion());
        ScanJobRepository.Job job=new ScanJobRepository(context).create("LOCAL",null,null,"FULL","{}","STANDARD");assertNotNull(job.id);
    }
    @Test public void schemaOnePreservesHistoricalReportFive() throws Exception {migrate(1);}
    @Test public void schemaTwoPreservesHistoricalReportFive() throws Exception {migrate(2);}
    @Test public void schemaThreePreservesHistoricalReportFive() throws Exception {migrate(3);}
    @Test public void schemaFourPreservesHistoricalReportFive() throws Exception {migrate(4);}
    @Test public void baselineUpgradePreservesRowsAndExistingJa4Column() {
        SQLiteDatabase db=SQLiteDatabase.create(null);try {
            db.execSQL("CREATE TABLE app_baselines(package_name TEXT PRIMARY KEY,known_ja4 TEXT)");db.execSQL("INSERT INTO app_baselines VALUES('fixture','retained')");
            AppBaselineDb.getInstance(context).onUpgrade(db,1,2);
            try(Cursor c=db.rawQuery("SELECT known_ja4 FROM app_baselines",null)){assertTrue(c.moveToFirst());assertEquals("retained",c.getString(0));}
            assertThrows(android.database.sqlite.SQLiteException.class,()->AppBaselineDb.getInstance(context).onUpgrade(db,2,3));
            try(Cursor c=db.rawQuery("SELECT COUNT(*) FROM app_baselines",null)){assertTrue(c.moveToFirst());assertEquals(1,c.getInt(0));}
        }finally{db.close();}
    }
}
