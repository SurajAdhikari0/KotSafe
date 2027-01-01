package com.kotsafe.security.model;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

/** Device-private observations only. Losing the key starts a new observation set. */
final class FingerprintHistory extends SQLiteOpenHelper {
    private static final String ALIAS = "kotsafe.tls.context.v1";
    static final long TTL = 24L * 3600000;
    private static FingerprintHistory instance;
    private SecretKey key;

    static synchronized FingerprintHistory get(Context ctx) {
        if (instance == null) instance = new FingerprintHistory(ctx.getApplicationContext(), null);
        return instance;
    }

    FingerprintHistory(Context ctx, SecretKey key) {
        super(ctx, "tls_observations.db", null, 2);
        this.key = key;
    }

    @Override public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE observations(scope TEXT PRIMARY KEY,app TEXT NOT NULL,"
                + "started INTEGER NOT NULL,seen INTEGER NOT NULL,samples INTEGER NOT NULL,values_seen TEXT NOT NULL)");
        db.execSQL("CREATE INDEX observation_app ON observations(app)");
        createLearning(db);
    }

    private static void createLearning(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE learning(scope TEXT NOT NULL, sample TEXT NOT NULL, app TEXT NOT NULL,"
                + "started INTEGER NOT NULL, last_sample INTEGER NOT NULL, periods INTEGER NOT NULL,"
                + "PRIMARY KEY(scope,sample))");
        db.execSQL("CREATE INDEX learning_app ON learning(app)");
    }

    @Override public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        if (oldVersion != 1 || newVersion != 2) throw new IllegalStateException("Unknown observation schema");
        // The old five-sample window has no evidence of time separation.
        createLearning(db);
    }

    private String token(String input) throws Exception {
        if (key == null) {
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            key = (SecretKey) store.getKey(ALIAS,null);
            if (key == null) {
                KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256,"AndroidKeyStore");
                generator.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_SIGN)
                        .setDigests(KeyProperties.DIGEST_SHA256).build());
                key = generator.generateKey();
            }
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        return Base64.encodeToString(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)),Base64.NO_WRAP);
    }

    // Called only on the TLS worker, never by the packet forwarding thread.
    synchronized boolean observe(String identity, String context, String ja4, long now) throws Exception {
        if (identity == null || identity.isEmpty() || context == null || context.isEmpty()
                || !AdaptiveFingerprintEngine.valid(ja4) || now < 0) return false;
        String scope = token("scope|" + identity + "|" + context);
        String sample = token("stack|" + scope + "|" + ja4);
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            long started = now;
            int samples = 0;
            String values = "";
            try (Cursor c = db.rawQuery("SELECT started,seen,samples,values_seen FROM observations WHERE scope=?",new String[]{scope})) {
                if (c.moveToFirst() && now >= c.getLong(1) && now - c.getLong(0) < TTL && now >= c.getLong(0)) {
                    started = c.getLong(0);
                    samples = c.getInt(2);
                    values = c.getString(3);
                }
            }
            String app = token("app|" + identity);
            boolean novel = learn(db,scope,sample,app,now);
            boolean changed = samples >= 5 && !values.contains(sample + "|");
            if (samples < 5) {
                if (!values.contains(sample + "|")) values += sample + "|";
                ContentValues row = new ContentValues();
                row.put("scope",scope);
                row.put("app",app);
                row.put("started",started);
                row.put("seen",now);
                row.put("samples",samples+1);
                row.put("values_seen",values);
                db.insertWithOnConflict("observations",null,row,SQLiteDatabase.CONFLICT_REPLACE);
                prune(db,now);
            }
            db.setTransactionSuccessful();
            return changed || novel;
        } finally { db.endTransaction(); }
    }

    static final long STEP = 6 * 3600000L, RETENTION = 7 * TTL;
    private static final int REQUIRED = 3;

    // A recurring stack is a comparison reference only. Never suppress original drift.
    private boolean learn(SQLiteDatabase db,String scope,String sample,String app,long now) {
        boolean otherRecurring = false;
        int periods = 0, count = 0;
        long started = now, last = now;
        try (Cursor c = db.rawQuery("SELECT sample,started,last_sample,periods FROM learning WHERE scope=?",
                new String[]{scope})) {
            while (c.moveToNext()) {
                if (c.getLong(2) <= now-RETENTION || c.getLong(2) > now) continue;
                count++;
                if (sample.equals(c.getString(0))) {
                    started = c.getLong(1);
                    last = c.getLong(2);
                    periods = c.getInt(3);
                } else if (c.getInt(3) >= REQUIRED) otherRecurring = true;
            }
        }
        boolean novel = otherRecurring && periods < REQUIRED;
        if (periods != 0 && now-last < STEP) return novel;
        // Limit unreviewed diversity per scope and prevent a burst from evicting a baseline.
        if (periods == 0 && count >= 8) return novel;
        pruneLearning(db,now);
        db.execSQL("INSERT OR REPLACE INTO learning(scope,sample,app,started,last_sample,periods) VALUES(?,?,?,?,?,?)",
                new Object[]{scope,sample,app,started,now,Math.min(REQUIRED,periods+1)});
        db.execSQL("DELETE FROM learning WHERE rowid IN (SELECT rowid FROM learning ORDER BY periods DESC,"
                + " last_sample DESC,rowid DESC LIMIT -1 OFFSET 1024)");
        return novel;
    }

    private static void pruneLearning(SQLiteDatabase db,long now) {
        db.execSQL("DELETE FROM learning WHERE last_sample<=? OR last_sample>?",new Object[]{now-RETENTION,now});
    }

    synchronized int recurring(String identity,long now) throws Exception {
        SQLiteDatabase db = getWritableDatabase();
        pruneLearning(db,now);
        try (Cursor c = db.rawQuery("SELECT COUNT(*) FROM learning WHERE app=? AND periods>=?",
                new String[]{token("app|" + identity),String.valueOf(REQUIRED)})) {
            return c.moveToFirst() ? c.getInt(0) : 0;
        }
    }

    private static void prune(SQLiteDatabase db,long now) {
        db.execSQL("DELETE FROM observations WHERE started<=? OR seen>?",new Object[]{now-TTL,now});
        db.execSQL("DELETE FROM observations WHERE rowid IN (SELECT rowid FROM observations ORDER BY seen DESC,rowid DESC LIMIT -1 OFFSET 512)");
    }

    synchronized int contexts(String identity,long now) throws Exception {
        SQLiteDatabase db = getWritableDatabase();
        prune(db,now);
        try (Cursor c = db.rawQuery("SELECT count(*) FROM observations WHERE app=?",
                new String[]{token("app|" + identity)})) {
            return c.moveToFirst() ? c.getInt(0) : 0;
        }
    }
}
