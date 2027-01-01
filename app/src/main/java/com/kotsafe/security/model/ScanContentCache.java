package com.kotsafe.security.model;

import android.content.ContentValues;
import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.database.Cursor;
import org.json.JSONObject;
import java.io.File;
import java.util.*;

/** Content identity cache only. Security verdicts are always evaluated using current policy. */
public final class ScanContentCache {
    public final Map<String,Long> reasons=new TreeMap<>();
    public long hits,misses,freshInspections,validatedCached,invalidated,expired,corrupted,validationFailures;
    final FileHashDbHelper db;
    final String policy,revision;
    final long maxAge;
    public ScanContentCache(FileHashDbHelper db,String policy,String revision,long maxAge){this.db=db;this.policy=policy;this.revision=revision;this.maxAge=maxAge;}
    private void reason(String reason){reasons.put(reason,reasons.getOrDefault(reason,0L)+1);}
    public static String packageIdentity(PackageInfo p) {
        if(p==null||p.applicationInfo==null||p.firstInstallTime<=0)return null;
        Signature[] signers=android.os.Build.VERSION.SDK_INT>=28?(p.signingInfo==null?null:p.signingInfo.getApkContentsSigners()):p.signatures;
        if(signers==null||signers.length==0)return null;
        TreeSet<String> identities=new TreeSet<>();for(Signature signer:signers)identities.add(AppIntegrityEngine.digest(signer.toCharsString()));
        TreeSet<String> splits=new TreeSet<>();if(p.applicationInfo.splitSourceDirs!=null)for(String split:p.applicationInfo.splitSourceDirs)if(split!=null)splits.add(split);
        long version=android.os.Build.VERSION.SDK_INT>=28?p.getLongVersionCode():p.versionCode;
        return AppIntegrityEngine.digest(p.packageName+"|"+version+"|"+p.firstInstallTime+"|"+p.lastUpdateTime+"|"+identities+"|"+splits);
    }
    public static final class Content {
        public final String hash,identity;public final boolean reused;final long size,mtime;
        Content(String hash,String identity,boolean reused,long size,long mtime){this.hash=hash;this.identity=identity;this.reused=reused;this.size=size;this.mtime=mtime;}
    }
    public Content inspect(File file,String identity,long now) throws java.io.IOException {
        ScanExecution.boundary();
        if(!file.isFile()||!file.canRead()){validationFailures++;reason("UNREADABLE");throw new java.io.IOException("Unreadable inspection item");}
        long size=file.length(),mtime=file.lastModified();String oldHash=null,oldIdentity=null,oldRevision=null;long verified=0;boolean complete=false;
        try(Cursor c=db.getReadableDatabase().query("scan_content_identity",null,"path=?",new String[]{file.getAbsolutePath()},null,null,null)){
            if(c.moveToFirst()){oldHash=c.getString(c.getColumnIndexOrThrow("content_hash"));oldIdentity=c.getString(c.getColumnIndexOrThrow("identity"));oldRevision=c.getString(c.getColumnIndexOrThrow("revision"));verified=c.getLong(c.getColumnIndexOrThrow("verified_at"));complete=c.getInt(c.getColumnIndexOrThrow("complete"))==1;}
        }
        // A fresh content digest is the validation proof even if Android metadata is unavailable or unreliable.
        String hash=FileHashScanner.computeHash(file,"SHA-256");
        if(hash==null||!hash.matches("[a-fA-F0-9]{64}")||size!=file.length()||mtime!=file.lastModified()){
            validationFailures++;reason("CONTENT_UNSTABLE");throw new java.io.IOException("Content validation failed");}
        boolean valid=oldHash!=null;
        if(oldHash!=null&&!oldHash.matches("[a-fA-F0-9]{64}")){valid=false;corrupted++;reason("CORRUPTED");}
        if(oldHash!=null&&!complete){valid=false;reason("INCOMPLETE");}
        if(identity==null||!Objects.equals(identity,oldIdentity)){valid=false;reason("IDENTITY_CHANGED_OR_UNAVAILABLE");}
        if(oldHash!=null&&!hash.equalsIgnoreCase(oldHash)){valid=false;reason("CONTENT_CHANGED");}
        if(oldHash!=null&&!revision.equals(oldRevision)){valid=false;reason("ENGINE_OR_RULE_REVISION");}
        if(oldHash!=null&&(now<verified||now-verified>maxAge)){valid=false;expired++;reason("EXPIRED_OR_CLOCK_ROLLBACK");}
        if("FRESH".equals(policy)){valid=false;reason("FRESH_POLICY");}
        if("ADAPTIVE".equals(policy)&&oldHash!=null&&now-verified>maxAge/2){valid=false;reason("ADAPTIVE_AGE_REASSESSMENT");}
        if(valid){hits++;validatedCached++;}else{misses++;if(oldHash!=null)invalidated++;}
        return new Content(hash.toLowerCase(java.util.Locale.ROOT),identity,valid,size,mtime);
    }
    public void inspected(File file,Content content,long now) {
        freshInspections++; // Current inspection ran even when content identity was validated from cache.
        if(content.identity==null)return;
        ContentValues v=new ContentValues();v.put("path",file.getAbsolutePath());v.put("identity",content.identity);v.put("content_hash",content.hash);v.put("revision",revision);v.put("verified_at",now);v.put("complete",1);
        db.getWritableDatabase().insertWithOnConflict("scan_content_identity",null,v,android.database.sqlite.SQLiteDatabase.CONFLICT_REPLACE);
    }
    public JSONObject json(){try{JSONObject r=new JSONObject();for(Map.Entry<String,Long> e:reasons.entrySet())r.put(e.getKey(),e.getValue());return new JSONObject()
        .put("hits",hits).put("misses",misses).put("fresh_inspections",freshInspections).put("validated_cached_inspections",validatedCached)
        .put("cache_only_inspections",0).put("invalidated_entries",invalidated).put("expired_entries",expired).put("corrupted_entries",corrupted)
        .put("validation_failures",validationFailures).put("invalidation_reasons",r).put("verdict_reuse",false).put("content_validation","FRESH_SHA256");
    }catch(Exception invalid){throw new IllegalStateException(invalid);}}
}
