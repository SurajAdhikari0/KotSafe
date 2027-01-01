package com.kotsafe.security.model;

import android.content.Context;
import android.os.Environment;
import org.json.JSONObject;
import org.json.JSONArray;
import java.io.File;
import java.util.*;

/** Validated scope. Custom paths are limited to accessible shared storage, never private app directories. */
public final class ScanConfiguration {
    public boolean applications=true,splits=true,storage,network=true,posture=true;
    public int storageLimit=600;
    public long cacheMaxAgeMs=24L*3600000;
    public final List<File> paths=new ArrayList<>();
    public static ScanConfiguration parse(Context context,String mode,String encoded) {
        ScanModeConfig.ScanMode.valueOf(mode);
        ScanConfiguration out=new ScanConfiguration();out.storage="FULL".equals(mode)||"DEEP".equals(mode);
        try {
            JSONObject input=new JSONObject(encoded);Set<String> allowed=new HashSet<>(Arrays.asList("applications","split_apks","storage_files","network_indicators","system_posture","storage_limit","paths","cache_max_age_ms"));
            for(java.util.Iterator<String> it=input.keys();it.hasNext();)if(!allowed.contains(it.next()))throw new IllegalArgumentException("Unknown scan configuration");
            boolean custom="CUSTOM".equals(mode);
            for(String key:new String[]{"applications","split_apks","storage_files","network_indicators","system_posture"}) {
                if(input.has(key)&&!(input.get(key) instanceof Boolean))throw new IllegalArgumentException("Boolean scope required");
                if(!custom&&input.has(key))throw new IllegalArgumentException("Scope selection requires CUSTOM");
            }
            out.applications=input.optBoolean("applications",true);out.splits=input.optBoolean("split_apks",true);
            out.storage=input.optBoolean("storage_files",out.storage);out.network=input.optBoolean("network_indicators",true);out.posture=input.optBoolean("system_posture",true);
            if(input.has("storage_limit")&&!(input.get("storage_limit") instanceof Integer))throw new IllegalArgumentException("Integer storage limit required");
            out.storageLimit=input.optInt("storage_limit",600);if(out.storageLimit<1||out.storageLimit>10000)throw new IllegalArgumentException("Invalid storage limit");
            if(input.has("cache_max_age_ms")&&!(input.get("cache_max_age_ms") instanceof Integer) && !(input.get("cache_max_age_ms") instanceof Long))throw new IllegalArgumentException("Invalid cache lifetime");
            out.cacheMaxAgeMs=input.optLong("cache_max_age_ms",out.cacheMaxAgeMs);if(out.cacheMaxAgeMs<60000||out.cacheMaxAgeMs>7L*86400000)throw new IllegalArgumentException("Invalid cache lifetime");
            if(!out.applications&&out.splits)throw new IllegalArgumentException("Split enumeration requires applications");
            if(!out.applications&&!out.storage&&!out.network&&!out.posture)throw new IllegalArgumentException("Empty inspection configuration");
            JSONArray paths=input.optJSONArray("paths");if(input.has("paths")&&paths==null)throw new IllegalArgumentException("Paths must be an array");
            if(paths!=null){if(!custom||!out.storage||paths.length()>8)throw new IllegalArgumentException("Invalid custom paths");
                File root=Environment.getExternalStorageDirectory().getCanonicalFile();
                for(int i=0;i<paths.length();i++){
                    if(!(paths.get(i) instanceof String))throw new IllegalArgumentException("Invalid path");
                    File file=new File(paths.getString(i)).getCanonicalFile();String path=file.getPath(),base=root.getPath();
                    if(!(path.equals(base)||path.startsWith(base+File.separator))||path.equals(base+"/Android")||path.startsWith(base+"/Android/")||!file.isDirectory()||!file.canRead())
                        throw new IllegalArgumentException("Inaccessible custom scope");
                    out.paths.add(file);
                }
            }
            if(custom&&out.storage){boolean access=android.os.Build.VERSION.SDK_INT>=30?Environment.isExternalStorageManager():
                androidx.core.content.ContextCompat.checkSelfPermission(context,android.Manifest.permission.READ_EXTERNAL_STORAGE)==android.content.pm.PackageManager.PERMISSION_GRANTED;
                if(!access)throw new IllegalArgumentException("Storage permission required for custom scope");}
            return out;
        }catch(org.json.JSONException|java.io.IOException invalid){throw new IllegalArgumentException("Invalid scan configuration",invalid);}
    }
}
