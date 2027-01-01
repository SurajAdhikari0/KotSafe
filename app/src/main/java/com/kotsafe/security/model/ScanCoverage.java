package com.kotsafe.security.model;

import org.json.JSONObject;
import org.json.JSONArray;
import java.util.LinkedHashMap;
import java.util.Map;

/** Per-run observed inspection evidence. Null eligible counts mean the full scope is unknown. */
public final class ScanCoverage {
    public static final class Category {
        public Long eligible;
        public long enumerated,attempted,checked,fresh,validatedCached,cacheOnly,unreadable,skipped,failed;
        public final JSONArray limitations=new JSONArray();
        public boolean available, requested;
        JSONObject json() throws Exception {
            boolean observed=available||enumerated>0||attempted>0||checked>0||unreadable>0||skipped>0||failed>0;
            return new JSONObject().put("eligible",eligible==null?JSONObject.NULL:eligible)
                .put("availability",observed?"OBSERVED":(requested?"UNAVAILABLE":"NOT_REQUESTED"))
                .put("enumerated",observed?enumerated:JSONObject.NULL).put("attempted",observed?attempted:JSONObject.NULL)
                .put("checked",observed?checked:JSONObject.NULL).put("freshly_inspected",observed?fresh:JSONObject.NULL)
                .put("validated_cached",observed?validatedCached:JSONObject.NULL).put("cache_only",observed?cacheOnly:JSONObject.NULL)
                .put("unreadable",observed?unreadable:JSONObject.NULL).put("skipped",observed?skipped:JSONObject.NULL)
                .put("failed",observed?failed:JSONObject.NULL).put("limitations",limitations);
        }
    }
    public final Map<String,Category> categories=new LinkedHashMap<>();
    public boolean partial;
    public ScanCoverage(){for(String key:new String[]{"applications","base_apks","split_apks","storage_files","ip_indicators","url_indicators"})categories.put(key,new Category());}
    public Category get(String key){return categories.get(key);}
    public JSONObject json(){try {JSONObject data=new JSONObject();for(Map.Entry<String,Category> entry:categories.entrySet())data.put(entry.getKey(),entry.getValue().json());
        boolean incomplete=partial;boolean observed=false;long checked=0;
        for(Category category:categories.values()){incomplete|=category.failed>0||category.unreadable>0;observed|=category.available;checked+=category.checked;}
        return new JSONObject().put("schema_version",1).put("validated",true).put("partial",incomplete)
            .put("explicit_empty_scope",observed && checked==0 && !incomplete).put("categories",data);
    }catch(Exception invalid){throw new IllegalStateException(invalid);}}
}
