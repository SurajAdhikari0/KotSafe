package com.kotsafe.security.model;
import java.io.File;
import org.junit.Test;
import static org.junit.Assert.*;
public class InstalledApkIdentityTest {
    @Test public void onlyInstalledPathsQualify() {
        String base = "/data/app/test/base.apk";
        String[] splits = {"/data/app/test/split_config.apk"};
        assertTrue(InstalledApkIdentity.matches(new File(base), base, splits));
        assertTrue(InstalledApkIdentity.matches(new File(splits[0]), base, splits));
        assertFalse(InstalledApkIdentity.matches(new File("/downloads/split_config.apk"), base, splits));
        assertFalse(InstalledApkIdentity.matches(new File("/downloads/kotsafe.apk"), base, splits));
        assertFalse(InstalledApkIdentity.matches(new File("/downloads/base.apk"), base, splits));
        assertFalse(InstalledApkIdentity.matches(null, base, splits));
    }
}
