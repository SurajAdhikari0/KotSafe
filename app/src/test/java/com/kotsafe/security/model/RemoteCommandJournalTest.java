package com.kotsafe.security.model;
import android.content.Context;
import android.content.SharedPreferences;
import androidx.test.core.app.ApplicationProvider;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import static org.junit.Assert.*;
@RunWith(RobolectricTestRunner.class)
public class RemoteCommandJournalTest {
    @Test public void restartDoesNotReplayClaimedOrCompletedCommands() {
        Context c = ApplicationProvider.getApplicationContext();
        SharedPreferences p = c.getSharedPreferences("journal-test", 0); p.edit().clear().commit();
        RemoteCommandJournal first = new RemoteCommandJournal(p);
        assertNull(first.claim("user/device/one", 1000));
        RemoteCommandJournal restarted = new RemoteCommandJournal(p);
        assertEquals("CLAIMED", restarted.claim("user/device/one", 2000));
        restarted.finish("user/device/one", "EXECUTED", 3000);
        assertEquals("EXECUTED", new RemoteCommandJournal(p).claim("user/device/one", 4000));
        assertNull(first.claim("different-user/device/one", 4000));
    }
    @Test public void fullJournalFailsClosedAndPrunesOldEntries() {
        Context c = ApplicationProvider.getApplicationContext();
        SharedPreferences p = c.getSharedPreferences("journal-limit", 0); p.edit().clear().commit();
        SharedPreferences.Editor edit = p.edit();
        for (int i=0;i<512;i++) edit.putString("cmd"+i, "1000:CLAIMED"); edit.commit();
        RemoteCommandJournal j = new RemoteCommandJournal(p);
        assertThrows(IllegalStateException.class, () -> j.claim("new", 2000));
        assertNull(j.claim("new", 1000 + 25*60*60*1000L));
        assertEquals(1, p.getAll().size());
    }
}
