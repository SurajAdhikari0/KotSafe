package com.kotsafe.security.ai;

import android.content.Context;
import androidx.test.core.app.ApplicationProvider;

import com.kotsafe.security.TestKotSafe;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.util.List;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application = TestKotSafe.class)
public class ChatGptOperationStoreTest {
    private ChatGptOperationStore store;

    @Before
    public void setUp() {
        ChatGptOperationStore.resetInstanceForTests();
        Context context = ApplicationProvider.getApplicationContext();
        context.deleteDatabase("chatgpt_operations.db");
        store = ChatGptOperationStore.getInstance(context);
    }

    @Test
    public void preventsDuplicateDeliveryAndTracksAllTransitions() {
        long now = 1_800_000_000L;
        assertTrue(store.admitDelivered("402f2a2007054ccf9f6cfeae7ea623ac", "req-001", "dev-1",
                "set_firewall_state", "{\"enabled\":true}", now + 120, now));
        assertFalse(store.admitDelivered("402f2a2007054ccf9f6cfeae7ea623ac", "req-001", "dev-1",
                "set_firewall_state", "{\"enabled\":true}", now + 120, now));

        assertTrue(store.recordTransition("402f2a2007054ccf9f6cfeae7ea623ac", "AWAITING_APPROVAL", null, "Prompted", null, now + 1));
        assertTrue(store.recordTransition("402f2a2007054ccf9f6cfeae7ea623ac", "APPROVED", null, "Approved", null, now + 2));
        assertTrue(store.recordTransition("402f2a2007054ccf9f6cfeae7ea623ac", "EXECUTING", null, "Running", null, now + 3));
        assertTrue(store.recordTransition("402f2a2007054ccf9f6cfeae7ea623ac", "VERIFYING", null, "Checking", null, now + 4));
        assertTrue(store.recordTransition("402f2a2007054ccf9f6cfeae7ea623ac", "SUCCEEDED", null, "Active", "{\"firewall_engine_running\":true}", now + 5));

        List<ChatGptOperationStore.TransitionRecord> trace = store.getTransitions("402f2a2007054ccf9f6cfeae7ea623ac");
        assertEquals(6, trace.size());
        assertEquals("DELIVERED", trace.get(0).newState);
        assertEquals("EXECUTING", trace.get(4).previousState);
        assertEquals("VERIFYING", trace.get(5).previousState);
        assertEquals("SUCCEEDED", trace.get(5).newState);
    }

    @Test
    public void recoversInterruptedAndUnsyncedOperationsAcrossRestart() {
        long now = 1_800_000_000L;
        store.admitDelivered("op111111111111111111111111111111", "req-1", "dev-1",
                "set_firewall_state", "{}", now + 120, now);
        store.recordTransition("op111111111111111111111111111111", "EXECUTING", null, "Executing", null, now + 1);

        store.admitDelivered("op222222222222222222222222222222", "req-2", "dev-1",
                "get_device_status", "{}", now + 120, now);
        store.recordTransition("op222222222222222222222222222222", "SUCCEEDED", null, "Done", "{\"ok\":true}", now + 1);

        store.admitDelivered("op333333333333333333333333333333", "req-3", "dev-1",
                "start_scan", "{}", now + 30, now);
        store.recordTransition("op333333333333333333333333333333", "AWAITING_APPROVAL", null, "Waiting", null, now + 1);

        // Simulate process restart by closing and reopening the SQLite store on the same DB file
        ChatGptOperationStore.resetInstanceForTests();
        store = ChatGptOperationStore.getInstance(ApplicationProvider.getApplicationContext());

        List<ChatGptOperationStore.OperationRecord> pending = store.recoverAndCollectPending("dev-1", now + 40);
        assertEquals(2, pending.size());
        assertEquals("UNKNOWN", store.getOperation("op111111111111111111111111111111").state);
        assertEquals("PROCESS_RESTARTED_INTERRUPTED", store.getOperation("op111111111111111111111111111111").errorCode);
        assertEquals("SUCCEEDED", store.getOperation("op222222222222222222222222222222").state);
        assertEquals("EXPIRED", store.getOperation("op333333333333333333333333333333").state);

        store.markTerminalSynced("op222222222222222222222222222222");
        assertTrue(store.getOperation("op222222222222222222222222222222").syncedTerminal);
    }
}
