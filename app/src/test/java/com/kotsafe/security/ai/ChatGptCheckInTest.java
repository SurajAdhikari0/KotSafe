package com.kotsafe.security.ai;

import org.junit.Test;
import static org.junit.Assert.assertEquals;
import com.kotsafe.security.ai.ChatGptDeviceAgent.LinkState;

public class ChatGptCheckInTest {
    @Test public void networkTimeoutOffersRetry() {
        assertEquals(LinkState.RETRY, LinkState.afterFailure(new java.net.SocketTimeoutException()));
    }

    @Test public void serverDenialOffersReconnect() {
        assertEquals(LinkState.RECONNECT, LinkState.afterFailure(new ChatGptDeviceAgent.DeviceAccessDenied()));
    }
}
