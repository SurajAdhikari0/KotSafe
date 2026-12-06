package com.kotsafe.security.ai;

import org.junit.Test;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import static org.junit.Assert.*;

public class ChatGptProbeIOTest {
    @Test public void acceptsExactAndEmptyResponses() throws Exception {
        assertEquals(65536, ChatGptProbeIO.readExact(new ByteArrayInputStream(new byte[65536]), 65536));
        assertEquals(0, ChatGptProbeIO.readExact(new ByteArrayInputStream(new byte[0]), 0));
        assertEquals(10, ChatGptProbeIO.readBounded(new ByteArrayInputStream(new byte[10]), 1024));
    }

    @Test(expected = IOException.class) public void rejectsTruncatedDownload() throws Exception {
        ChatGptProbeIO.readExact(new ByteArrayInputStream(new byte[100]), 65536);
    }

    @Test public void oversizedResponseConsumesAtMostLimitPlusOne() throws Exception {
        final int[] consumed = {0};
        InputStream infinite = new InputStream() {
            @Override public int read() { consumed[0]++; return 0; }
            @Override public int read(byte[] b, int off, int len) { consumed[0] += len; return len; }
        };
        try { ChatGptProbeIO.readExact(infinite, 65536); fail("Oversize response accepted"); }
        catch (IOException expected) { assertEquals(65537, consumed[0]); }
    }

    @Test(expected = IOException.class) public void zeroProgressCannotSpinForever() throws Exception {
        ChatGptProbeIO.readExact(new InputStream() {
            @Override public int read() { return 0; }
            @Override public int read(byte[] b, int off, int len) { return 0; }
        }, 1);
    }
}
