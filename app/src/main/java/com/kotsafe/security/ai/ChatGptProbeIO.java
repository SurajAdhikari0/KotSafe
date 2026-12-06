package com.kotsafe.security.ai;

import java.io.IOException;
import java.io.InputStream;

/** Read at most limit+1 bytes; detects truncation and overflow without buffering a full response. */
public final class ChatGptProbeIO {
    private ChatGptProbeIO() {}

    public static long readExact(InputStream stream, int expected) throws IOException {
        if (expected < 0 || expected > 65536) throw new IllegalArgumentException("Invalid byte budget");
        long count = readBounded(stream, expected);
        if (count != expected) throw new IOException("Probe response was truncated");
        return count;
    }

    public static long readBounded(InputStream stream, int limit) throws IOException {
        if (limit < 0 || limit > 65536) throw new IllegalArgumentException("Invalid byte budget");
        byte[] buffer = new byte[4096];
        long count = 0;
        while (count <= limit) {
            int read = stream.read(buffer, 0, (int) Math.min(buffer.length, limit + 1L - count));
            if (read < 0) break;
            if (read == 0) throw new IOException("Response made no progress");
            count += read;
            if (count > limit) throw new IOException("Probe response exceeded byte budget");
        }
        return count;
    }
}
