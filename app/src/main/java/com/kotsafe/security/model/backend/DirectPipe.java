package com.kotsafe.security.model.backend;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

/**
 * Ordered, bounded byte delivery below TLS. The owning Stream serializes all calls.
 * On path change the same sequence space and outstanding ciphertext are retained.
 * Control packets only affect delivery. Only the TLS engine authorizes application data.
 */
final class DirectPipe {
    static final byte DATA = 16, ACK = 17, PING = 18, PONG = 19, FIN = 20;
    static final int CHUNK = 1024, WINDOW = 24;
    interface Output { void send(byte[] packet) throws IOException; }
    private final Output network, input;
    private final LinkedHashMap<Long, Segment> tx = new LinkedHashMap<>();
    private final TreeMap<Long, byte[]> rx = new TreeMap<>();
    private long next = 1, expected = 1, lastIn, lastPing, ping;
    private int window = 4, credit;
    private volatile boolean degraded;
    private boolean relayed, finished;
    private static final class Segment {
        final byte[] packet;
        long last;
        int attempts;
        Segment(byte[] packet) { this.packet = packet; }
    }

    DirectPipe(Output network, Output input, long now) {
        this.network = network;
        this.input = input;
        lastIn = lastPing = now;
    }

    static boolean opening(byte[] p) {
        return p.length >= 15 && p.length <= CHUNK + 9 && p[0] == DATA
                && ByteBuffer.wrap(p,1,8).getLong() == 1 && p[9] == 22 && p[14] == 1;
    }

    private static byte[] control(byte kind, long n) {
        return ByteBuffer.allocate(9).put(kind).putLong(n).array();
    }

    boolean idle() { return tx.isEmpty(); }
    boolean finished() { return finished; }
    boolean degraded() { return degraded; }
    boolean relayed() { return relayed; }

    void write(byte[] wire, long now) throws IOException {
        if (wire.length > 98304 || tx.size() + (wire.length + CHUNK - 1) / CHUNK > 192)
            throw new IOException("Direct queue limit");
        for (int pos = 0; pos < wire.length; pos += CHUNK) {
            int size = Math.min(CHUNK,wire.length-pos);
            byte[] packet = ByteBuffer.allocate(size+9).put(DATA).putLong(next).put(wire,pos,size).array();
            tx.put(next++, new Segment(packet));
        }
        flush(now);
    }

    private void flush(long now) throws IOException {
        int count = 0;
        for (Segment item : tx.values()) {
            if (++count > window) break;
            if (item.attempts == 0) send(item,now);
        }
    }

    private void send(Segment item,long now) throws IOException {
        item.last = now;
        item.attempts++;
        network.send(item.packet);
    }

    void receive(byte[] packet,long now) throws IOException {
        if (finished || packet.length < 9 || packet.length > 9 + CHUNK) return;
        ByteBuffer b = ByteBuffer.wrap(packet);
        byte type = b.get();
        long n = b.getLong();
        if (n < 1 || (type != DATA && packet.length != 9)) return;
        if (type == ACK) {
            Segment acknowledged = tx.get(n);
            if (acknowledged == null || acknowledged.attempts == 0) return;
            tx.remove(n);
            if (++credit >= window) { window = Math.min(WINDOW,window+1); credit = 0; }
            flush(now);
        } else if (type == DATA) {
            if (packet.length == 9 || n >= expected + WINDOW) return;
            if (n >= expected) {
                rx.putIfAbsent(n,Arrays.copyOfRange(packet,9,packet.length));
                byte[] fragment;
                while ((fragment = rx.remove(expected)) != null) {
                    expected++;
                    input.send(fragment);
                }
            }
            network.send(control(ACK,n));
        } else if (type == PING) network.send(control(PONG,n));
        else if (type == PONG && n == ping) { /* peer still reachable */ }
        else if (type == FIN && n == expected) finished = true;
        else return;
        lastIn = now;
    }

    void tick(long now) throws IOException {
        if (finished) return;
        if (now - lastIn >= 6500) degraded = true;
        if (now - lastIn >= 15000) throw new IOException("Peer unavailable");
        if (now - lastPing >= 2000) {
            lastPing = now;
            network.send(control(PING,++ping));
        }
        boolean loss = false;
        for (Segment s : tx.values()) {
            if (s.attempts == 0 || now - s.last < Math.min(1200, 180L << Math.min(3,s.attempts-1))) continue;
            if (s.attempts >= 4) degraded = true;
            if (s.attempts >= 12) throw new IOException("Delivery timeout");
            send(s,now);
            loss = true;
        }
        if (loss) { window = Math.max(2,window/2); credit = 0; }
    }

    void useRelay(long now) throws IOException {
        if (relayed) return;
        relayed = true;
        degraded = false;
        lastIn = now;
        window = WINDOW;
        for (Segment s : tx.values()) s.attempts = 0;
        network.send(control(PING,++ping));
        flush(now);
    }

    void finish() throws IOException {
        if (!finished && idle()) network.send(control(FIN,next));
        finished = true;
        tx.clear();
        rx.clear();
    }
}
