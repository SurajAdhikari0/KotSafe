package com.kotsafe.security.p2p;

import org.junit.Test;
import static org.junit.Assert.*;
import java.io.IOException;
import java.util.Arrays;
import java.security.SecureRandom;

public class QuantumSafeHandshakePlainTest {
    private final byte[] key = random(32);
    private static byte[] random(int n) {
        byte[] data = new byte[n];
        new SecureRandom().nextBytes(data);
        return data;
    }
    private static void move(HybridChannel a, HybridChannel b) throws IOException {
        byte[] wire = a.drain();
        assertTrue(wire.length > 0);
        for (int i=0;i<wire.length;i+=37)
            assertEquals(0,b.receive(wire,i,Math.min(37,wire.length-i)).length);
    }
    private static void pair(HybridChannel c, HybridChannel s) throws IOException {
        move(c,s);
        assertFalse(s.ready());
        move(s,c);
        move(c,s);
        assertTrue(c.ready() && s.ready());
    }
    @Test public void fragmentedHandshakeAndBidirectionalKeyUpdates() throws Exception {
        HybridChannel c = new HybridChannel(false,key,"stream",1);
        HybridChannel s = new HybridChannel(true,key,"stream",1);
        assertThrows(IOException.class, () -> c.send(key,key.length));
        pair(c,s);
        byte[] data = random(65536);
        for(int i=0;i<4;i++) {
            byte[] wire = c.send(data,data.length);
            assertFalse(Arrays.equals(wire,data));
            assertArrayEquals(data,s.receive(wire,0,wire.length));
            wire = s.send(data,data.length);
            assertArrayEquals(data,c.receive(wire,0,wire.length));
        }
        c.close();
        assertFalse(c.ready());
    }
    @Test public void wrongSecretOrDifferentStreamFails() throws Exception {
        for(int i=0;i<2;i++) {
            HybridChannel c = new HybridChannel(false,key,"stream");
            HybridChannel s = new HybridChannel(true,i==0?random(32):key,i==0?"stream":"other");
            assertThrows(IOException.class, () -> pair(c,s));
            assertFalse(s.ready());
        }
    }
    @Test public void replayAndModificationFail() throws Exception {
        for(int i=0;i<2;i++) {
            HybridChannel c = new HybridChannel(false,key,"stream");
            HybridChannel s = new HybridChannel(true,key,"stream");
            pair(c,s);
            byte[] wire = c.send(key,key.length);
            if (i==0) assertArrayEquals(key,s.receive(wire,0,wire.length));
            else wire[wire.length-1] ^= 1;
            assertThrows(IOException.class, () -> s.receive(wire,0,wire.length));
        }
    }
    @Test public void strictIsBoundToRoomAndPrivateKey() throws Exception {
        TunnelCipher a = new TunnelCipher(key,"0123456789abcdef");
        TunnelCipher b = new TunnelCipher(key,"0123456789abcdeg");
        byte[] extra = random(32);
        pair(a.channel(false,"s","Strict",extra),a.channel(true,"s","Strict",extra));
        assertThrows(IOException.class, () -> pair(a.channel(false,"s","Strict",extra),
                b.channel(true,"s","Strict",extra)));
        assertThrows(IOException.class, () -> pair(a.channel(false,"s","Strict",extra),
                a.channel(true,"s","Strict",random(32))));
        assertThrows(IOException.class, () -> pair(a.channel(false,"s","Strict",extra),
                a.channel(true,"s","Hybrid",null)));
    }
    @Test public void rejectsMissingKeysAndPlaintext() throws Exception {
        assertThrows(IOException.class, () -> new HybridChannel(true,null,"s"));
        HybridChannel server = new HybridChannel(true,key,"stream");
        assertThrows(IOException.class, () -> server.receive(new byte[100000],0,100000));
        assertThrows(IOException.class, () -> server.receive(new byte[]{5,1,0,0,0},0,5));
        assertFalse(server.ready());
    }
}
