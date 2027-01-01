package com.kotsafe.security.model.backend;

import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import com.kotsafe.security.model.backend.CustomHttpProvider.Stream;
import com.kotsafe.security.p2p.RelayPolicy;
import java.util.ArrayDeque;
import java.util.UUID;
import okhttp3.Request;
import okhttp3.WebSocket;
import okio.ByteString;
import org.junit.*;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application=Application.class, sdk=33, manifest=Config.NONE)
public class HybridRelayTest {
    // In-memory delivery of real provider frames. No external endpoint or test credential.
    static final class Wire implements WebSocket {
        final ArrayDeque<byte[]> queue = new ArrayDeque<>();
        public Request request() { throw new UnsupportedOperationException(); }
        public long queueSize() { return 0; }
        public boolean send(String text) { return true; }
        public boolean send(ByteString data) { return queue.add(data.toByteArray()); }
        public boolean close(int code, String reason) { return true; }
        public void cancel() {}
    }
    private final String room = "room_0123456789012345";
    private final String id = UUID.randomUUID().toString();
    private Context context;
    private SharedPreferences prefs;

    @Before public void start() {
        context = RuntimeEnvironment.getApplication();
        prefs = context.getSharedPreferences("kotsafe.relay.strict.v1",Context.MODE_PRIVATE);
        prefs.edit().putString("mode","Hybrid").commit();
        RelayPolicy.load(context);
        CustomHttpProvider.configureCipher(room,UUID.randomUUID().toString()+UUID.randomUUID());
    }

    @After public void stop() {
        prefs.edit().clear().commit();
        RelayPolicy.load(context);
        CustomHttpProvider.configureCipher(null,null);
    }

    @Test public void relayFramesAndDowngradeDenial() throws Exception {
        Wire up = new Wire(), down = new Wire();
        Stream client = new Stream(id,null,up,"client_"+room);
        Stream server = new Stream(id,null,down,"host_"+room);
        server.prepare(true);
        client.prepare(false);
        client.startTls();
        server.receiveTls(up.queue.remove());
        client.receiveTls(down.queue.remove());
        server.receiveTls(up.queue.remove());
        assertTrue(client.authenticated && server.authenticated);
        byte[] greeting = {5,1,0};
        client.transmit(greeting,greeting.length);
        byte[] record = up.queue.remove();
        assertEquals(2,record[18]);
        server.receiveTls(record);
        assertArrayEquals(greeting,server.pendingWrites.remove());
        record[18]=0;
        server.receiveTls(record);
        assertTrue(server.closed);
        assertTrue(server.pendingWrites.isEmpty());
        client.abort();
    }

    @Test public void lockedPolicyAndMismatchedRoomFailClosed() {
        Stream stream = new Stream(id,null,new Wire(),"client_other");
        assertThrows(Exception.class, () -> stream.prepare(false));
        prefs.edit().putString("mode","Strict").commit();
        RelayPolicy.load(context);
        assertEquals("LOCKED",RelayPolicy.mode());
        assertFalse(stream.current());
        Stream locked = new Stream(id,null,new Wire(),"client_"+room);
        assertThrows(Exception.class, () -> locked.prepare(false));
    }

    private final Wire up = new Wire(), down = new Wire();
    private Stream sender, receiver;
    private void connectUdp() throws Exception {
        prefs.edit().putBoolean("udp",true).commit();
        RelayPolicy.load(context);
        sender = new Stream(id,null,up,"client_"+room);
        receiver = new Stream(id,null,down,"host_"+room);
        receiver.prepare(true);
        sender.prepare(false);
        sender.startTls();
        receiver.receiveTls(up.queue.remove());
        sender.receiveTls(down.queue.remove());
        receiver.receiveTls(up.queue.remove());
        assertTrue(sender.authenticated && receiver.authenticated);
        assertTrue(RelayPolicy.udpEnabled());
    }

    @Test public void droppedPacketFallsBackAndLateCopyIsIgnored() throws Exception {
        connectUdp();
        ArrayDeque<byte[]> lost = new ArrayDeque<>();
        sender.udp = (r,i,data) -> lost.add(data);
        byte[] data = {1,2,3};
        sender.transmit(data,data.length);
        receiver.receiveTls(up.queue.remove());
        receiver.receiveDatagram(lost.remove());
        assertArrayEquals(data,receiver.pendingWrites.remove());
        assertTrue(receiver.pendingWrites.isEmpty());
        sender.transmit(data,data.length);
        assertTrue(lost.isEmpty());
        receiver.receiveTls(up.queue.remove());
        assertArrayEquals(data,receiver.pendingWrites.remove());
    }

    @Test public void lostReceiptDoesNotDuplicatePlaintext() throws Exception {
        connectUdp();
        sender.udp = (r,i,data) -> {
            receiver.receiveDatagram(data);
            receiver.receiveDatagram(data);
            return true;
        };
        receiver.udp = (r,i,data) -> true;
        byte[] data = {5,1,0};
        sender.transmit(data,data.length);
        receiver.receiveTls(up.queue.remove());
        assertEquals(1,receiver.pendingWrites.size());
        assertArrayEquals(data,receiver.pendingWrites.remove());
        assertFalse(receiver.closed);
    }

    @Test public void tamperedDatagramCannotDeliverPlaintext() throws Exception {
        connectUdp();
        sender.udp = (r,i,data) -> {
            data[data.length-1] ^= 1;
            receiver.receiveDatagram(data);
            return true;
        };
        sender.transmit(new byte[]{1,2},2);
        assertTrue(receiver.closed);
        assertTrue(receiver.pendingWrites.isEmpty());
    }

    @Test public void relayOnlyAndOversizeRequireOrderedChannel() throws Exception {
        connectUdp();
        sender.udp = (r,i,data) -> { throw new AssertionError("Unexpected UDP"); };
        byte[] large = new byte[4096];
        sender.transmit(large,large.length);
        receiver.receiveTls(up.queue.remove());
        assertArrayEquals(large,receiver.pendingWrites.remove());
        SharedPreferences transport = androidx.preference.PreferenceManager.getDefaultSharedPreferences(context);
        String key = com.kotsafe.security.p2p.GatewayPreferenceKeys.TRANSPORT_MODE;
        transport.edit().putString(key,"relay_only").commit();
        try {
            sender.transmit(new byte[]{9},1);
            receiver.receiveTls(up.queue.remove());
            assertArrayEquals(new byte[]{9},receiver.pendingWrites.remove());
        } finally { transport.edit().remove(key).commit(); }
    }

    @Test public void ipv4Loopback() throws Exception { roundtrip("127.0.0.1"); }
    @Test public void ipv6Loopback() throws Exception { roundtrip("::1"); }

    private void roundtrip(String address) throws Exception {
        connectUdp();
        java.net.InetAddress local = java.net.InetAddress.getByName(address);
        try (java.net.DatagramSocket a = new java.net.DatagramSocket(0,local);
             java.net.DatagramSocket b = new java.net.DatagramSocket(0,local)) {
            a.setSoTimeout(2000);
            b.setSoTimeout(2000);
            sender.udp = (r,i,data) -> transfer(a,b,receiver,data);
            receiver.udp = (r,i,data) -> transfer(b,a,sender,data);
            for (int n : new int[]{1,32,1024,50}) {
                byte[] data = new byte[n];
                new java.security.SecureRandom().nextBytes(data);
                sender.transmit(data,n);
                assertArrayEquals(data,receiver.pendingWrites.remove());
                assertTrue(up.queue.isEmpty());
            }
        }
    }

    private static boolean transfer(java.net.DatagramSocket from, java.net.DatagramSocket to,
                                    Stream destination, byte[] bytes) {
        try {
            from.send(new java.net.DatagramPacket(bytes,bytes.length,to.getLocalSocketAddress()));
            java.net.DatagramPacket p = new java.net.DatagramPacket(new byte[1200],1200);
            to.receive(p);
            if (destination.pipe == null) destination.receiveDatagram(java.util.Arrays.copyOf(p.getData(),p.getLength()));
            else destination.packet(java.util.Arrays.copyOf(p.getData(),p.getLength()),false);
            return true;
        } catch (java.io.IOException e) { throw new AssertionError(e); }
    }

    private final java.util.concurrent.BlockingQueue<byte[]> toExit = new java.util.concurrent.LinkedBlockingQueue<>();
    private final java.util.concurrent.BlockingQueue<byte[]> toPhone = new java.util.concurrent.LinkedBlockingQueue<>();

    private void openDirect() throws Exception {
        prefs.edit().putBoolean("udp",true).commit();
        RelayPolicy.load(context);
        sender = new Stream(id,null,null,"client_"+room);
        receiver = new Stream(id,null,null,"host_"+room);
        sender.udp = (r,i,data) -> toExit.add(data);
        receiver.udp = (r,i,data) -> toPhone.add(data);
        sender.prepare(false);
        receiver.prepare(true);
        sender.enablePipe();
        receiver.enablePipe();
        receiver.startTls();
        sender.startTls();
        assertTrue(DirectPipe.opening(toExit.element()));
    }

    private void exchange(java.net.DatagramSocket a, java.net.DatagramSocket b) {
        byte[] bytes;
        while ((bytes = toExit.poll()) != null) transfer(a,b,receiver,bytes);
        while ((bytes = toPhone.poll()) != null) transfer(b,a,sender,bytes);
    }

    private void directTransfer(String address) throws Exception {
        openDirect();
        java.net.InetAddress loop = java.net.InetAddress.getByName(address);
        java.util.concurrent.ExecutorService worker = java.util.concurrent.Executors.newSingleThreadExecutor();
        try (java.net.DatagramSocket a = new java.net.DatagramSocket(0,loop);
             java.net.DatagramSocket b = new java.net.DatagramSocket(0,loop)) {
            a.setSoTimeout(2000);
            b.setSoTimeout(2000);
            for (int i=0;i<12;i++) exchange(a,b);
            assertTrue(sender.authenticated && receiver.authenticated);
            assertTrue(sender.awaitDirect());
            assertNull(sender.ws);
            assertNull(receiver.ws);
            java.util.Random rng = new java.util.Random(54);
            for (int i=0;i<32;i++) {
                Stream src = i%2 == 0 ? sender : receiver;
                Stream dst = i%2 == 0 ? receiver : sender;
                byte[] data = new byte[65536];
                rng.nextBytes(data);
                java.util.concurrent.Future<?> result = worker.submit(() -> {
                    src.transmit(data,data.length);
                    return null;
                });
                long until = System.nanoTime() + 5_000_000_000L;
                while (!result.isDone() && System.nanoTime()<until) {
                    exchange(a,b);
                    if (toExit.isEmpty() && toPhone.isEmpty()) Thread.sleep(1);
                }
                result.get(1,java.util.concurrent.TimeUnit.SECONDS);
                java.io.ByteArrayOutputStream received = new java.io.ByteArrayOutputStream();
                byte[] chunk;
                while ((chunk=dst.pendingWrites.poll()) != null) received.write(chunk);
                assertArrayEquals(data,received.toByteArray());
            }
            assertNull(sender.ws);
            assertNull(receiver.ws);
        } finally { sender.abort(); receiver.abort(); worker.shutdownNow(); }
    }

    @Test public void noRelayHandshakeAndBulkV4() throws Exception { directTransfer("127.0.0.1"); }
    @Test public void noRelayHandshakeAndBulkV6() throws Exception { directTransfer("::1"); }

    @Test public void takeoverKeepsTlsAndDeliversOutstandingBytesOnce() throws Exception {
        openDirect();
        for (int i=0;i<12;i++) {
            while (!toExit.isEmpty()) receiver.packet(toExit.remove(),false);
            while (!toPhone.isEmpty()) sender.packet(toPhone.remove(),false);
        }
        assertTrue(sender.awaitDirect() && receiver.authenticated);
        byte[] data = new byte[32768];
        new java.util.Random(321).nextBytes(data);
        sender.pipe.write(sender.tls.send(data,data.length),0);
        byte[] first = toExit.remove();
        receiver.packet(first,false); // first segment arrives but its acknowledgement is lost
        sender.attachRelay(up);
        receiver.attachRelay(down);
        while (!up.queue.isEmpty() || !down.queue.isEmpty()) {
            while (!up.queue.isEmpty()) viaRelay(up,receiver);
            while (!down.queue.isEmpty()) viaRelay(down,sender);
        }
        receiver.packet(first,false);
        assertTrue(sender.pipe.idle());
        assertTrue(sender.authenticated && receiver.authenticated);
        java.io.ByteArrayOutputStream plain = new java.io.ByteArrayOutputStream();
        for (byte[] block : receiver.pendingWrites) plain.write(block);
        assertArrayEquals(data,plain.toByteArray());
        sender.abort(); receiver.abort();
    }

    private static void viaRelay(Wire wire, Stream dst) {
        byte[] frame = wire.queue.remove();
        assertEquals(3,frame[18]);
        dst.packet(java.util.Arrays.copyOfRange(frame,19,frame.length),true);
    }

    @Test public void lossReorderDuplicateAndBoundedRetry() throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        DirectPipe left = new DirectPipe(toExit::add,bytes -> fail(),0);
        DirectPipe right = new DirectPipe(toPhone::add,out::write,0);
        byte[] data = new byte[65536];
        new java.util.Random(77).nextBytes(data);
        left.write(data,0);
        toExit.remove();
        byte[] delayed = toExit.remove();
        right.receive(toExit.remove(),0);
        right.receive(delayed,0);
        right.receive(delayed,0);
        assertEquals(0,out.size());
        left.tick(300);
        for (int i=0;i<200 && !left.idle();i++) {
            while (!toPhone.isEmpty()) left.receive(toPhone.remove(),301);
            while (!toExit.isEmpty()) right.receive(toExit.remove(),301);
            left.tick(302+i*30);
        }
        assertTrue(left.idle());
        assertArrayEquals(data,out.toByteArray());
        left.tick(8000);
        assertTrue(left.degraded());
        assertThrows(java.io.IOException.class, () -> left.tick(16000));
        assertThrows(java.io.IOException.class, () -> left.write(new byte[100000],0));
    }
}
