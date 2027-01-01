package com.kotsafe.security.p2p;

import java.lang.reflect.*;
import java.net.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application=android.app.Application.class, sdk=33, manifest=Config.NONE)
public class HybridDatagramEnvelopeTest {
    // Configure isolated coordinator instances without launching discovery or using the process singleton.
    private static DirectPunchCoordinator local(DatagramSocket socket, SocketAddress remote, byte[] key)
            throws Exception {
        Constructor<DirectPunchCoordinator> ctor = DirectPunchCoordinator.class.getDeclaredConstructor();
        ctor.setAccessible(true);
        DirectPunchCoordinator endpoint = ctor.newInstance();
        field("mSocket").set(endpoint,socket);
        field("mRemotePeerAddress").set(endpoint,remote);
        field("mPairingSecret").set(endpoint,key);
        field("mRoom").set(endpoint,"room_0123456789012345");
        ((AtomicBoolean)field("mDirectReady").get(endpoint)).set(true);
        return endpoint;
    }
    private static Field field(String name) throws Exception {
        Field f = DirectPunchCoordinator.class.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }

    @Test public void authenticatedEnvelopeChecksRoomSourceLengthAndIntegrity() throws Exception {
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);
        String id = UUID.randomUUID().toString();
        try (DatagramSocket a = new DatagramSocket(0,loopback);
             DatagramSocket b = new DatagramSocket(0,loopback)) {
            b.setSoTimeout(2000);
            DirectPunchCoordinator client = local(a,b.getLocalSocketAddress(),secret);
            DirectPunchCoordinator server = local(b,a.getLocalSocketAddress(),secret);
            Queue<byte[]> delivered = new ArrayDeque<>();
            server.setListener(new DirectPunchCoordinator.DirectPathListener() {
                public void onDirectPathEstablished(InetSocketAddress peer) {}
                public void onDirectPathLost(String reason) {}
                public void onDirectDataReceived(String stream,byte[] bytes) { fail("legacy path"); }
                public void onHybridPacket(String stream,byte[] bytes) {
                    assertEquals(id,stream);
                    delivered.add(bytes);
                }
            });
            byte[] record = new byte[1109];
            new SecureRandom().nextBytes(record);
            assertFalse(client.sendHybrid("different",id,record));
            assertFalse(client.sendHybrid("room_0123456789012345",id,new byte[1124]));
            assertTrue(client.sendHybrid("room_0123456789012345",id,record));
            DatagramPacket packet = new DatagramPacket(new byte[1400],1400);
            b.receive(packet);
            assertEquals(1186,packet.getLength());
            Method parse = DirectPunchCoordinator.class.getDeclaredMethod("handleIncomingPacket",
                    byte[].class,int.class,int.class,InetSocketAddress.class);
            parse.setAccessible(true);
            byte[] data = packet.getData();
            parse.invoke(server,data,0,packet.getLength(),b.getLocalSocketAddress());
            assertTrue(delivered.isEmpty());
            data[100] ^= 1;
            parse.invoke(server,data,0,packet.getLength(),a.getLocalSocketAddress());
            assertTrue(delivered.isEmpty());
            data[100] ^= 1;
            parse.invoke(server,data,0,packet.getLength(),a.getLocalSocketAddress());
            assertArrayEquals(record,delivered.remove());
            assertTrue(delivered.isEmpty());
        }
    }
}
