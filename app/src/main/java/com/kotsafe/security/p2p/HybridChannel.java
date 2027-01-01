package com.kotsafe.security.p2p;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Vector;
import java.nio.charset.StandardCharsets;
import org.bouncycastle.tls.*;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

/** One BC nonblocking TLS 1.3 connection per ordered relay stream. Caller serializes I/O. */
public final class HybridChannel {
    private static final int GROUP = NamedGroup.X25519MLKEM768;
    private static final int SUITE = CipherSuite.TLS_AES_256_GCM_SHA384;
    private static final byte[] ID = "KotSafe/relay/v1".getBytes(StandardCharsets.US_ASCII);
    private final TlsProtocol tls;
    private long bytes;
    private final long limit;

    private static class Client extends TlsClientProtocol {
        void rotate() throws IOException { send13KeyUpdate(true); }
    }
    private static class Server extends TlsServerProtocol {
        void rotate() throws IOException { send13KeyUpdate(true); }
    }

    public HybridChannel(boolean host, byte[] secret, String binding) throws IOException {
        this(host, secret, binding, 256L << 20);
    }

    HybridChannel(boolean host, byte[] secret, String binding, long limit) throws IOException {
        if (secret == null || secret.length < 32 || binding == null || binding.isEmpty())
            throw new IOException("Missing paired identity");
        this.limit = limit;
        BcTlsCrypto provider = new BcTlsCrypto(new SecureRandom());
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(secret, ID, binding.getBytes(StandardCharsets.UTF_8)));
        byte[] key = new byte[32];
        hkdf.generateBytes(key, 0, key.length);
        TlsPSKExternal psk = new BasicTlsPSKExternal(ID.clone(), provider.createSecret(key),
                PRFAlgorithm.tls13_hkdf_sha384);
        Arrays.fill(key, (byte)0);
        if (host) {
            Server server = new Server();
            tls = server;
            server.accept(new DefaultTlsServer(provider) {
                @Override public void notifyHandshakeComplete() throws IOException {
                    super.notifyHandshakeComplete();
                    verify(context.getSecurityParametersConnection());
                }
                protected ProtocolVersion[] getSupportedVersions() { return ProtocolVersion.TLSv13.only(); }
                protected int[] getSupportedCipherSuites() { return new int[]{SUITE}; }
                public int[] getSupportedGroups() { return new int[]{GROUP}; }
                public TlsPSKExternal getExternalPSK(Vector identities) throws IOException {
                    if (identities.size() != 1 ||
                            !Arrays.equals(((PskIdentity)identities.firstElement()).getIdentity(), ID))
                        throw new TlsFatalAlert(AlertDescription.unknown_psk_identity);
                    return psk;
                }
                public TlsCredentials getCredentials() throws IOException {
                    throw new TlsFatalAlert(AlertDescription.handshake_failure);
                }
            });
        } else {
            Client client = new Client();
            tls = client;
            client.connect(new DefaultTlsClient(provider) {
                @Override public void notifyHandshakeComplete() throws IOException {
                    super.notifyHandshakeComplete();
                    verify(context.getSecurityParametersConnection());
                }
                protected ProtocolVersion[] getSupportedVersions() { return ProtocolVersion.TLSv13.only(); }
                protected int[] getSupportedCipherSuites() { return new int[]{SUITE}; }
                protected Vector getSupportedGroups(Vector roles) { return one(GROUP); }
                public Vector getEarlyKeyShareGroups() { return one(GROUP); }
                public short[] getPskKeyExchangeModes() { return new short[]{PskKeyExchangeMode.psk_dhe_ke}; }
                public Vector getExternalPSKs() { return one(psk); }
                public void notifySelectedPSK(TlsPSK selected) throws IOException {
                    if (selected == null) throw new TlsFatalAlert(AlertDescription.handshake_failure);
                }
                public TlsAuthentication getAuthentication() throws IOException {
                    throw new TlsFatalAlert(AlertDescription.handshake_failure);
                }
            });
        }
    }

    private static void verify(SecurityParameters session) throws IOException {
        if (session == null || session.getNegotiatedGroup() != GROUP ||
                session.getCipherSuite() != SUITE || !ProtocolVersion.TLSv13.equals(session.getNegotiatedVersion()))
            throw new TlsFatalAlert(AlertDescription.handshake_failure);
    }

    private static <T> Vector<T> one(T value) {
        Vector<T> v = new Vector<>();
        v.add(value);
        return v;
    }

    public boolean ready() { return tls.isConnected() && !tls.isClosed(); }

    public byte[] drain() {
        byte[] data = new byte[tls.getAvailableOutputBytes()];
        tls.readOutput(data, 0, data.length);
        return data;
    }

    public byte[] receive(byte[] wire, int offset, int length) throws IOException {
        if (length <= 0 || length > 98304 || tls.isClosed()) throw new IOException("Invalid TLS frame");
        tls.offerInput(wire, offset, length);
        if (tls.isClosed()) throw new IOException("TLS peer closed");
        byte[] data = new byte[tls.getAvailableInputBytes()];
        if (data.length > 0 && !ready()) throw new IOException("Unauthenticated data");
        tls.readInput(data, 0, data.length);
        return data;
    }

    public byte[] send(byte[] data, int length) throws IOException {
        if (!ready()) throw new IOException("TLS handshake pending");
        if (bytes >= limit) {
            if (tls instanceof Client) ((Client)tls).rotate();
            else ((Server)tls).rotate();
            bytes = 0;
        }
        tls.writeApplicationData(data, 0, length);
        bytes += length;
        return drain();
    }

    public void close() {
        try { tls.close(); } catch (IOException ignored) {}
    }
}
