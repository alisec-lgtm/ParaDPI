package com.paradpi.dist;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;

/**
 * Transport over plain TCP sockets. A fallback for MPI that also works across several
 * machines (VMs): rank 0 listens on a port and the worker ranks connect to it.
 *
 * <pre>
 *            rank 1 ----\
 *            rank 2 -----+---- rank 0 (coordinator, listening)
 *            rank 3 ----/
 * </pre>
 * This is a STAR topology: workers only talk to rank 0, which is all our algorithm
 * needs. Each message on the wire is: length (4 bytes, big-endian) + the bytes.
 *
 * <p>Handshake: when a worker connects, rank 0 sends it two ints: its rank and the
 * world size. Ranks are given out in the order the workers connect.
 */
public final class SocketTransport implements Transport {

    private final int rank;
    private final int size;
    /** Index = peer rank. For rank 0: one socket per worker. For a worker: only [0]. */
    private final Socket[] sockets;
    private final DataInputStream[] inputs;
    private final DataOutputStream[] outputs;
    private final ServerSocket server; // only rank 0, null otherwise

    private SocketTransport(int rank, int size, ServerSocket server) {
        this.rank = rank;
        this.size = size;
        this.server = server;
        this.sockets = new Socket[size];
        this.inputs = new DataInputStream[size];
        this.outputs = new DataOutputStream[size];
    }

    /**
     * Rank 0: listens on {@code port} and waits until {@code workers} workers have connected.
     *
     * @param port      TCP port to listen on (1-65535)
     * @param workers   number of worker ranks to wait for (world size = workers + 1)
     * @param timeoutMs how long to wait for all workers before giving up
     */
    public static SocketTransport listen(int port, int workers, int timeoutMs) throws IOException {
        if (workers < 1) {
            throw new IllegalArgumentException("need at least 1 worker");
        }
        ServerSocket server = new ServerSocket();
        server.setReuseAddress(true);
        server.bind(new InetSocketAddress(port));
        server.setSoTimeout(timeoutMs);
        SocketTransport t = new SocketTransport(0, workers + 1, server);
        try {
            for (int r = 1; r <= workers; r++) {
                System.out.println("Waiting for worker " + r + " of " + workers + " on port " + port + " ...");
                Socket s;
                try {
                    s = server.accept();
                } catch (SocketTimeoutException e) {
                    throw new IOException("Timed out waiting for worker " + r + " of " + workers
                            + ". Are the workers started and is port " + port + " open in the firewall?");
                }
                t.attach(r, s);
                t.outputs[r].writeInt(r);           // your rank
                t.outputs[r].writeInt(workers + 1); // world size
                t.outputs[r].flush();
                System.out.println("Worker " + r + " connected from " + s.getRemoteSocketAddress());
            }
        } catch (IOException e) {
            t.close();
            throw e;
        }
        return t;
    }

    /**
     * A worker rank: connects to rank 0 and learns its rank number.
     *
     * @param host      address of the machine running rank 0
     * @param port      its port
     * @param timeoutMs connect timeout
     */
    public static SocketTransport connect(String host, int port, int timeoutMs) throws IOException {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress(host, port), timeoutMs);
            DataInputStream in = new DataInputStream(new BufferedInputStream(s.getInputStream()));
            int rank = in.readInt();
            int size = in.readInt();
            if (rank < 1 || size < 2 || rank >= size) {
                throw new IOException("bad handshake from coordinator (rank " + rank + ", size " + size + ")");
            }
            SocketTransport t = new SocketTransport(rank, size, null);
            t.sockets[0] = s;
            t.inputs[0] = in;
            t.outputs[0] = new DataOutputStream(new BufferedOutputStream(s.getOutputStream(), 1 << 16));
            return t;
        } catch (IOException e) {
            s.close();
            throw new IOException("Could not connect to coordinator " + host + ":" + port + " (" + e.getMessage() + ")", e);
        }
    }

    private void attach(int peer, Socket s) throws IOException {
        s.setTcpNoDelay(true);
        sockets[peer] = s;
        inputs[peer] = new DataInputStream(new BufferedInputStream(s.getInputStream(), 1 << 16));
        outputs[peer] = new DataOutputStream(new BufferedOutputStream(s.getOutputStream(), 1 << 16));
    }

    @Override
    public int rank() {
        return rank;
    }

    @Override
    public int size() {
        return size;
    }

    @Override
    public void send(int dest, byte[] message) throws IOException {
        DataOutputStream out = peer(outputs, dest);
        out.writeInt(message.length);
        out.write(message);
        out.flush();
    }

    @Override
    public byte[] receive(int source) throws IOException {
        DataInputStream in = peer(inputs, source);
        int length = in.readInt();
        if (length < 0 || length > Wire.MAX_MESSAGE_BYTES) {
            throw new IOException("corrupted message length " + length + " from rank " + source);
        }
        byte[] data = new byte[length];
        in.readFully(data);
        return data;
    }

    private <T> T peer(T[] array, int r) {
        if (r < 0 || r >= size || array[r] == null) {
            throw new IllegalArgumentException("rank " + rank + " has no connection to rank " + r
                    + " (socket transport is a star: workers only talk to rank 0)");
        }
        return array[r];
    }

    @Override
    public String name() {
        return "socket";
    }

    @Override
    public void close() throws IOException {
        for (Socket s : sockets) {
            if (s != null) {
                try {
                    s.close();
                } catch (IOException ignored) {
                    // closing anyway; nothing useful to do
                }
            }
        }
        if (server != null) {
            server.close();
        }
    }
}
