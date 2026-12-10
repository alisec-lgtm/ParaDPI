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
