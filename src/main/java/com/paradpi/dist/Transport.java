package com.paradpi.dist;

import java.io.IOException;

/**
 * The only thing the distributed code needs from the network: send a block of bytes to
 * a rank, and receive the next block of bytes from a rank.
 *
 * <p>Ranks are numbered 0..size-1 like in MPI. Rank 0 is the coordinator.
 * Messages between the same two ranks arrive in the order they were sent.
 *
 * <p>Implementations:
 * <ul>
 *   <li>{@link MpiTransport} – MPI via MPJ Express (all MPI calls are in that class);</li>
 *   <li>{@link SocketTransport} – plain TCP sockets, works across machines without MPI;</li>
 *   <li>{@link LocalTransport} – ranks are threads in one JVM, for tests and as a fallback.</li>
 * </ul>
 * Because {@link Coordinator} and {@link RankWorker} only see this interface, the same
 * distributed algorithm runs unchanged on all three.
 */
public interface Transport extends AutoCloseable {

    /** This process's rank, 0..size-1. */
    int rank();

    /** Total number of ranks (the "world size"). */
    int size();

    /**
     * Sends one message to rank {@code dest}. May block until the receiver has room.
     */
    void send(int dest, byte[] message) throws IOException, InterruptedException;

    /**
     * Receives the next message from rank {@code source}. Blocks until it arrives.
     */
    byte[] receive(int source) throws IOException, InterruptedException;

    /** Short name for reports, e.g. "mpi", "socket", "local". */
    String name();

    /** Releases the connection. */
    @Override
    void close() throws IOException;
}
