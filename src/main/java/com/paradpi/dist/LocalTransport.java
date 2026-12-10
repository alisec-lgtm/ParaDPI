package com.paradpi.dist;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;

/**
 * Simulated ranks inside ONE JVM: every rank is a thread, and every (sender, receiver)
 * pair has its own bounded queue acting as the "network cable".
 *
 * <p>Used by the tests, by the benchmark, and as a fallback when MPI is not available.
 * It runs exactly the same {@link Coordinator} / {@link RankWorker} code as MPI does,
 * only the transport is different. Honest note: no real network is involved, so this
 * shows the algorithm and the load distribution, not network costs.
 */
public final class LocalTransport implements Transport {

    /** How many messages can wait in one link before the sender blocks (back-pressure). */
    private static final int LINK_CAPACITY = 16;

    private final int rank;
    private final int size;
    /** links[from][to] */
    private final BlockingQueue<byte[]>[][] links;

    private LocalTransport(int rank, int size, BlockingQueue<byte[]>[][] links) {
        this.rank = rank;
        this.size = size;
        this.links = links;
    }

    /**
     * Creates a "world" of {@code size} connected endpoints. Give endpoint i to the
     * thread that plays rank i.
     */
    @SuppressWarnings("unchecked")
    public static List<Transport> createWorld(int size) {
        if (size < 1) {
            throw new IllegalArgumentException("world size must be at least 1");
        }
        BlockingQueue<byte[]>[][] links = new BlockingQueue[size][size];
        for (int from = 0; from < size; from++) {
            for (int to = 0; to < size; to++) {
                links[from][to] = new ArrayBlockingQueue<>(LINK_CAPACITY);
            }
        }
        List<Transport> world = new ArrayList<>(size);
        for (int r = 0; r < size; r++) {
            world.add(new LocalTransport(r, size, links));
        }
        return world;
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
    public void send(int dest, byte[] message) throws InterruptedException {
        checkRank(dest);
        links[rank][dest].put(message);
    }

    @Override
    public byte[] receive(int source) throws InterruptedException {
        checkRank(source);
        return links[source][rank].take();
    }

    @Override
    public String name() {
        return "local";
    }

    @Override
    public void close() {
        // nothing to release
    }

    private void checkRank(int r) {
        if (r < 0 || r >= size || r == rank) {
            throw new IllegalArgumentException("invalid peer rank " + r + " (my rank " + rank + ", size " + size + ")");
        }
    }
}
