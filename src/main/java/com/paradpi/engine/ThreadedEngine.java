package com.paradpi.engine;

import com.paradpi.match.Inspector;
import com.paradpi.model.Packet;
import com.paradpi.pcap.PacketSource;
import com.paradpi.pcap.ReadStats;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Level-1 parallelism: a pool of worker threads inside one process.
 *
 * <pre>
 *  reader / dispatcher thread (the caller)
 *       |  hash(flow) % N
 *       +--> [queue 0] --> worker 0 --+
 *       +--> [queue 1] --> worker 1 --+--> AlertCollector --> sorted alerts
 *       +--> [queue N-1] -> worker N-1+
 * </pre>
 *
 * <ul>
 *   <li><b>Producer-consumer</b> with one bounded {@link ArrayBlockingQueue} per worker.
 *       When a queue is full, {@code put} blocks the reader (back-pressure), so memory
 *       use stays bounded even for huge captures.</li>
 *   <li><b>Flow affinity</b>: all packets of one flow (both directions) go to the same
 *       worker, chosen with a symmetric hash of the 5-tuple.</li>
 *   <li><b>Poison pill</b> shutdown: after the last packet one POISON object is put into
 *       every queue; each worker stops when it takes it.</li>
 *   <li>The Aho-Corasick automaton inside the {@link Inspector} is built once before the
 *       workers start and is only read afterwards, so sharing it is thread-safe.</li>
 * </ul>
 *
 * <p>Usage: either {@link #run(PacketSource)}, or step by step
 * {@link #start()}, {@link #submit(Packet)} ..., {@link #finish(ReadStats)}
 * (the distributed worker uses the step-by-step form).
 */
public final class ThreadedEngine implements InspectionEngine {

    /** Maximum number of worker threads we allow. */
    public static final int MAX_THREADS = 64;
    /** Default capacity of each worker queue (packets). */
    public static final int DEFAULT_QUEUE_CAPACITY = 1024;

    private final Inspector inspector;
    private final int threads;
    private final int queueCapacity;
    /** True = pick the worker with the secondary hash (used inside a distributed rank). */
    private final boolean useSecondaryHash;

    // State of one run. A ThreadedEngine object can run several times, one after another.
    private List<BlockingQueue<Packet>> queues;
    private List<Future<Long>> futures;
    private ExecutorService pool;
    private AlertCollector collector;
    private AtomicLong inspected;
    private AtomicReference<RuntimeException> failure;
    private long startNanos;

    /**
     * @param inspector     compiled rules, shared read-only by all workers
     * @param threads       number of worker threads, 1..64
     * @param queueCapacity capacity of each worker queue, at least 1
     */
    public ThreadedEngine(Inspector inspector, int threads, int queueCapacity) {
        this(inspector, threads, queueCapacity, false);
    }

    /**
     * @param useSecondaryHash true when running inside a distributed rank (see
     *                         {@link com.paradpi.model.FlowKey#secondaryHash()})
     */
    public ThreadedEngine(Inspector inspector, int threads, int queueCapacity, boolean useSecondaryHash) {
        if (threads < 1 || threads > MAX_THREADS) {
            throw new IllegalArgumentException("threads must be between 1 and " + MAX_THREADS + ", got " + threads);
        }
        if (queueCapacity < 1) {
            throw new IllegalArgumentException("queue capacity must be at least 1");
        }
        this.inspector = inspector;
        this.threads = threads;
        this.queueCapacity = queueCapacity;
        this.useSecondaryHash = useSecondaryHash;
    }

    /** Runs the whole pipeline: start workers, read and dispatch all packets, finish. */
    private java.util.concurrent.atomic.AtomicLongArray progress;

    /** Optional counters for one interactive inspection. Configure before starting. */
    public ThreadedEngine monitor(java.util.concurrent.atomic.AtomicLongArray counters) {
        this.progress = counters;
        return this;
    }

    @Override
    public EngineResult run(PacketSource source) throws IOException, InterruptedException {
        start();
        ReadStats stats;
        try {
            // The calling thread is the producer: it reads packets and dispatches them.
            stats = source.readAll(this::submit);
        } catch (IOException | InterruptedException | RuntimeException e) {
            abort();
            throw e;
        }
        return finish(stats);
    }

    /** Creates the queues and starts the worker threads. */
    public void start() {
        queues = new ArrayList<>(threads);
        futures = new ArrayList<>(threads);
        collector = new AlertCollector();
        inspected = new AtomicLong();
        failure = new AtomicReference<>();
        pool = Executors.newFixedThreadPool(threads, namedThreads());
        startNanos = System.nanoTime();
        for (int i = 0; i < threads; i++) {
            BlockingQueue<Packet> q = new ArrayBlockingQueue<>(queueCapacity);
            queues.add(q);
            futures.add(pool.submit(new WorkerTask(i, q, inspector, collector, inspected, failure, progress)));
        }
    }

    /**
     * Dispatches one packet to its worker. Blocks if that worker's queue is full.
     * Must be called from one thread only (the reader/dispatcher).
     */
    public void submit(Packet packet) throws InterruptedException {
        int hash = useSecondaryHash ? packet.getFlow().secondaryHash() : packet.getFlow().symmetricHash();
        int worker = Math.floorMod(hash, threads); // floorMod: never negative, unlike %
        queues.get(worker).put(packet);
    }

    /**
     * Sends the poison pills, waits for all workers and builds the result.
     *
     * @param stats read statistics to include in the result
     */
    public EngineResult finish(ReadStats stats) throws InterruptedException {
        try {
            for (BlockingQueue<Packet> q : queues) {
                q.put(Packet.POISON); // "no more work" signal, one per worker
            }
            long[] perWorker = new long[threads];
            for (int i = 0; i < threads; i++) {
                try {
                    perWorker[i] = futures.get(i).get(); // waits for worker i to finish
                } catch (ExecutionException e) {
                    // A worker crashed: report it clearly instead of returning wrong results.
                    throw new IllegalStateException("Worker " + i + " failed: " + e.getCause(), e.getCause());
                }
            }
            if (failure.get() != null) {
                throw failure.get(); // never return results that silently miss packets
            }
            long elapsed = System.nanoTime() - startNanos;
            return new EngineResult(describe(), collector.sortedAlerts(), stats,
                    inspected.get(), perWorker, elapsed);
        } finally {
            pool.shutdownNow(); // threads are already done; this just releases them
        }
    }

    /** Stops all workers immediately (used when reading fails or is interrupted). */
    public void abort() {
        if (pool != null) {
            pool.shutdownNow(); // interrupts workers blocked in queue.take()
        }
    }

    @Override
    public String describe() {
        return "threads=" + threads;
    }

    /** Gives worker threads readable names (visible in debuggers and thread dumps). */
    private static ThreadFactory namedThreads() {
        AtomicInteger n = new AtomicInteger();
        return r -> {
            Thread t = new Thread(r, "paradpi-worker-" + n.getAndIncrement());
            t.setDaemon(true); // never keep the JVM alive by mistake
            return t;
        };
    }
}
