package com.paradpi.dist;

import com.paradpi.engine.EngineResult;
import com.paradpi.engine.ThreadedEngine;
import com.paradpi.match.Inspector;
import com.paradpi.match.MatcherFactory;
import com.paradpi.model.Alert;
import com.paradpi.model.Packet;
import com.paradpi.pcap.PacketSource;
import com.paradpi.pcap.ReadStats;
import com.paradpi.rules.RuleSet;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Rank 0 of a distributed run (level-2 parallelism).
 *
 * <ol>
 *   <li>Send CONFIG (rules text, threads per rank) to every worker rank.</li>
 *   <li>Read the capture. Route each packet to rank {@code flowHash % (size-1) + 1}, so a
 *       flow always goes to the same rank. Collect packets per destination in a batch
 *       and send the batch when it is full (default 1000 packets). Batching means one
 *       message per 1000 packets instead of 1000 tiny messages.</li>
 *   <li>Send the last partial batches and an END message to every worker.</li>
 *   <li>Receive one RESULT from every worker, merge the alerts and sort them.</li>
 * </ol>
 * If the world has only one rank, rank 0 inspects everything itself with a thread pool.
 */
public final class Coordinator {

    /** Default packets per batch message. */
    public static final int DEFAULT_BATCH = 1000;

    private Coordinator() {
    }

    /**
     * Runs the coordinator side.
     *
     * @param transport      connection to the other ranks (this must be rank 0)
     * @param source         where the packets come from
     * @param rules          the rules; their text is sent to the workers
     * @param threadsPerRank worker threads inside each worker rank
     * @param batchSize      packets per batch message (&gt; 0)
     * @return merged result of all ranks
     */
    public static EngineResult run(Transport transport, PacketSource source, RuleSet rules,
                                   int threadsPerRank, int batchSize) throws IOException, InterruptedException {
        return run(transport, source, rules, threadsPerRank, batchSize, null);
    }

    /** Counters track dispatched packets per rank, or completed packets per thread in a one-rank job. */
    public static EngineResult run(Transport transport, PacketSource source, RuleSet rules,
                                   int threadsPerRank, int batchSize, java.util.concurrent.atomic.AtomicLongArray progress)
            throws IOException, InterruptedException {
        if (transport.rank() != 0) {
            throw new IllegalArgumentException("Coordinator must run on rank 0");
        }
        if (batchSize < 1) {
            throw new IllegalArgumentException("batch size must be > 0");
        }
        int size = transport.size();
        String mode = "ranks=" + size + " (" + Math.max(1, size - 1) + " worker rank(s) x "
                + threadsPerRank + " threads) via " + transport.name();

        if (size == 1) {
            // No worker ranks: do the work locally with the thread pool.
            Inspector inspector = new Inspector(MatcherFactory.build(rules.getRules()));
            EngineResult local = new ThreadedEngine(inspector, threadsPerRank,
                    ThreadedEngine.DEFAULT_QUEUE_CAPACITY).monitor(progress).run(source);
            return new EngineResult(mode, local.getAlerts(), local.getReadStats(),
                    local.getPacketsInspected(), local.getPacketsPerWorker(), local.getElapsedNanos());
        }

        long start = System.nanoTime();
        int workers = size - 1;

        // 1. Configuration for every worker.
        byte[] config = Wire.encodeConfig(new Wire.Config(threadsPerRank,
                ThreadedEngine.DEFAULT_QUEUE_CAPACITY, rules.getSourceText()));
        for (int r = 1; r < size; r++) {
            transport.send(r, config);
        }

        // 2. Read and route packets in batches.
        List<List<Packet>> batches = new ArrayList<>(workers);
        for (int i = 0; i < workers; i++) {
            batches.add(new ArrayList<>(batchSize));
        }
        ReadStats stats;
        try {
            stats = source.readAll(packet -> {
                int w = Math.floorMod(packet.getFlow().symmetricHash(), workers);
                List<Packet> batch = batches.get(w);
                batch.add(packet);
                if (batch.size() >= batchSize) {
                    int count = batch.size();
                    sendBatch(transport, w + 1, batch);
                    if (progress != null) progress.addAndGet(w, count);
                }
            });
        } catch (BatchSendException e) {
            throw (IOException) e.getCause();
        }

        // 3. Flush partial batches, then tell every worker we are done.
        for (int w = 0; w < workers; w++) {
            if (!batches.get(w).isEmpty()) {
                int count = batches.get(w).size();
                sendBatch(transport, w + 1, batches.get(w));
                if (progress != null) progress.addAndGet(w, count);
            }
            transport.send(w + 1, Wire.encodeEnd());
        }

        // 4. Gather results.
        List<Alert> alerts = new ArrayList<>();
        long inspected = 0;
        long[] perRank = new long[workers];
        List<String> failures = new ArrayList<>();
        for (int r = 1; r < size; r++) {
            byte[] msg = transport.receive(r);
            if (Wire.typeOf(msg) == Wire.ERROR) {
                failures.add("rank " + r + ": " + Wire.decodeError(msg));
                continue;
            }
            Wire.Result res = Wire.decodeResult(msg, rules);
            alerts.addAll(res.alerts);
            inspected += res.inspected;
            perRank[r - 1] = res.inspected;
        }
        if (!failures.isEmpty()) {
            throw new IOException("Worker rank(s) failed: " + String.join("; ", failures));
        }
        alerts.sort(Alert.ORDER);
        long elapsed = System.nanoTime() - start;
        return new EngineResult(mode, alerts, stats, inspected, perRank, elapsed);
    }

    /** Sends a batch and empties the list so it can be filled again. */
    private static void sendBatch(Transport t, int dest, List<Packet> batch) throws InterruptedException {
        try {
            t.send(dest, Wire.encodeBatch(batch));
        } catch (IOException e) {
            // PacketSink may only throw InterruptedException, so wrap; run() unwraps it.
            throw new BatchSendException(e);
        }
        batch.clear();
    }

    /** Carries an IOException out of the packet callback. */
    static final class BatchSendException extends RuntimeException {
        BatchSendException(IOException cause) {
            super(cause.getMessage(), cause);
        }
    }
}
