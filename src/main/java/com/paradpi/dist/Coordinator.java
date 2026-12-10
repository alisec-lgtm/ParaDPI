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
                    ThreadedEngine.DEFAULT_QUEUE_CAPACITY).run(source);
            return new EngineResult(mode, local.getAlerts(), local.getReadStats(),
                    local.getPacketsInspected(), local.getPacketsPerWorker(), local.getElapsedNanos());
        }

        long start = System.nanoTime();
        int workers = size - 1;

        // 1. Configuration for every worker.
        byte[] config = Wire.encodeConfig(new Wire.Config(threadsPerRank,
