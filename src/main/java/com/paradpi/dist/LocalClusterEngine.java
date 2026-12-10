package com.paradpi.dist;

import com.paradpi.engine.EngineResult;
import com.paradpi.engine.InspectionEngine;
import com.paradpi.pcap.PacketSource;
import com.paradpi.rules.RuleSet;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Runs the full distributed algorithm inside one JVM using {@link LocalTransport}:
 * rank 0 (the {@link Coordinator}) runs on the calling thread and every worker rank
 * runs on its own thread with its own thread pool.
 *
 * <p>This is the "simulated ranks" mode. It is used by tests, the benchmark and the
 * GUI, and it is the fallback if MPI cannot be set up.
 */
public final class LocalClusterEngine implements InspectionEngine {

    private final RuleSet rules;
    private final int ranks;
    private final int threadsPerRank;
    private final int batchSize;

    /**
     * @param rules          the rules (text is sent to the worker ranks)
     * @param ranks          world size including rank 0, 1..64
     * @param threadsPerRank threads inside every worker rank, 1..64
     * @param batchSize      packets per batch message, &gt; 0
     */
    public LocalClusterEngine(RuleSet rules, int ranks, int threadsPerRank, int batchSize) {
        if (ranks < 1 || ranks > 64) {
            throw new IllegalArgumentException("ranks must be between 1 and 64, got " + ranks);
        }
        if (threadsPerRank < 1 || threadsPerRank > 64) {
            throw new IllegalArgumentException("threads per rank must be between 1 and 64, got " + threadsPerRank);
        }
        if (batchSize < 1) {
            throw new IllegalArgumentException("batch size must be > 0");
        }
        this.rules = rules;
