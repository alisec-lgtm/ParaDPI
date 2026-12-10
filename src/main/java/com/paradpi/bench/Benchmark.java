package com.paradpi.bench;

import com.paradpi.Args;
import com.paradpi.dist.Coordinator;
import com.paradpi.dist.LocalClusterEngine;
import com.paradpi.engine.EngineResult;
import com.paradpi.engine.InspectionEngine;
import com.paradpi.engine.Reports;
import com.paradpi.engine.SequentialEngine;
import com.paradpi.engine.ThreadedEngine;
import com.paradpi.match.Inspector;
import com.paradpi.match.MatcherFactory;
import com.paradpi.model.Alert;
import com.paradpi.model.Packet;
import com.paradpi.pcap.PacketSource;
import com.paradpi.pcap.PcapReader;
import com.paradpi.pcap.ReadStats;
import com.paradpi.rules.RuleLoader;
import com.paradpi.rules.RuleSet;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

/**
 * Measures how inspection speed changes with the number of threads and ranks.
 *
 * <p>Method (so the numbers are fair and repeatable):
 * <ul>
 *   <li>The capture is read into memory ONCE before measuring. Every configuration then
 *       replays the same packets, so disk speed and PCAP parsing do not hide the effect
 *       of parallel inspection. (Parsing time is reported separately.)</li>
 *   <li>Every configuration runs {@code runs + 1} times; the first run is a warm-up
 *       (lets the JIT compiler optimise the code) and is thrown away. We report the
 *       MEDIAN of the remaining runs, which is not disturbed by one slow outlier.</li>
 *   <li>Speedup = median time with 1 thread / median time of the configuration.
 *       Efficiency = speedup / number of inspecting threads.</li>
 *   <li>Every single run's alert list is compared with the sequential baseline.
 *       Any difference is reported as MISMATCH.</li>
 * </ul>
 * "ranks" configurations use {@link LocalClusterEngine} (simulated ranks in one JVM).
 */
public final class Benchmark {

    /** Benchmark settings. */
    public static final class Config {
        public Path pcap;
        public Path rules;
        public List<Integer> threads = List.of(1, 2, 4, 8);
        public List<Integer> ranks = List.of(1, 2, 4);
        public int threadsPerRank = 2;
        public int runs = 5;
        public int batch = Coordinator.DEFAULT_BATCH;
    }

    /** One line of the result table. */
    public static final class Row {
        public final String config;
        public final int inspectingThreads;
        public final double medianMs;
        public final double minMs;
        public final double maxMs;
        public final double packetsPerSecond;
        /** Median time of threads=1 divided by this median (the classic definition). */
        public double speedup;
        /** speedup / inspecting threads. */
        public double efficiency;
        /** Median time of the sequential baseline divided by this median (the real gain). */
        public double speedupVsSequential;
        public final int alerts;
        public final boolean identical;

        Row(String config, int inspectingThreads, double[] timesMs, long packets, int alerts, boolean identical) {
            double[] sorted = timesMs.clone();
            Arrays.sort(sorted);
            this.config = config;
            this.inspectingThreads = inspectingThreads;
            this.medianMs = median(sorted);
            this.minMs = sorted[0];
            this.maxMs = sorted[sorted.length - 1];
            this.packetsPerSecond = packets / (medianMs / 1000.0);
