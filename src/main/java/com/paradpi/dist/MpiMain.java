package com.paradpi.dist;

import com.paradpi.Args;
import com.paradpi.bench.Benchmark;
import com.paradpi.engine.EngineResult;
import com.paradpi.engine.Reports;
import com.paradpi.engine.SequentialEngine;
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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Entry point for real MPI runs with MPJ Express. Every rank starts this same program
 * (SPMD style: Single Program, Multiple Data); the rank number decides the role.
 *
 * <pre>
 * Windows:  scripts\run-mpi.bat 4          (one inspection with 4 ranks)
 *           scripts\bench-mpi.bat          (benchmark with 1, 2 and 4 ranks)
 * Direct :  java -jar %MPJ_HOME%\lib\starter.jar -np 4 -dev multicore -cp target\paradpi.jar ^
 *               com.paradpi.dist.MpiMain --pcap samples\demo.pcap --rules rules\default.rules --threads 2
 * </pre>
 * Only rank 0 reads the PCAP and rules files; the rules text is sent to the other ranks.
 *
 * <p>Two modes:
 * <ul>
 *   <li>Inspection (default): one run, prints the summary (and writes alerts with --csv).</li>
 *   <li>Benchmark ({@code --runs R}): rank 0 loads all packets into memory, then runs the
 *       distributed inspection R+1 times on the same MPI processes. The first run is a
 *       warm-up and is not counted; the median of the other R is reported. The result is
 *       compared with the sequential engine and one CSV row is appended to --bench-csv.</li>
 * </ul>
 *
 * <p>We do not call System.exit(): in MPJ "multicore" mode all ranks are threads of one
 * JVM, so exiting from one rank would kill the others.
 */
public final class MpiMain {

    static final String BENCH_CSV_HEADER = "ranks,worker_ranks,threads_per_rank,inspecting_threads,runs,"
            + "median_ms,min_ms,max_ms,packets_per_s,sequential_median_ms,speedup_vs_sequential,"
            + "alerts,identical_to_baseline,packets,device";

    private MpiMain() {
    }

    /** Program start (called by the MPJ launcher on every rank). */
    public static void main(String[] args) {
        MpiTransport mpi;
        try {
            mpi = new MpiTransport(args);
        } catch (NoClassDefFoundError e) {
            System.err.println("Error: MPJ Express classes not found. Start this program with "
                    + "the MPJ launcher (see README), not with plain 'java'.");
            return;
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            return;
        }

        try {
            if (mpi.rank() == 0) {
                runCoordinator(mpi);
            } else {
                RankWorker.serve(mpi); // handles one or many jobs until SHUTDOWN / ERROR
