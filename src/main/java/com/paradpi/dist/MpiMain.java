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
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            System.err.println("Rank " + mpi.rank() + " interrupted.");
        } catch (Exception e) {
            System.err.println("Rank " + mpi.rank() + " error: " + e.getMessage());
        } finally {
            try {
                mpi.close();
            } catch (Exception e) {
                System.err.println("Rank " + mpi.rank() + ": " + e.getMessage());
            }
        }
    }

    private static void runCoordinator(MpiTransport mpi) throws Exception {
        RuleSet rules;
        Path pcap;
        int threads;
        int batch;
        String csv;
        int show;
        int runs;
        String benchCsv;
        String device;
        try {
            Args a = new Args(mpi.getAppArgs(), Set.of());
            pcap = a.path("pcap");
            Path rulesFile = a.path("rules");
            threads = a.integer("threads", 2, 1, 64);
            batch = a.integer("batch", Coordinator.DEFAULT_BATCH, 1, 1_000_000);
            csv = a.string("csv", null);
            show = a.integer("show", 20, 0, Integer.MAX_VALUE);
            runs = a.integer("runs", 0, 0, 100);
            benchCsv = a.string("bench-csv", null);
            device = a.string("device", "multicore");
            a.rejectUnknown();
            PcapReader.checkFile(pcap);
            rules = RuleLoader.loadFile(rulesFile);
        } catch (Exception e) {
            // The worker ranks are already waiting for us: tell them to stop, otherwise
            // they would wait forever.
            sendToWorkers(mpi, Wire.encodeError(e.getMessage()));
            throw e;
        }

        try {
            for (String err : rules.getErrors()) {
                System.err.println("Rule rejected: " + err);
            }
            if (runs > 0) {
                runBenchmark(mpi, pcap, rules, threads, batch, runs, benchCsv, device);
            } else {
                runOnce(mpi, pcap, rules, threads, batch, csv, show);
            }
        } finally {
            // All jobs are done (or one failed): let the worker ranks finish.
            sendToWorkers(mpi, Wire.encodeShutdown());
        }
    }

    private static void sendToWorkers(MpiTransport mpi, byte[] msg) {
        for (int r = 1; r < mpi.size(); r++) {
            try {
                mpi.send(r, msg);
            } catch (Exception e) {
                System.err.println("Rank 0: could not reach rank " + r + ": " + e.getMessage());
            }
        }
    }

    private static void runOnce(MpiTransport mpi, Path pcap, RuleSet rules, int threads, int batch,
                                String csv, int show) throws Exception {
        System.out.println("MPI world size " + mpi.size() + ", inspecting " + pcap + " ...");
        boolean live = "1".equals(System.getenv("PARADPI_GUI"));
        var counts = live ? new java.util.concurrent.atomic.AtomicLongArray(
                mpi.size()==1 ? threads : mpi.size()-1) : null;
        java.util.Timer timer = null;
        if (live) {
            timer = new java.util.Timer(true);
            timer.schedule(new java.util.TimerTask() {
                public void run() { System.out.println("@load " + counts); }
            }, 0, 120);
        }
        EngineResult result;
        try {
            result = Coordinator.run(mpi, PacketSource.ofFile(pcap), rules, threads, batch, counts);
        } finally {
            if (timer != null) timer.cancel();
        }
        String file=System.getenv("PARADPI_RESULT");
        if (live && file!=null) {
            Files.write(Path.of(file), Wire.encodeResult(new Wire.Result(result.getPacketsInspected(),
                    result.getElapsedNanos(),result.getPacketsPerWorker(),result.getAlerts())),
                    java.nio.file.StandardOpenOption.WRITE);
        }
        if (live) System.out.println("@done "+result.getAlerts().size()+" "+result.elapsedMillis()
                +" "+Arrays.toString(result.getPacketsPerWorker()));
        Reports.printSummary(System.out, rules, result, show);
        if (csv != null) {
            Reports.writeAlertsCsv(Path.of(csv), result.getAlerts());
            System.out.println("Alerts written to " + csv);
        }
    }

    private static void runBenchmark(MpiTransport mpi, Path pcap, RuleSet rules, int threads, int batch,
                                     int runs, String benchCsv, String device) throws Exception {
        int size = mpi.size();
        int workerRanks = Math.max(1, size - 1);
        int inspectingThreads = workerRanks * threads;

        String layout = size == 1
                ? "no worker rank, rank 0 inspects with " + threads + " threads"
                : workerRanks + " worker rank(s) x " + threads + " threads";
        System.out.println("MPI benchmark: world size " + size + ", " + layout + ", "
                + runs + " measured runs (+1 warm-up)");
        List<Packet> packets = new ArrayList<>();
        ReadStats stats = PcapReader.read(pcap, packets::add);
        PacketSource source = PacketSource.ofList(packets, stats);
        System.out.println("Loaded " + packets.size() + " packets into memory.");

        // Sequential baseline (same JVM as rank 0): correctness reference and time.
        SequentialEngine sequential = new SequentialEngine(new Inspector(MatcherFactory.build(rules.getRules())));
        double[] seqTimes = new double[runs];
        List<Alert> reference = null;
        for (int i = 0; i <= runs; i++) {
            System.gc();
            EngineResult r = sequential.run(source);
            reference = r.getAlerts();
            if (i > 0) {
                seqTimes[i - 1] = r.elapsedMillis();
            }
        }
        Arrays.sort(seqTimes);
        double seqMedian = Benchmark.median(seqTimes);

        double[] times = new double[runs];
        boolean identical = true;
        int alerts = 0;
        for (int i = 0; i <= runs; i++) {
            System.gc();
            EngineResult r = Coordinator.run(mpi, source, rules, threads, batch);
            identical &= r.getAlerts().equals(reference);
            alerts = r.getAlerts().size();
            if (i > 0) {
                times[i - 1] = r.elapsedMillis();
                System.out.printf(Locale.ROOT, "  run %d: %.1f ms%n", i, r.elapsedMillis());
            } else {
                System.out.printf(Locale.ROOT, "  warm-up: %.1f ms (not counted)%n", r.elapsedMillis());
            }
        }
        Arrays.sort(times);
        double median = Benchmark.median(times);
        double pps = packets.size() / (median / 1000.0);
        double speedup = seqMedian / median;

        System.out.printf(Locale.ROOT, "Result: ranks=%d  median %.1f ms (min %.1f, max %.1f)  %.0f packets/s%n",
                size, median, times[0], times[runs - 1], pps);
        System.out.printf(Locale.ROOT, "Sequential median %.1f ms  ->  speedup vs sequential %.2fx%n",
                seqMedian, speedup);
        System.out.println("Alerts: " + alerts + "  " + (identical ? "IDENTICAL to sequential baseline"
                : "DIFFERENT from sequential baseline (bug!)"));

        if (benchCsv != null) {
            Path out = Path.of(benchCsv);
            if (out.getParent() != null) {
                Files.createDirectories(out.getParent());
            }
            boolean newFile = !Files.exists(out) || Files.size(out) == 0;
            String row = String.format(Locale.ROOT, "%d,%d,%d,%d,%d,%.1f,%.1f,%.1f,%.0f,%.1f,%.2f,%d,%s,%d,%s%n",
                    size, size - 1, threads, inspectingThreads, runs, median, times[0], times[runs - 1], pps,
                    seqMedian, speedup, alerts, identical, packets.size(), device);
            appendCsv(out, newFile ? BENCH_CSV_HEADER + System.lineSeparator() + row : row);
            System.out.println("Row appended to " + out);
        }
    }

    private static void appendCsv(Path out, String text) throws IOException {
        Files.writeString(out, text, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }
}
