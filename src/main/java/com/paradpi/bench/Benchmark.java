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
            this.alerts = alerts;
            this.identical = identical;
        }
    }

    /** The full benchmark result. */
    public static final class Report {
        public final List<Row> rows = new ArrayList<>();
        public long packets;
        public long payloadBytes;
        public double parseMs;
        public int cores;
        public String javaVersion;
        public int runs;
    }

    private Benchmark() {
    }

    /**
     * Runs the benchmark.
     *
     * @param cfg      settings
     * @param progress receives short status lines (may be null)
     */
    public static Report run(Config cfg, Consumer<String> progress) throws IOException, InterruptedException {
        Consumer<String> log = progress == null ? s -> { } : progress;
        if (cfg.runs < 1) {
            throw new IllegalArgumentException("runs must be at least 1");
        }
        RuleSet rules = RuleLoader.loadFile(cfg.rules);
        if (rules.loadedCount() == 0) {
            throw new IOException("No valid rules in " + cfg.rules);
        }
        Inspector inspector = new Inspector(MatcherFactory.build(rules.getRules()));

        log.accept("Loading " + cfg.pcap.getFileName() + " into memory ...");
        long t0 = System.nanoTime();
        List<Packet> packets = new ArrayList<>();
        ReadStats stats = PcapReader.read(cfg.pcap, packets::add);
        Report report = new Report();
        report.parseMs = (System.nanoTime() - t0) / 1e6;
        report.packets = packets.size();
        report.payloadBytes = stats.payloadBytes.get();
        report.cores = Runtime.getRuntime().availableProcessors();
        report.javaVersion = System.getProperty("java.version");
        report.runs = cfg.runs;
        PacketSource source = PacketSource.ofList(packets, stats);

        // Correctness reference.
        List<Alert> reference = new SequentialEngine(inspector).run(source).getAlerts();

        report.rows.add(measure("sequential", 1, new SequentialEngine(inspector), source, reference, cfg.runs, log));

        List<Integer> threadList = new ArrayList<>(cfg.threads);
        if (!threadList.contains(1)) {
            threadList.add(0, 1); // the 1-thread run is the speedup reference
        }
        for (int t : threadList) {
            report.rows.add(measure("threads=" + t, t,
                    new ThreadedEngine(inspector, t, ThreadedEngine.DEFAULT_QUEUE_CAPACITY),
                    source, reference, cfg.runs, log));
        }
        for (int r : cfg.ranks) {
            int inspecting = (r == 1 ? 1 : r - 1) * cfg.threadsPerRank;
            report.rows.add(measure("ranks=" + r + " x " + cfg.threadsPerRank + "t", inspecting,
                    new LocalClusterEngine(rules, r, cfg.threadsPerRank, cfg.batch),
                    source, reference, cfg.runs, log));
        }

        double oneThreadMs = report.rows.stream().filter(row -> row.config.equals("threads=1"))
                .findFirst().orElseThrow().medianMs;
        double sequentialMs = report.rows.get(0).medianMs; // first row is always "sequential"
        for (Row row : report.rows) {
            row.speedup = oneThreadMs / row.medianMs;
            row.efficiency = row.speedup / row.inspectingThreads;
            row.speedupVsSequential = sequentialMs / row.medianMs;
        }
        return report;
    }

    private static Row measure(String name, int inspectingThreads, InspectionEngine engine, PacketSource source,
                               List<Alert> reference, int runs, Consumer<String> log)
            throws IOException, InterruptedException {
        log.accept("Running " + name + " (" + (runs + 1) + " runs, first is warm-up) ...");
        double[] times = new double[runs];
        boolean identical = true;
        int alerts = 0;
        long packets = 0;
        for (int i = 0; i <= runs; i++) {
            System.gc(); // reduce the chance that garbage collection lands inside a measurement
            EngineResult r = engine.run(source);
            identical &= r.getAlerts().equals(reference);
            alerts = r.getAlerts().size();
            packets = r.getPacketsInspected();
            if (i > 0) {
                times[i - 1] = r.elapsedMillis(); // i == 0 is the warm-up run, not recorded
            }
        }
        return new Row(name, inspectingThreads, times, packets, alerts, identical);
    }

    /** Median of an already sorted array (also used by the MPI benchmark in MpiMain). */
    public static double median(double[] sorted) {
        int n = sorted.length;
        return (n % 2 == 1) ? sorted[n / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0;
    }

    /** Prints the result as a readable table. */
    public static void printTable(PrintStream out, Report rep) {
        out.printf(Locale.ROOT, "Machine: %d logical CPUs (availableProcessors), Java %s. Packets: %,d (%,d payload bytes). "
                + "Reading+parsing the file once took %.0f ms.%n",
                rep.cores, rep.javaVersion, rep.packets, rep.payloadBytes, rep.parseMs);
        out.printf(Locale.ROOT, "Median of %d runs after 1 warm-up run. Times exclude file reading.%n", rep.runs);
        out.printf(Locale.ROOT, "speedup = T(threads=1) / T, effic. = speedup / threads, vs seq = T(sequential) / T%n%n");
        out.printf(Locale.ROOT, "%-18s %8s %10s %10s %10s %13s %8s %6s %7s %8s %s%n",
                "config", "threads", "median ms", "min ms", "max ms", "packets/s", "speedup", "effic.",
                "vs seq", "alerts", "correct");
        for (Row r : rep.rows) {
            out.printf(Locale.ROOT, "%-18s %8d %10.1f %10.1f %10.1f %,13.0f %7.2fx %6.2f %6.2fx %8d %s%n",
                    r.config, r.inspectingThreads, r.medianMs, r.minMs, r.maxMs, r.packetsPerSecond,
                    r.speedup, r.efficiency, r.speedupVsSequential, r.alerts,
                    r.identical ? "IDENTICAL" : "MISMATCH");
        }
    }

    /** Writes the result as CSV. */
    public static void writeCsv(Path file, Report rep) throws IOException {
        if (file.getParent() != null) {
            Files.createDirectories(file.getParent());
        }
        StringBuilder sb = new StringBuilder();
        sb.append("config,inspecting_threads,runs,median_ms,min_ms,max_ms,packets_per_s,speedup_vs_1_thread,"
                + "efficiency,speedup_vs_sequential,alerts,identical_to_baseline,packets,logical_cpus,java\n");
        for (Row r : rep.rows) {
            sb.append(String.format(Locale.ROOT, "%s,%d,%d,%.2f,%.2f,%.2f,%.0f,%.3f,%.3f,%.3f,%d,%s,%d,%d,%s%n",
                    Reports.csv(r.config), r.inspectingThreads, rep.runs, r.medianMs, r.minMs, r.maxMs,
                    r.packetsPerSecond, r.speedup, r.efficiency, r.speedupVsSequential, r.alerts,
                    r.identical, rep.packets,
                    rep.cores, rep.javaVersion));
        }
        Files.writeString(file, sb.toString(), StandardCharsets.UTF_8);
    }

    /** The "bench" command of {@link com.paradpi.Main}. */
    public static int runFromCli(Args a) throws IOException, InterruptedException {
        Config cfg = new Config();
        cfg.pcap = a.path("pcap");
        cfg.rules = a.path("rules");
        cfg.threads = a.intList("threads", "1,2,4,8", 1, ThreadedEngine.MAX_THREADS);
        cfg.ranks = a.intList("ranks", "1,2,4", 1, 64);
        cfg.threadsPerRank = a.integer("rank-threads", 2, 1, ThreadedEngine.MAX_THREADS);
        cfg.runs = a.integer("runs", 5, 1, 100);
        cfg.batch = a.integer("batch", Coordinator.DEFAULT_BATCH, 1, 1_000_000);
        Path csv = Path.of(a.string("csv", "results/benchmark.csv"));
        a.rejectUnknown();
        PcapReader.checkFile(cfg.pcap);

        Report rep = run(cfg, System.out::println);
        System.out.println();
        printTable(System.out, rep);
        writeCsv(csv, rep);
        Path txt = Path.of(csv.toString().replaceAll("\\.csv$", "") + ".txt");
        try (PrintStream ps = new PrintStream(Files.newOutputStream(txt), true, StandardCharsets.UTF_8)) {
            printTable(ps, rep);
        }
        System.out.println();
        System.out.println("Saved " + csv + " and " + txt);
        boolean allOk = rep.rows.stream().allMatch(r -> r.identical);
        System.out.println(allOk ? "Correctness: every configuration produced IDENTICAL alerts."
                : "WARNING: some configurations produced different alerts!");
        return allOk ? 0 : 1;
    }
}
