package com.paradpi;

import com.paradpi.bench.Benchmark;
import com.paradpi.bench.SyntheticPcapGenerator;
import com.paradpi.dist.Coordinator;
import com.paradpi.dist.LocalClusterEngine;
import com.paradpi.dist.RankWorker;
import com.paradpi.dist.SocketTransport;
import com.paradpi.gui.MainWindow;
import com.paradpi.engine.EngineResult;
import com.paradpi.engine.InspectionEngine;
import com.paradpi.engine.Reports;
import com.paradpi.engine.SequentialEngine;
import com.paradpi.engine.ThreadedEngine;
import com.paradpi.match.Inspector;
import com.paradpi.match.MatcherFactory;
import com.paradpi.pcap.PacketSource;
import com.paradpi.pcap.PcapReader;
import com.paradpi.rules.RuleLoader;
import com.paradpi.rules.RuleSet;

import java.awt.GraphicsEnvironment;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Set;

/**
 * Command line entry point. Run without arguments to see the usage text.
 *
 * <p>Errors are printed as one clear line (never a raw stack trace). Exit codes:
 * 0 = success, 1 = runtime error (bad file, ...), 2 = bad command line.
 */
public final class Main {

    private static final String USAGE = String.join(System.lineSeparator(),
            "ParaDPI - parallel deep packet inspection",
            "",
            "Usage: java -jar paradpi.jar <command> [options]",
            "",
            "Commands:",
            "  inspect   --pcap FILE --rules FILE [--mode seq|threads|ranks] [--threads N]",
            "            [--ranks N] [--batch N] [--queue N] [--csv alerts.csv] [--show N]",
            "      Inspect a capture. --mode seq is the single-threaded baseline,",
            "      --mode ranks simulates N MPI ranks inside this JVM (each with --threads threads).",
            "      Defaults: --mode threads --threads <cores> --ranks 4 --batch 1000 --queue 1024 --show 20",
            "",
            "  master    --pcap FILE --rules FILE --workers N [--port 5000] [--threads N] [--batch N]",
            "            [--timeout SECONDS] [--csv alerts.csv] [--show N]",
            "      Distributed run over TCP sockets: rank 0, waits for N workers to connect.",
            "",
            "  worker    --host HOST [--port 5000] [--timeout SECONDS]",
            "      Distributed run over TCP sockets: a worker rank that connects to the master.",
            "",
            "  bench     --pcap FILE --rules FILE [--threads 1,2,4,8] [--ranks 1,2,4]",
            "            [--rank-threads N] [--runs 5] [--csv results/benchmark.csv]",
            "      Measure speedup and check that every configuration gives identical alerts.",
            "",
            "  gui       Open the graphical interface (also the default when no command is given",
            "            on a desktop).",
            "",
            "  MPI runs use a separate entry point, see README: com.paradpi.dist.MpiMain",
            "",
            "  generate  --out FILE [--packets N] [--flows N] [--malicious PCT] [--seed N] [--no-noise]",
            "      Write a synthetic test capture. Defaults: 100000 packets, 5000 flows, 5%, seed 42.",
            "",
            "  help      Show this text.");

    private Main() {
    }

    /** Program start. */
    public static void main(String[] args) {
        int code = run(args);
        if (code >= 0) {
            System.exit(code);
        }
    }

    /**
     * Runs one command and returns the exit code (separate from main() so it can be tested).
     */
    static int run(String[] args) {
        if (args.length == 0 && !GraphicsEnvironment.isHeadless()) {
            MainWindow.open(); // double-clicking the jar opens the GUI
            return -1;         // -1 = keep running (the window owns the program now)
        }
        if (args.length == 0 || args[0].equals("help") || args[0].equals("--help") || args[0].equals("-h")) {
            System.out.println(USAGE);
            return 0;
        }
        String command = args[0];
        String[] rest = Arrays.copyOfRange(args, 1, args.length);
        try {
            switch (command) {
                case "inspect":
                    return inspect(rest);
                case "generate":
                    return generate(rest);
                case "master":
                    return master(rest);
                case "worker":
                    return worker(rest);
                case "bench":
                    return Benchmark.runFromCli(new Args(rest, Set.of()));
                case "gui":
                    if (GraphicsEnvironment.isHeadless()) {
                        throw new IOException("No display available for the GUI.");
                    }
                    MainWindow.open();
                    return -1;
                default:
                    throw new IllegalArgumentException("Unknown command '" + command + "'");
            }
        } catch (IllegalArgumentException e) {
            // The error first, then the usage text (required: "CLI prints usage on bad arguments").
            System.err.println("Error: " + e.getMessage());
            System.err.println();
            System.err.println(USAGE);
            return 2;
        } catch (NoSuchFileException e) {
            // Java's message is only the path, so say what it means.
            System.err.println("Error: file or folder not found: " + e.getMessage());
            return 1;
        } catch (AccessDeniedException e) {
            System.err.println("Error: access denied: " + e.getMessage());
            return 1;
        } catch (IOException e) {
            System.err.println("Error: " + e.getMessage());
            return 1;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            System.err.println("Interrupted.");
            return 1;
        } catch (RuntimeException e) {
            // Unexpected bug: still one clear line, plus the type to help debugging.
            System.err.println("Error: " + e.getClass().getSimpleName() + ": " + e.getMessage());
            return 1;
        }
    }

    /** Number of CPU cores, limited to the allowed thread range. */
    static int defaultThreads() {
        return Math.max(1, Math.min(ThreadedEngine.MAX_THREADS, Runtime.getRuntime().availableProcessors()));
    }

    private static int inspect(String[] argv) throws IOException, InterruptedException {
        Args a = new Args(argv, Set.of());
        Path pcap = a.path("pcap");
        Path rulesFile = a.path("rules");
        String mode = a.string("mode", "threads");
        int threads = a.integer("threads", defaultThreads(), 1, ThreadedEngine.MAX_THREADS);
        int ranks = a.integer("ranks", 4, 1, 64);
        int batch = a.integer("batch", Coordinator.DEFAULT_BATCH, 1, 1_000_000);
        int queue = a.integer("queue", ThreadedEngine.DEFAULT_QUEUE_CAPACITY, 1, 1_000_000);
        String csv = a.string("csv", null);
        int show = a.integer("show", 20, 0, Integer.MAX_VALUE);
        a.rejectUnknown();

        PcapReader.checkFile(pcap); // fail early with a clear message
        RuleSet rules = loadRules(rulesFile);
        Inspector inspector = new Inspector(MatcherFactory.build(rules.getRules()));

        InspectionEngine engine;
        switch (mode) {
            case "seq":
                engine = new SequentialEngine(inspector);
                break;
            case "threads":
                engine = new ThreadedEngine(inspector, threads, queue);
                break;
            case "ranks":
                engine = new LocalClusterEngine(rules, ranks, threads, batch);
                break;
            default:
                throw new IllegalArgumentException("--mode must be seq, threads or ranks, got '" + mode + "'");
        }

        System.out.println("Inspecting " + pcap + " with " + engine.describe() + " ...");
        EngineResult result = engine.run(PacketSource.ofFile(pcap));
        report(rules, result, csv, show);
        return 0;
    }

    private static void report(RuleSet rules, EngineResult result, String csv, int show) throws IOException {
        Reports.printSummary(System.out, rules, result, show);
        if (csv != null) {
            Reports.writeAlertsCsv(Path.of(csv), result.getAlerts());
            System.out.println("Alerts written to " + csv);
        }
    }

    /** Rank 0 of a socket-based distributed run. */
    private static int master(String[] argv) throws IOException, InterruptedException {
        Args a = new Args(argv, Set.of());
        Path pcap = a.path("pcap");
        Path rulesFile = a.path("rules");
        int workers = a.integer("workers", 1, 1, 63);
        int port = a.integer("port", 5000, 1, 65535);
        int threads = a.integer("threads", defaultThreads(), 1, ThreadedEngine.MAX_THREADS);
        int batch = a.integer("batch", Coordinator.DEFAULT_BATCH, 1, 1_000_000);
        int timeout = a.integer("timeout", 120, 1, 3600);
        String csv = a.string("csv", null);
        int show = a.integer("show", 20, 0, Integer.MAX_VALUE);
        a.rejectUnknown();

        // Validate everything BEFORE workers connect, so they never wait for a broken master.
        PcapReader.checkFile(pcap);
        RuleSet rules = loadRules(rulesFile);

        try (SocketTransport t = SocketTransport.listen(port, workers, timeout * 1000)) {
            System.out.println("All " + workers + " worker(s) connected. Inspecting " + pcap + " ...");
            EngineResult result = Coordinator.run(t, PacketSource.ofFile(pcap), rules, threads, batch);
            report(rules, result, csv, show);
        }
        return 0;
    }

    /** A worker rank of a socket-based distributed run. */
    private static int worker(String[] argv) throws IOException, InterruptedException {
        Args a = new Args(argv, Set.of());
        String host = a.required("host");
        int port = a.integer("port", 5000, 1, 65535);
        int timeout = a.integer("timeout", 30, 1, 3600);
        a.rejectUnknown();

        try (SocketTransport t = connectWithRetry(host, port, timeout)) {
            System.out.println("Connected to " + host + ":" + port + " as rank " + t.rank() + " of " + t.size());
            RankWorker.run(t);
            System.out.println("Rank " + t.rank() + " finished.");
        }
        return 0;
    }

    /**
     * Keeps trying to connect until the master is listening or the timeout passes, so
     * workers may be started before or after the master.
     */
    private static SocketTransport connectWithRetry(String host, int port, int timeoutSeconds)
            throws IOException, InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutSeconds * 1000L;
        boolean announced = false;
        while (true) {
            try {
                return SocketTransport.connect(host, port, 5_000);
            } catch (IOException e) {
                if (System.currentTimeMillis() >= deadline) {
                    throw new IOException(e.getMessage() + " - gave up after " + timeoutSeconds + " s");
                }
                if (!announced) {
                    System.out.println("Master not reachable yet at " + host + ":" + port + ", retrying ...");
                    announced = true;
                }
                Thread.sleep(500);
            }
        }
    }

    /** Loads rules, prints rejected lines, and refuses to continue with zero rules. */
    static RuleSet loadRules(Path rulesFile) throws IOException {
        RuleSet rules = RuleLoader.loadFile(rulesFile);
        for (String err : rules.getErrors()) {
            System.err.println("Rule rejected: " + err);
        }
        System.out.println("Rules: " + rules.loadedCount() + " loaded, " + rules.rejectedCount() + " rejected");
        if (rules.loadedCount() == 0) {
            throw new IOException("No valid rules in " + rulesFile);
        }
        return rules;
    }

    private static int generate(String[] argv) throws IOException {
        Args a = new Args(argv, Set.of("no-noise"));
        SyntheticPcapGenerator.Config cfg = new SyntheticPcapGenerator.Config();
        Path out = a.path("out");
        cfg.packets = a.longValue("packets", cfg.packets, 1, 50_000_000);
        cfg.flows = a.integer("flows", cfg.flows, 1, 10_000_000);
        cfg.maliciousPercent = a.decimal("malicious", cfg.maliciousPercent, 0, 100);
        cfg.seed = a.longValue("seed", cfg.seed, Long.MIN_VALUE, Long.MAX_VALUE);
        cfg.noise = !a.flag("no-noise");
        a.rejectUnknown();

        System.out.println("Generating " + out + " ...");
        SyntheticPcapGenerator.Summary s = SyntheticPcapGenerator.generate(out, cfg);
        System.out.println("Done: " + s);
        return 0;
    }
}
