package com.paradpi.gui;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingWorker;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URISyntaxException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * The "MPI (MPJ Express)" tab: starts real MPI runs from the window.
 *
 * <p>MPJ Express must start its own JVM(s) for the ranks, so the GUI cannot run MPI inside
 * itself. Instead it starts the same command the scripts use, as a separate process:
 * <pre>
 * java -jar MPJ_HOME/lib/starter.jar -np N -dev multicore -cp paradpi.jar com.paradpi.dist.MpiMain ...
 * </pre>
 * and shows that process's output line by line while it runs. The benchmark button runs
 * it with 1, 2 and 4 ranks ({@code --runs 5}), then reads {@code results/benchmark-mpi.csv}
 * into the table and the bar chart. Nothing is shown that the MPI program did not print.
 */
final class MpiPanel extends JPanel {

    /** The PCAP and rules files the user chose in the main window (null if invalid). */
    private final Supplier<Path[]> inputs;
    /** Tells the main window to disable / enable its own buttons. */
    private final Consumer<Boolean> busyListener;
    private final Consumer<String> status;

    private final JTextField mpjHomeField = new JTextField(30);
    private final JSpinner ranksSpinner = new JSpinner(new SpinnerNumberModel(4, 1, 16, 1));
    private final JSpinner threadsSpinner = new JSpinner(new SpinnerNumberModel(2, 1, 64, 1));
    private final JSpinner runsSpinner = new JSpinner(new SpinnerNumberModel(5, 1, 50, 1));
    private final JButton runButton = new JButton("Run MPI inspection");
    private final JButton benchButton = new JButton("Run MPI benchmark (1, 2, 4 ranks)");
    private final JButton loadButton = new JButton("Load saved results");
    private final JButton stopButton = new JButton("Stop");
    private final JTextArea output = new JTextArea(10, 60);
    private final DefaultTableModel resultModel = new DefaultTableModel(
            new String[]{"Ranks", "Worker ranks", "Threads", "Median ms", "Min ms", "Max ms",
                    "Packets/s", "Seq. median ms", "vs Seq", "Alerts", "Correct"}, 0) {
        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final BarChart chart = new BarChart();

    private Workload workload;
    private Runnable openMap;
    private Consumer<List<com.paradpi.model.Alert>> onAlerts;
    private Path inspectionRules;
    private java.util.concurrent.atomic.AtomicLongArray live;
    private Consumer<List<String>> comparison;
    private boolean completed;
    private Path currentResults = resultsCsv();

    void connect(Workload workload, Runnable openMap, Consumer<List<com.paradpi.model.Alert>> onAlerts) {
        this.onAlerts=onAlerts;
        this.workload=workload;
        this.openMap=openMap;
    }

    private boolean telemetry(String line) {
        if (live==null || completed || !(line.startsWith("@load ") || line.startsWith("@done "))) return false;
        try {
            String[] parts=line.substring(line.indexOf('[')+1,line.indexOf(']')).split(", ");
            long[] counts=java.util.Arrays.stream(parts).mapToLong(Long::parseLong).toArray();
            if(counts.length!=live.length()) return false;
            for(int i=0;i<counts.length;i++) live.set(i,counts[i]);
            if(line.startsWith("@done ")) {
                String[] data=line.split(" ");
                workload.finish(counts,Long.parseLong(data[1]),Double.parseDouble(data[2]));
                completed=true;
            }
            return true;
        } catch(RuntimeException invalid) {return false;}
    }

    private volatile Process process;
    private volatile boolean stopRequested;

    MpiPanel(Supplier<Path[]> inputs, Consumer<Boolean> busyListener, Consumer<String> status) {
        super(new BorderLayout(6, 6));
        this.inputs = inputs;
        this.busyListener = busyListener;
        this.status = status;
        mpjHomeField.setText(defaultMpjHome().toString());

        JPanel controls = new JPanel(new BorderLayout());
        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        row1.add(new JLabel("MPJ_HOME:"));
        row1.add(mpjHomeField);
        JButton browse = new JButton("Browse...");
        browse.addActionListener(e -> chooseMpjHome());
        row1.add(browse);
        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        row2.add(new JLabel("Ranks:"));
        row2.add(ranksSpinner);
        row2.add(new JLabel("  Threads per rank:"));
        row2.add(threadsSpinner);
        row2.add(new JLabel("  Benchmark runs:"));
        row2.add(runsSpinner);
        JPanel row3 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        runButton.setFont(runButton.getFont().deriveFont(Font.BOLD));
        row3.add(runButton);
        row3.add(benchButton);
        row3.add(loadButton);
        row3.add(stopButton);
        controls.add(row1, BorderLayout.NORTH);
        controls.add(row2, BorderLayout.CENTER);
        controls.add(row3, BorderLayout.SOUTH);
        add(controls, BorderLayout.NORTH);

        output.setEditable(false);
        output.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JTable table = new JTable(resultModel);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        for(int i=0;i<table.getColumnCount();i++) table.getColumnModel().getColumn(i).setPreferredWidth(110);
        JPanel resultPanel = new JPanel(new BorderLayout());
        JScrollPane tableScroll = new JScrollPane(table);
        tableScroll.setPreferredSize(new java.awt.Dimension(400, 110));
        resultPanel.add(tableScroll, BorderLayout.NORTH);
        resultPanel.add(chart, BorderLayout.CENTER);
        JScrollPane outScroll = new JScrollPane(output);
        outScroll.setBorder(BorderFactory.createTitledBorder("MPI program output (live)"));
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, outScroll, resultPanel);
        split.setResizeWeight(0.45);
        add(split, BorderLayout.CENTER);

        runButton.addActionListener(e -> startInspection());
        benchButton.addActionListener(e -> startBenchmark());
        loadButton.addActionListener(e -> {
            JFileChooser fc=new JFileChooser(new java.io.File("results"));
            fc.setSelectedFile(currentResults.toFile());
            if(fc.showOpenDialog(this)==JFileChooser.APPROVE_OPTION) {
                currentResults=fc.getSelectedFile().toPath();
                loadResults(true);
            }
        });
        stopButton.addActionListener(e -> stop());
        stopButton.setEnabled(false);
        loadResults(false); // show earlier results, if any
    }

    /** Called by the main window while it runs its own work. */
    void setOtherWorkRunning(boolean running) {
        threadsSpinner.setEnabled(!running);
        runButton.setEnabled(!running);
        benchButton.setEnabled(!running);
        loadButton.setEnabled(!running);
    }

    // ------------------------------------------------------------------ paths

    private static Path defaultMpjHome() {
        String env = System.getenv("MPJ_HOME");
        if (env != null && !env.isBlank()) {
            return Path.of(env);
        }
        return Path.of("tools", "mpj-v0_44").toAbsolutePath();
    }

    private void chooseMpjHome() {
        JFileChooser fc = new JFileChooser(new File(mpjHomeField.getText()));
        fc.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            mpjHomeField.setText(fc.getSelectedFile().getAbsolutePath());
        }
    }

    /** The jar this program runs from; when started from an IDE, target/paradpi.jar. */
    private static Path applicationJar() {
        try {
            Path p = Path.of(MpiPanel.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            if (Files.isRegularFile(p) && p.toString().endsWith(".jar")) {
                return p;
            }
        } catch (URISyntaxException | RuntimeException ignored) {
            // fall back below
        }
        return Path.of("target", "paradpi.jar").toAbsolutePath();
    }

    private static String javaCommand() {
        return Path.of(System.getProperty("java.home"), "bin", "java").toString();
    }

    /** Checks MPJ Express and the jar; shows a dialog and returns null if something is missing. */
    private Path checkedMpjHome() {
        Path home = Path.of(mpjHomeField.getText().trim());
        if (!Files.isRegularFile(home.resolve("lib").resolve("starter.jar"))) {
            JOptionPane.showMessageDialog(this,
                    "MPJ Express not found in:\n" + home + "\n\n"
                            + "Download mpj-v0_44.zip from\nhttps://sourceforge.net/projects/mpjexpress/files/releases/\n"
                            + "and unzip it into the tools folder (or choose its folder with Browse...).",
                    "ParaDPI", JOptionPane.ERROR_MESSAGE);
            return null;
        }
        if (!Files.isRegularFile(applicationJar())) {
            JOptionPane.showMessageDialog(this, "target\\paradpi.jar not found. Build first: mvnw.cmd package",
                    "ParaDPI", JOptionPane.ERROR_MESSAGE);
            return null;
        }
        return home;
    }

    private List<String> mpiCommand(Path mpjHome, int ranks, Path[] in, List<String> extra) {
        List<String> cmd = new ArrayList<>(List.of(
                javaCommand(), "-jar", mpjHome.resolve("lib").resolve("starter.jar").toString(),
                "-np", String.valueOf(ranks), "-dev", "multicore",
                "-cp", applicationJar().toString(), "com.paradpi.dist.MpiMain",
                "--pcap", in[0].toAbsolutePath().toString(),
                "--rules", in[1].toAbsolutePath().toString(),
                "--threads", String.valueOf(threadsSpinner.getValue())));
        cmd.addAll(extra);
        return cmd;
    }

    private static Path resultsCsv() {
        return Path.of("results", "benchmark-mpi.csv").toAbsolutePath();
    }

    // ------------------------------------------------------------------ actions

    private void startInspection() {
        Path[] in = inputs.get();
        Path home = in == null ? null : checkedMpjHome();
        if (home == null) {
            return;
        }
        int ranks = (Integer) ranksSpinner.getValue();
        List<List<String>> jobs = List.of(mpiCommand(home, ranks, in, List.of("--show", "10")));
        inspectionRules=in[1];
        completed=false;
        live=workload.start("MPJ multicore · "+in[0].getFileName(),ranks,(Integer)threadsSpinner.getValue());
        openMap.run();
        runJobs(home, jobs, List.of(ranks + " MPI rank(s)"), false);
    }

    private void startBenchmark() {
        Path[] in = inputs.get();
        Path home = in == null ? null : checkedMpjHome();
        if (home == null) {
            return;
        }
        benchmark(in,home,(Integer) runsSpinner.getValue(),null);
    }

    Path checkHome() {return checkedMpjHome();}

    void benchmark(Path[] in,Path home,int runs,Consumer<List<String>> callback) {
        comparison=callback;
        currentResults=Path.of("results","mpi-"+System.currentTimeMillis()+".csv").toAbsolutePath();
        List<List<String>> jobs = new ArrayList<>();
        List<String> titles = new ArrayList<>();
        for (int ranks : new int[]{1, 2, 4}) {
            jobs.add(mpiCommand(home, ranks, in, List.of(
                    "--runs", String.valueOf(runs), "--bench-csv", currentResults.toString())));
            titles.add(ranks + " MPI rank(s), " + runs + " measured runs + 1 warm-up");
        }
        resultModel.setRowCount(0);
        chart.setRows(List.of());
        runJobs(home, jobs, titles, true);
    }

    /** Stops a running MPI process (also used when the window closes). */
    void stop() {
        stopRequested = true;
        Process p = process;
        if (p != null) {
            p.descendants().forEach(ProcessHandle::destroyForcibly);
            p.destroyForcibly();
        }
    }

    private void setBusy(boolean busy) {
        runButton.setEnabled(!busy);
        benchButton.setEnabled(!busy);
        loadButton.setEnabled(!busy);
        ranksSpinner.setEnabled(!busy);
        threadsSpinner.setEnabled(!busy);
        runsSpinner.setEnabled(!busy);
        stopButton.setEnabled(busy);
        busyListener.accept(busy);
    }

    /** Runs the MPI commands one after another in a background thread, streaming their output. */
    private void runJobs(Path mpjHome, List<List<String>> jobs, List<String> titles, boolean benchmark) {
        output.setText("");
        stopRequested = false;
        setBusy(true);
        status.accept(benchmark ? "MPI benchmark running (this takes a few minutes) ..." : "MPI run started ...");

        new SwingWorker<Integer, String>() {
            private List<com.paradpi.model.Alert> received;

            @Override
            protected Integer doInBackground() throws Exception {
                for (int i = 0; i < jobs.size() && !stopRequested; i++) {
                    publish("===== " + titles.get(i) + " =====");
                    publish("> " + String.join(" ", jobs.get(i)));
                    ProcessBuilder pb = new ProcessBuilder(jobs.get(i));
                    pb.environment().put("MPJ_HOME", mpjHome.toString());
                    Path resultFile=benchmark?null:Files.createTempFile("paradpi-",".bin");
                    try {
                        if (!benchmark) {
                            pb.environment().put("PARADPI_GUI","1");
                            pb.environment().put("PARADPI_RESULT",resultFile.toString());
                        }
                        pb.redirectErrorStream(true); // errors appear in the same output box
                        process = pb.start();
                        if (stopRequested) stop();
                        try (BufferedReader r = new BufferedReader(
                                new InputStreamReader(process.getInputStream(), Charset.defaultCharset()))) {
                            String line;
                            while ((line = r.readLine()) != null) {
                                publish(line);
                            }
                        }
                        int code = process.waitFor();
                        process = null;
                        if (code != 0 && !stopRequested) {
                            throw new IOException("MPI exited with code "+code);
                        }
                        if (!benchmark && !stopRequested) {
                            var rules=com.paradpi.rules.RuleLoader.loadFile(inspectionRules);
                            received=com.paradpi.dist.Wire.decodeResult(Files.readAllBytes(resultFile),rules).alerts;
                        }
                    } finally {
                        if (resultFile!=null) Files.deleteIfExists(resultFile);
                    }
                    publish("");
                }
                return stopRequested ? -1 : 0;
            }

            @Override
            protected void process(List<String> lines) {
                for (String line : lines) {
                    if (telemetry(line)) continue;
                    output.append(line + "\n");
                }
                output.setCaretPosition(output.getDocument().getLength());
            }

            @Override
            protected void done() {
                if (!benchmark && (!completed || stopRequested)) workload.abort();
                live=null;
                setBusy(false);
                try {
                    if (get() < 0) {
                        status.accept("MPI run stopped.");
                        return;
                    }
                    if (benchmark) {
                        List<String> rows=Files.readAllLines(currentResults);
                        if (rows.size()!=4) throw new IOException("Incomplete MPI results. See MPI output.");
                        loadResults(true);
                        if (comparison!=null) comparison.accept(rows);
                        status.accept("MPI benchmark complete · "+currentResults.getFileName());
                    } else {
                        if (!completed) throw new IOException("No final packet counts received. See MPI output.");
                        onAlerts.accept(received);
                        status.accept("MPI inspection complete. See Alerts for matches and MPI cluster for the log.");
                    }
                } catch (Exception e) {
                    if (!benchmark) workload.abort();
                    status.accept("MPI run failed.");
                    Throwable t = e.getCause() != null ? e.getCause() : e;
                    JOptionPane.showMessageDialog(MpiPanel.this, "Could not run MPJ Express:\n" + t.getMessage(),
                            "ParaDPI", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    // ------------------------------------------------------------------ results

    /** Read the selected MPJ benchmark file into the table and chart. */
    private void loadResults(boolean complainIfMissing) {
        Path csv = currentResults;
        resultModel.setRowCount(0);
        List<BarChart.Bar> bars = new ArrayList<>();
        if (!Files.isRegularFile(csv)) {
            chart.setRows(bars);
            if (complainIfMissing) {
                JOptionPane.showMessageDialog(this, "No MPI benchmark results yet:\n" + csv
                        + "\n\nPress \"Run MPI benchmark\" first.", "ParaDPI", JOptionPane.INFORMATION_MESSAGE);
            }
            return;
        }
        try {
            for (String line : Files.readAllLines(csv)) {
                String[] f = line.split(",");
                if (f.length < 15 || f[0].equals("ranks")) {
                    continue; // header or broken line
                }
                boolean identical = Boolean.parseBoolean(f[12]);
                resultModel.addRow(new Object[]{f[0], f[1], f[2], f[5], f[6], f[7],
                        String.format(Locale.ROOT, "%,.0f", Double.parseDouble(f[8])),
                        f[9], f[10] + "x", f[11], identical ? "IDENTICAL" : "MISMATCH"});
                bars.add(new BarChart.Bar("ranks=" + f[0], Double.parseDouble(f[5]),
                        Double.parseDouble(f[10]), identical));
            }
        } catch (IOException | RuntimeException e) {
            JOptionPane.showMessageDialog(this, "Could not read " + csv + ":\n" + e.getMessage(),
                    "ParaDPI", JOptionPane.ERROR_MESSAGE);
        }
        chart.setRows(bars);
    }
}
