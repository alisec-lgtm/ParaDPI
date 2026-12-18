package com.paradpi.gui;

import com.paradpi.bench.Benchmark;
import com.paradpi.bench.SyntheticPcapGenerator;
import com.paradpi.dist.Coordinator;
import com.paradpi.dist.LocalClusterEngine;
import com.paradpi.engine.EngineResult;
import com.paradpi.engine.InspectionEngine;
import com.paradpi.engine.Reports;
import com.paradpi.engine.SequentialEngine;
import com.paradpi.engine.ThreadedEngine;
import com.paradpi.match.Inspector;
import com.paradpi.match.MatcherFactory;
import com.paradpi.pcap.PacketSource;
import com.paradpi.pcap.PcapReader;
import com.paradpi.pcap.ReadStats;
import com.paradpi.rules.RuleLoader;
import com.paradpi.rules.RuleSet;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.UIManager;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;

/**
 * The Swing window. Choose a capture and a rules file, choose the mode and the number
 * of threads, and press "Run Inspection".
 *
 * <p>All long work (inspection, benchmark, generating a capture) runs in a
 * {@link SwingWorker} background thread. Swing components may only be touched on the
 * "event dispatch thread", so the worker's {@code done()} method (which Swing runs on
 * that thread) updates the window. This is why the window never freezes.
 */
public final class MainWindow extends JFrame {

    private static final String MODE_SEQ = "Sequential (baseline)";
    private static final String MODE_THREADS = "Multithreaded";
    private static final String MODE_RANKS = "Distributed (simulated ranks)";

    private final JTextField pcapField = new JTextField(40);
    private final JTextField rulesField = new JTextField(40);
    private final JComboBox<String> modeBox = new JComboBox<>(new String[]{MODE_THREADS, MODE_SEQ, MODE_RANKS});
    private final JSpinner threadsSpinner;
    private final JSpinner ranksSpinner = new JSpinner(new SpinnerNumberModel(4, 1, 64, 1));
    private final JButton runButton = new JButton("Run Inspection");
    private final JButton benchButton = new JButton("Run Benchmark");
    private final JButton generateButton = new JButton("Generate sample PCAP...");
    private final JButton saveButton = new JButton("Save alerts CSV...");
    private final JLabel statusLabel = new JLabel("Ready.");
    private final JProgressBar progress = new JProgressBar();
    private final JTextArea summaryArea = new JTextArea(12, 60);
    private final AlertTableModel alertModel = new AlertTableModel();
    private final DefaultTableModel benchModel = new DefaultTableModel(
            new String[]{"Config", "Threads", "Median ms", "Packets/s", "Speedup", "Efficiency", "vs Seq", "Alerts", "Correct"}, 0) {
        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final JTabbedPane tabs = new JTabbedPane();
    private final BarChart benchChart = new BarChart();
    private MpiPanel mpiPanel;

    private MainWindow() {
        super("ParaDPI - Parallel Deep Packet Inspection");
        int cores = Math.min(ThreadedEngine.MAX_THREADS, Runtime.getRuntime().availableProcessors());
        threadsSpinner = new JSpinner(new SpinnerNumberModel(Math.max(1, cores), 1, ThreadedEngine.MAX_THREADS, 1));

        Path defaultRules = Path.of("rules", "default.rules");
        if (Files.exists(defaultRules)) {
            rulesField.setText(defaultRules.toAbsolutePath().toString());
        }
        Path sample = Path.of("samples", "demo.pcap");
        if (Files.exists(sample)) {
            pcapField.setText(sample.toAbsolutePath().toString());
        }

        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLayout(new BorderLayout(8, 8));
        add(buildInputPanel(), BorderLayout.NORTH);
        add(buildResultPanel(), BorderLayout.CENTER);
        add(buildStatusBar(), BorderLayout.SOUTH);

        runButton.addActionListener(e -> startInspection());
        benchButton.addActionListener(e -> startBenchmark());
        generateButton.addActionListener(e -> startGenerate());
        saveButton.addActionListener(e -> saveAlerts());
        modeBox.addActionListener(e -> updateModeFields());
        updateModeFields();

        addWindowListener(new java.awt.event.WindowAdapter() {
            @Override
            public void windowClosing(java.awt.event.WindowEvent e) {
                mpiPanel.stop(); // do not leave MPI processes running after the window closes
            }
        });

        setMinimumSize(new Dimension(1000, 650));
        pack();
        setLocationRelativeTo(null);
    }

    /** Opens the window on the Swing event thread. */
    public static void open() {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ignored) {
                // the default look and feel is fine too
            }
            new MainWindow().setVisible(true);
        });
    }

    // ------------------------------------------------------------------ layout

    private JPanel buildInputPanel() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setBorder(BorderFactory.createTitledBorder("Input"));
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(3, 5, 3, 5);
        c.anchor = GridBagConstraints.WEST;

        addRow(p, c, 0, "PCAP file:", pcapField, browseButton(pcapField, "PCAP capture (*.pcap)", "pcap"));
        addRow(p, c, 1, "Rules file:", rulesField, browseButton(rulesField, "Rule files (*.rules, *.txt)", "rules", "txt"));

        JPanel options = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        options.add(new JLabel("Mode:"));
        options.add(modeBox);
        options.add(new JLabel("  Threads (per rank):"));
        options.add(threadsSpinner);
        options.add(new JLabel("  Ranks:"));
        options.add(ranksSpinner);
        c.gridx = 0; c.gridy = 2; c.gridwidth = 3; c.fill = GridBagConstraints.HORIZONTAL;
        p.add(options, c);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        runButton.setFont(runButton.getFont().deriveFont(Font.BOLD));
        buttons.add(runButton);
        buttons.add(benchButton);
        buttons.add(generateButton);
        buttons.add(saveButton);
        c.gridy = 3;
        p.add(buttons, c);
        return p;
    }

    private static void addRow(JPanel p, GridBagConstraints c, int row, String label, JTextField field, JButton browse) {
        c.gridwidth = 1;
        c.gridy = row;
        c.gridx = 0; c.fill = GridBagConstraints.NONE; c.weightx = 0;
        p.add(new JLabel(label), c);
        c.gridx = 1; c.fill = GridBagConstraints.HORIZONTAL; c.weightx = 1;
        p.add(field, c);
        c.gridx = 2; c.fill = GridBagConstraints.NONE; c.weightx = 0;
        p.add(browse, c);
    }

    private JButton browseButton(JTextField target, String description, String... extensions) {
        JButton b = new JButton("Browse...");
        b.addActionListener(e -> {
            JFileChooser fc = new JFileChooser(new File(".").getAbsoluteFile());
            fc.setFileFilter(new FileNameExtensionFilter(description, extensions));
            if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                target.setText(fc.getSelectedFile().getAbsolutePath());
            }
        });
        return b;
    }

    private JSplitPane buildResultPanel() {
        summaryArea.setEditable(false);
        summaryArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        JTable alertTable = new JTable(alertModel);
        alertTable.setAutoCreateRowSorter(true); // click a header to sort
        alertTable.getColumnModel().getColumn(0).setPreferredWidth(70);
        alertTable.getColumnModel().getColumn(1).setPreferredWidth(170);
        alertTable.getColumnModel().getColumn(2).setPreferredWidth(260);
        alertTable.getColumnModel().getColumn(3).setPreferredWidth(60);
        alertTable.getColumnModel().getColumn(4).setPreferredWidth(70);
        alertTable.getColumnModel().getColumn(5).setPreferredWidth(260);

        JTable benchTable = new JTable(benchModel);
        benchTable.setAutoCreateRowSorter(true);

        tabs.addTab("Alerts", new JScrollPane(alertTable));
        JSplitPane benchSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(benchTable), benchChart);
        benchSplit.setResizeWeight(0.6);
        tabs.addTab("Benchmark", benchSplit);
        mpiPanel = new MpiPanel(this::validatedInputs, this::setButtonsForMpi, statusLabel::setText);
        tabs.addTab("MPI (MPJ Express)", mpiPanel);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(summaryArea), tabs);
        split.setResizeWeight(0.35);
        return split;
    }

    private JPanel buildStatusBar() {
        JPanel p = new JPanel(new BorderLayout(8, 0));
        p.setBorder(BorderFactory.createEmptyBorder(2, 8, 4, 8));
        progress.setPreferredSize(new Dimension(160, 16));
        p.add(statusLabel, BorderLayout.CENTER);
        p.add(progress, BorderLayout.EAST);
        return p;
    }

    private void updateModeFields() {
        boolean ranks = MODE_RANKS.equals(modeBox.getSelectedItem());
        boolean seq = MODE_SEQ.equals(modeBox.getSelectedItem());
        ranksSpinner.setEnabled(ranks);
        threadsSpinner.setEnabled(!seq);
    }

    private void setBusy(boolean busy, String status) {
        runButton.setEnabled(!busy);
        benchButton.setEnabled(!busy);
        generateButton.setEnabled(!busy);
        saveButton.setEnabled(!busy);
        progress.setIndeterminate(busy);
        statusLabel.setText(status);
        mpiPanel.setOtherWorkRunning(busy); // no MPI run while we measure here (and the reverse)
    }

    /** Called by the MPI tab while an MPI process runs. */
    private void setButtonsForMpi(boolean busy) {
        runButton.setEnabled(!busy);
        benchButton.setEnabled(!busy);
        generateButton.setEnabled(!busy);
        progress.setIndeterminate(busy);
    }

    // ------------------------------------------------------------------ validation

    /** Checks both files before starting; shows a dialog and returns null if invalid. */
    private Path[] validatedInputs() {
        String pcapText = pcapField.getText().trim();
        String rulesText = rulesField.getText().trim();
        if (pcapText.isEmpty()) {
            showError("Please choose a PCAP file (or press \"Generate sample PCAP...\").");
            return null;
        }
        if (rulesText.isEmpty()) {
            showError("Please choose a rules file.");
            return null;
        }
        Path pcap = Path.of(pcapText);
        Path rules = Path.of(rulesText);
        try {
            PcapReader.checkFile(pcap); // existence, size, magic number, link type
        } catch (IOException e) {
            showError(e.getMessage());
            return null;
        }
        if (!Files.isRegularFile(rules) || !Files.isReadable(rules)) {
            showError("Rules file not found or not readable:\n" + rules);
            return null;
        }
        return new Path[]{pcap, rules};
    }

    private void showError(String message) {
        JOptionPane.showMessageDialog(this, message, "ParaDPI", JOptionPane.ERROR_MESSAGE);
    }

    /** Unwraps the real error message from a SwingWorker failure. */
    private static String messageOf(Exception e) {
        Throwable t = (e instanceof ExecutionException && e.getCause() != null) ? e.getCause() : e;
        return t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
    }

    // ------------------------------------------------------------------ inspection

    private void startInspection() {
        Path[] in = validatedInputs();
        if (in == null) {
            return;
        }
        String mode = (String) modeBox.getSelectedItem();
        int threads = (Integer) threadsSpinner.getValue();
        int ranks = (Integer) ranksSpinner.getValue();
        setBusy(true, "Inspecting " + in[0].getFileName() + " ...");

        new SwingWorker<String, Void>() {
            private EngineResult result;

            @Override
            protected String doInBackground() throws Exception {
                // Runs on a background thread: no Swing calls here.
                RuleSet rules = RuleLoader.loadFile(in[1]);
                if (rules.loadedCount() == 0) {
                    throw new IOException("No valid rules in " + in[1] + "\n" + String.join("\n", rules.getErrors()));
                }
                Inspector inspector = new Inspector(MatcherFactory.build(rules.getRules()));
                InspectionEngine engine;
                if (MODE_SEQ.equals(mode)) {
                    engine = new SequentialEngine(inspector);
                } else if (MODE_RANKS.equals(mode)) {
                    engine = new LocalClusterEngine(rules, ranks, threads, Coordinator.DEFAULT_BATCH);
                } else {
                    engine = new ThreadedEngine(inspector, threads, ThreadedEngine.DEFAULT_QUEUE_CAPACITY);
                }
                result = engine.run(PacketSource.ofFile(in[0]));
                return summaryText(rules, result);
            }

            @Override
            protected void done() {
                // Runs on the Swing event thread: safe to update the window.
                try {
                    summaryArea.setText(get());
                    summaryArea.setCaretPosition(0);
                    alertModel.setAlerts(result.getAlerts());
                    tabs.setSelectedIndex(0);
                    ReadStats s = result.getReadStats();
                    setBusy(false, String.format(Locale.ROOT, "Done: %d packets, %d alerts, %.0f ms, %,.0f packets/s",
                            s.parsed.get(), result.getAlerts().size(), result.elapsedMillis(), result.packetsPerSecond()));
                } catch (Exception e) {
                    setBusy(false, "Failed.");
                    showError("Inspection failed:\n" + messageOf(e));
                }
            }
        }.execute();
    }

    private static String summaryText(RuleSet rules, EngineResult result) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintStream ps = new PrintStream(bytes, true, StandardCharsets.UTF_8);
        Reports.printSummary(ps, rules, result, 0);
        if (!rules.getErrors().isEmpty()) {
            ps.println("Rejected rule lines:");
            for (String err : rules.getErrors()) {
                ps.println("  " + err);
            }
        }
        return bytes.toString(StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ benchmark

    private void startBenchmark() {
        Path[] in = validatedInputs();
        if (in == null) {
            return;
        }
        int cores = Runtime.getRuntime().availableProcessors();
        Benchmark.Config cfg = new Benchmark.Config();
        cfg.pcap = in[0];
        cfg.rules = in[1];
        cfg.threads = cores >= 8 ? List.of(1, 2, 4, 8) : (cores >= 4 ? List.of(1, 2, 4) : List.of(1, 2));
        cfg.ranks = List.of(1, 2, 4);
        cfg.threadsPerRank = 2;
        cfg.runs = 3; // fewer runs than the CLI so the GUI answers quickly
        setBusy(true, "Benchmark running (this can take a minute) ...");
        benchModel.setRowCount(0);
        benchChart.setRows(List.of());

        new SwingWorker<Benchmark.Report, String>() {
            @Override
            protected Benchmark.Report doInBackground() throws Exception {
                return Benchmark.run(cfg, this::publish);
            }

            @Override
            protected void process(List<String> lines) {
                statusLabel.setText(lines.get(lines.size() - 1));
            }

            @Override
            protected void done() {
                try {
                    Benchmark.Report rep = get();
                    List<BarChart.Bar> bars = new java.util.ArrayList<>();
                    for (Benchmark.Row r : rep.rows) {
                        bars.add(new BarChart.Bar(r.config, r.medianMs, r.speedupVsSequential, r.identical));
                        benchModel.addRow(new Object[]{r.config, r.inspectingThreads,
                                String.format(Locale.ROOT, "%.1f", r.medianMs),
                                String.format(Locale.ROOT, "%,.0f", r.packetsPerSecond),
                                String.format(Locale.ROOT, "%.2fx", r.speedup),
                                String.format(Locale.ROOT, "%.2f", r.efficiency),
                                String.format(Locale.ROOT, "%.2fx", r.speedupVsSequential),
                                r.alerts, r.identical ? "IDENTICAL" : "MISMATCH"});
                    }
                    benchChart.setRows(bars);
                    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                    Benchmark.printTable(new PrintStream(bytes, true, StandardCharsets.UTF_8), rep);
                    summaryArea.setText(bytes.toString(StandardCharsets.UTF_8));
                    tabs.setSelectedIndex(1);
                    setBusy(false, "Benchmark finished (" + rep.runs + " measured runs per configuration).");
                } catch (Exception e) {
                    setBusy(false, "Benchmark failed.");
                    showError("Benchmark failed:\n" + messageOf(e));
                }
            }
        }.execute();
    }

    // ------------------------------------------------------------------ generator

    private void startGenerate() {
        String answer = JOptionPane.showInputDialog(this, "Number of packets to generate:", "100000");
        if (answer == null) {
            return; // cancelled
        }
        long packets;
        try {
            packets = Long.parseLong(answer.trim());
            if (packets < 1 || packets > 5_000_000) {
                throw new NumberFormatException();
            }
        } catch (NumberFormatException e) {
            showError("Please enter a whole number between 1 and 5000000.");
            return;
        }
        JFileChooser fc = new JFileChooser(new File(".").getAbsoluteFile());
        fc.setSelectedFile(new File("sample-" + packets + ".pcap"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path out = fc.getSelectedFile().toPath();
        SyntheticPcapGenerator.Config cfg = new SyntheticPcapGenerator.Config();
        cfg.packets = packets;
        cfg.flows = (int) Math.max(1, Math.min(50_000, packets / 20));
        setBusy(true, "Generating " + out.getFileName() + " ...");

        new SwingWorker<SyntheticPcapGenerator.Summary, Void>() {
            @Override
            protected SyntheticPcapGenerator.Summary doInBackground() throws Exception {
                return SyntheticPcapGenerator.generate(out, cfg);
            }

            @Override
            protected void done() {
                try {
                    SyntheticPcapGenerator.Summary s = get();
                    pcapField.setText(out.toAbsolutePath().toString());
                    setBusy(false, "Generated " + out.getFileName() + ": " + s);
                } catch (Exception e) {
                    setBusy(false, "Generation failed.");
                    showError("Could not generate the capture:\n" + messageOf(e));
                }
            }
        }.execute();
    }

    // ------------------------------------------------------------------ save

    private void saveAlerts() {
        if (alertModel.getAlerts().isEmpty()) {
            showError("There are no alerts to save. Run an inspection first.");
            return;
        }
        JFileChooser fc = new JFileChooser(new File(".").getAbsoluteFile());
        fc.setSelectedFile(new File("alerts.csv"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        try {
            Reports.writeAlertsCsv(fc.getSelectedFile().toPath(), alertModel.getAlerts());
            statusLabel.setText("Saved " + alertModel.getAlerts().size() + " alerts to " + fc.getSelectedFile().getName());
        } catch (IOException e) {
            showError("Could not save the file:\n" + e.getMessage());
        }
    }
}
