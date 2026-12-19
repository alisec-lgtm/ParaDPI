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

import java.awt.*;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import com.paradpi.model.Alert;
import static com.paradpi.gui.Theme.*;
import javax.swing.filechooser.FileNameExtensionFilter;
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
    private final JButton saveButton = new JButton("Export filtered CSV");
    private final JLabel statusLabel = new JLabel("Ready.");
    private final JProgressBar progress = new JProgressBar();
    private final JTextArea summaryArea = new JTextArea(12, 60);
    private final AlertTableModel alertModel = new AlertTableModel();
    private final Workload workload=new Workload();
    private final Comparison comparison=new Comparison();
    private final AlertView alerts=new AlertView(alertModel,saveButton);
    private final JCheckBox includeMpi=new JCheckBox("Include MPI");
    private final CardLayout layout=new CardLayout();
    private final JPanel pages=new JPanel(layout), overview=new JPanel(new BorderLayout(0,12));
    private final JLabel heading=label("Inspection overview",25,TEXT);
    private final JLabel state=label("Ready",14,MINT);
    private final JPanel alertPage=new JPanel(new BorderLayout());
    private final String[] names={"Overview","Alerts","Topology","Benchmarks","MPI cluster","Run details","Packet explorer"};
    private final JButton[] nav=new JButton[names.length];
    private final MpiPanel mpiPanel;
    private final Explorer explorer=new Explorer(pcapField::getText);
    private Path inspectedFile;
    private final JButton stopMpi=new JButton("Stop MPI");
    private final JLabel context=label("Run an inspection for alerts, or open Packet explorer to browse frames.",13,SOFT);

    MainWindow() {
        super("ParaDPI   /   Parallel deep packet inspection");
        final int cores=Runtime.getRuntime().availableProcessors();
        threadsSpinner=new JSpinner(new SpinnerNumberModel(Math.min(cores,ThreadedEngine.MAX_THREADS),1,ThreadedEngine.MAX_THREADS,1));
        Path rules=Path.of("rules","default.rules"), capture=Path.of("samples","demo.pcap");
        if(Files.exists(rules)) rulesField.setText(rules.toString());
        if(Files.exists(capture)) pcapField.setText(capture.toString());
        mpiPanel=new MpiPanel(this::validatedInputs,this::setButtonsForMpi,statusLabel::setText);
        mpiPanel.connect(workload,()->{
            beginCapture(Path.of(pcapField.getText().trim()));
            exportReady=false;
            displayAlerts(List.of());
            showPage(2);
            displayedConfig="MPI";
            context.setVisible(true);
            context.setText(workload.source.getText());
            summaryArea.setText("See MPI cluster for the inspection log.");
        },items->{displayAlerts(items);indexCapture(items);exportReady=true;mobile.setEnabled(true);});
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        side=sidebar(cores);
        canvas.add(side,BorderLayout.WEST);
        setupControls();
        body.add(header,BorderLayout.NORTH);
        charts.add(workload.overview);
        charts.add(comparison.preview);
        JPanel upper=new JPanel(new BorderLayout(0,12));
        upper.add(workload.tiles,BorderLayout.NORTH);
        upper.add(charts);
        JPanel top=new JPanel(new BorderLayout(0,5));
        top.add(context,BorderLayout.NORTH);
        top.add(upper);
        overview.add(top);
        summaryArea.setEditable(false);
        summaryArea.setFont(new Font(Font.MONOSPACED,Font.PLAIN,13));
        summaryArea.setText("Local inspection and benchmark details will appear here.");
        pages.add(overview,names[0]);
        pages.add(alertPage,names[1]);
        pages.add(workload.network,names[2]);
        pages.add(comparison.page,names[3]);
        mpiPanel.setPreferredSize(new Dimension(865,470));
        pages.add(scroll(mpiPanel),names[4]);
        pages.add(scroll(summaryArea),names[5]);
        pages.add(explorer,names[6]);
        alerts.table.setToolTipText("Double-click an alert to inspect the original frame");
        alerts.table.addMouseListener(new java.awt.event.MouseAdapter(){
            public void mouseClicked(java.awt.event.MouseEvent e){
                int row=alerts.table.rowAtPoint(e.getPoint());
                if(e.getClickCount()==2 && row>=0 && inspectedFile!=null){
                    int index=alerts.table.convertRowIndexToModel(row);
                    int frame=(int)alertModel.getAlerts().get(index).getPacketIndex();
                    explorer.prepare(inspectedFile,alertModel.getAlerts());
                    explorer.jump(frame);
                    showPage(6);
                }
            }
        });
        body.add(pages);
        JPanel footer=new JPanel(new BorderLayout(8,0));
        statusLabel.setForeground(SOFT);
        statusLabel.setFont(statusLabel.getFont().deriveFont(13f));
        footer.add(statusLabel);
        progress.setPreferredSize(new Dimension(145,8));
        JPanel track=new JPanel(new GridBagLayout());
        track.add(progress);
        footer.add(track,BorderLayout.EAST);
        body.add(footer,BorderLayout.SOUTH);
        canvas.add(body);
        setMinimumSize(new Dimension(540,580));
        JScrollPane viewport=scroll(canvas);
        viewport.getHorizontalScrollBar().setUnitIncrement(30);
        viewport.getViewport().setBackground(BG);
        setContentPane(viewport);
        viewport.addComponentListener(new java.awt.event.ComponentAdapter(){
            public void componentResized(java.awt.event.ComponentEvent e){adapt(viewport.getWidth());}
        });
        adapt(1300);
        runButton.addActionListener(e->startInspection());
        benchButton.addActionListener(e->startBenchmark());
        stopMpi.addActionListener(e->mpiPanel.stop());
        generateButton.addActionListener(e->startGenerate());
        saveButton.addActionListener(e->saveAlerts());
        modeBox.addActionListener(e->{updateModeFields();describeInputs();});
        threadsSpinner.addChangeListener(e->describeInputs());
        ranksSpinner.addChangeListener(e->describeInputs());
        updateModeFields();
        showPage(0);
        addWindowListener(new java.awt.event.WindowAdapter(){
            public void windowClosing(java.awt.event.WindowEvent e){mpiPanel.stop();}
        });
        Rectangle screen=GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        setSize(Math.min(1390,screen.width),Math.min(905,screen.height));
        setLocationRelativeTo(null);
        if(screen.height<850 || screen.width<1200) setExtendedState(MAXIMIZED_BOTH);
    }

    public static void open() {
        SwingUtilities.invokeLater(()->{
            Theme.install();
            new MainWindow().setVisible(true);
        });
    }

    private JPanel sidebar(int cores) {
        JPanel side=new JPanel(new BorderLayout());
        side.setBackground(Theme.NAV);
        side.setBorder(new EmptyBorder(18,10,18,10));
        JPanel list=new JPanel(new GridLayout(0,1,0,8));
        list.setOpaque(false);
        JLabel brand=label(" ParaDPI",23,TEXT);
        brand.setIcon(new Glyph(12,32));
        brand.setHorizontalAlignment(SwingConstants.CENTER);
        side.putClientProperty("brand",brand);
        list.add(brand);
        for(int i:new int[]{0,6,1,2,3,4,5}) {
            int target=i;
            JButton b=nav[i]=new JButton(names[i],new Glyph(i==6?13:i,18));
            b.setToolTipText(names[i]);
            b.getAccessibleContext().setAccessibleName(names[i]);
            b.setIconTextGap(14);
            b.setPreferredSize(new Dimension(150,43));
            b.setHorizontalAlignment(SwingConstants.LEFT);
            b.setFont(new Font("Segoe UI",Font.PLAIN,15));
            b.setBorderPainted(false);
            b.addActionListener(e->showPage(target));
            list.add(b);
        }
        side.add(list,BorderLayout.NORTH);
        JLabel cpu=label("   "+cores+" logical CPUs",14,SOFT);
        cpu.setIcon(new Glyph(4,18));
        cpu.setBorder(new EmptyBorder(10,12,6,0));
        side.putClientProperty("cpu",cpu);
        side.add(cpu,BorderLayout.SOUTH);
        return side;
    }

    private void showPage(int index) {
        if(index==6)explorer.activate();
        currentPage=index;
        syncing=true;
        pagePicker.setSelectedIndex(index);
        syncing=false;
        resizePage();
        heading.setText(index==0?"Overview":names[index]);
        for(int i=0;i<nav.length;i++) {
            nav[i].setBackground(i==index?new Color(0x11354b):NAV);
            nav[i].setForeground(i==index?MINT:SOFT);
        }
        if(index==0 || index==1) {
            if(index==0) overview.add(alerts.page,BorderLayout.SOUTH);
            else alertPage.add(alerts.page);
        }
        if(getContentPane() instanceof JScrollPane outer) outer.getViewport().setViewPosition(new Point());
        layout.show(pages,names[index]);
        pages.revalidate();
        pages.repaint();
    }

    private final JButton configure=new JButton("Configure",new Glyph(8,17));
    private final JButton mobile=new JButton("Mobile report",new Glyph(10,17));
    private final JComboBox<String> pagePicker=new JComboBox<>(names);
    private final JLabel inputsLabel=label("",14,SOFT);
    private final JPanel charts=new JPanel(), canvas=new JPanel(new BorderLayout());
    private final JPanel body=new JPanel(new BorderLayout(0,13)), header=new JPanel(new BorderLayout(0,10));
    private JPanel side;
    private int currentPage, widthMode=-1;
    private boolean syncing;
    private boolean exportReady;
    private String displayedConfig="";
    private String configKey(){
        return String.join("\u0000",pcapField.getText(),rulesField.getText(),String.valueOf(modeBox.getSelectedItem()),
                threadsSpinner.getValue().toString(),ranksSpinner.getValue().toString());
    }

    private void describeInputs(){
        String file=new File(pcapField.getText()).getName();
        String rules=new File(rulesField.getText()).getName();
        String engine=MODE_SEQ.equals(modeBox.getSelectedItem())?"Sequential":
                MODE_RANKS.equals(modeBox.getSelectedItem())?"Simulated · "+ranksSpinner.getValue()+" ranks × "+threadsSpinner.getValue()+"T":
                "Multithreaded · "+threadsSpinner.getValue()+"T";
        inputsLabel.setText((file.isBlank()?"No capture":file)+"    /    "+engine+(widthMode>=2?"":"    /    "+rules));
        context.setVisible(!displayedConfig.equals(configKey()) || context.getText().contains("Rejected rules"));
        inputsLabel.setToolTipText(pcapField.getText()+"   |   "+rulesField.getText());
    }

    private void configureRun(){
        String previous=pcapField.getText();
        JPanel form=new JPanel(new GridLayout(0,1,0,7));
        form.setBorder(new EmptyBorder(8,4,8,4));
        form.add(label("Packet capture",14,SOFT));
        form.add(fileField("",pcapField,browseButton(pcapField,"Packet capture","pcap")));
        form.add(label("Detection rules",14,SOFT));
        form.add(fileField("",rulesField,browseButton(rulesField,"Rule file","rules","txt")));
        form.add(label("Inspection mode",14,SOFT));
        form.add(modeBox);
        form.add(row(new JLabel("Threads / rank"),threadsSpinner,new JLabel("Ranks"),ranksSpinner));
        form.add(includeMpi);
        JButton example=new JButton("Protocol demo");
        example.addActionListener(e->{
            pcapField.setText(Path.of("samples","protocol-demo.pcap").toString());
            rulesField.setText(Path.of("rules","protocol-demo.rules").toString());
        });
        JButton normal=new JButton("Default demo");
        normal.addActionListener(e->{
            pcapField.setText(Path.of("samples","demo.pcap").toString());
            rulesField.setText(Path.of("rules","default.rules").toString());
        });
        generateButton.setText("Generate…");
        form.add(row(example,normal,generateButton));
        form.add(label("Changes apply immediately. Use Done to return.",13,SOFT));
        form.setPreferredSize(new Dimension(Math.min(540,Math.max(300,getWidth()-92)),458));
        JOptionPane.showOptionDialog(this,form,"Inspection settings",JOptionPane.DEFAULT_OPTION,
                JOptionPane.PLAIN_MESSAGE,null,new Object[]{"Done"},"Done");
        if(!previous.equals(pcapField.getText()))resetPreview();
        describeInputs();
    }

    private void setupControls(){
        primary(runButton);
        configure.putClientProperty("JButton.buttonType","toolBarButton");
        mobile.putClientProperty("JButton.buttonType","toolBarButton");
        runButton.setIcon(new Glyph(9,16));
        benchButton.setIcon(new Glyph(3,16));
        runButton.setText("Run inspection");
        benchButton.setText("Benchmark");
        stopMpi.setVisible(false);
        configure.addActionListener(e->configureRun());
        generateButton.setText("Generate sample PCAP");
        mobile.setEnabled(false);
        mobile.setToolTipText("Save an offline HTML report with all alerts, including IP addresses");
        mobile.addActionListener(e->exportMobile());
        includeMpi.setText("Include MPI in benchmarks");
        includeMpi.addActionListener(e->benchButton.setText(includeMpi.isSelected()?"Benchmark + MPI":"Benchmark"));
        pagePicker.addActionListener(e->{if(!syncing)showPage(pagePicker.getSelectedIndex());});
        inputsLabel.setIcon(new Glyph(11,17));
        inputsLabel.setIconTextGap(9);
        inputsLabel.setBorder(new EmptyBorder(0,6,0,0));
        state.setOpaque(false);
        state.setBackground(new Color(0x103537));
        state.setForeground(GREEN);
        state.setBorder(new EmptyBorder(4,10,4,10));
        statusLabel.addPropertyChangeListener("text",e->statusLabel.setToolTipText(statusLabel.getText()));
    }

    private void adapt(int width){
        int mode=width>=1140?0:width>=940?1:width>=755?2:3;
        if(mode==widthMode)return;
        widthMode=mode;
        boolean compact=mode>=2, narrow=mode==3;
        side.setVisible(!compact);
        ((JLabel)side.getClientProperty("brand")).setText(mode==1?"":" ParaDPI");
        ((JLabel)side.getClientProperty("cpu")).setVisible(mode==0);
        for(int i=0;i<nav.length;i++) {
            nav[i].setText(mode==1?"":names[i]);
            nav[i].setHorizontalAlignment(mode==1?SwingConstants.CENTER:SwingConstants.LEFT);
        }
        side.setPreferredSize(new Dimension(mode==1?76:206,480));
        int margin=compact?12:20;
        body.setBorder(new EmptyBorder(15,margin,10,margin));
        header.removeAll();
        JPanel head=new JPanel(new BorderLayout());
        JPanel title=row(compact?pagePicker:heading,state);
        if(narrow) title.add(label("ParaDPI",15,MINT),0);
        JPanel buttons=row(stopMpi,benchButton,runButton);
        head.add(title);
        head.add(buttons,narrow?BorderLayout.SOUTH:BorderLayout.EAST);
        if(narrow) ((BorderLayout)head.getLayout()).setVgap(8);
        header.add(head,BorderLayout.NORTH);
        JPanel setup=new JPanel(new BorderLayout(6,0));
        setup.add(inputsLabel);
        mobile.setText(compact?"":"Mobile report");
        mobile.getAccessibleContext().setAccessibleName("Save mobile report");
        setup.add(row(mobile,configure),BorderLayout.EAST);
        header.add(setup,BorderLayout.SOUTH);
        charts.setLayout(new GridLayout(narrow?2:1,narrow?1:2,14,14));
        workload.tiles.setLayout(new GridLayout(narrow?2:1,narrow?2:4,12,12));
        explorer.adapt(compact);
        alerts.adapt(compact);
        describeInputs();
        resizePage();
        canvas.revalidate();
        canvas.repaint();
    }

    private void resizePage(){
        final int minH=widthMode==3?(currentPage==0?1080:currentPage==6?875:730):670;
        canvas.setPreferredSize(new Dimension(485,minH));
        alerts.page.setPreferredSize(new Dimension(400,widthMode>=2?211:177));
    }
    private JPanel fileField(String caption,JTextField field,JButton b) {
        JPanel p=new JPanel(new BorderLayout(7,0));
        p.add(label("  "+caption,14,SOFT),BorderLayout.WEST);
        p.add(field);
        p.add(b,BorderLayout.EAST);
        return p;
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

    private void updateModeFields() {
        boolean ranks = MODE_RANKS.equals(modeBox.getSelectedItem());
        boolean seq = MODE_SEQ.equals(modeBox.getSelectedItem());
        ranksSpinner.setEnabled(ranks);
        threadsSpinner.setEnabled(!seq);
    }

    private void setBusy(boolean busy, String status) {
        configure.setEnabled(!busy);
        mobile.setEnabled(!busy && exportReady);
                runButton.setEnabled(!busy);
        benchButton.setEnabled(!busy);
        generateButton.setEnabled(!busy);
        saveButton.setEnabled(!busy);
        state.setText(busy?"Running":status.contains("ailed")?"Failed":"Complete");
        state.setForeground(busy?MINT:status.contains("ailed")?RED:GREEN);
        state.setBackground(status.contains("ailed")?new Color(0x442237):new Color(0x103537));
        includeMpi.setEnabled(!busy);
        progress.setValue(busy||status.contains("ailed")?0:progress.getMaximum());
        progress.setIndeterminate(busy);
        statusLabel.setText(status);
        mpiPanel.setOtherWorkRunning(busy); // no MPI run while we measure here (and the reverse)
    }

    /** Called by the MPI tab while an MPI process runs. */
    private void setButtonsForMpi(boolean busy) {
        state.setForeground(busy?MINT:GREEN);
        state.setBackground(new Color(0x103537));
        state.setText(busy?"MPI running":"Ready");
        progress.setValue(0);
        stopMpi.setVisible(busy);
        includeMpi.setEnabled(!busy);
        configure.setEnabled(!busy);
        mobile.setEnabled(!busy && exportReady);
                runButton.setEnabled(!busy);
        benchButton.setEnabled(!busy);
        generateButton.setEnabled(!busy);
        progress.setIndeterminate(busy);
    }

    // ------------------------------------------------------------------ validation

    /** Checks both files before starting; shows a dialog and returns null if invalid. */
    private Path[] validatedInputs() {
        final String pcapText = pcapField.getText().trim();
        String rulesText = rulesField.getText().trim();
        if (pcapText.isEmpty()) {
            showError("Please choose a PCAP file (or press \"Generate sample PCAP...\").");
            return null;
        }
        if (rulesText.isEmpty()) {
            showError("Please choose a rules file.");
            return null;
        }
        Path pcap, rules;
        try {
            pcap=Path.of(pcapText);
            rules=Path.of(rulesText);
        } catch (java.nio.file.InvalidPathException e) {
            showError(e.getMessage());
            return null;
        }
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

    private void resetPreview(){
        explorer.prepare(null,null);
        if(currentPage==6)explorer.activate();
    }

    private void beginCapture(Path path){
        inspectedFile=path.toAbsolutePath();
        explorer.prepare(inspectedFile,null);
    }

    private void indexCapture(List<Alert> items){
        explorer.prepare(inspectedFile,items);
        if(currentPage==6)explorer.activate();
    }

    private void displayAlerts(List<Alert> items) {
        alerts.search.setText("");
        alerts.severity.setSelectedIndex(0);
        alertModel.setAlerts(items);
        alerts.filter();
    }

    private void startInspection() {
        Path[] in = validatedInputs();
        if (in == null) {
            return;
        }
        summaryArea.setText("Inspection in progress");
        String mode = (String) modeBox.getSelectedItem();
        int threads = (Integer) threadsSpinner.getValue();
        int ranks = (Integer) ranksSpinner.getValue();
        boolean cluster=MODE_RANKS.equals(mode);
        int n=MODE_SEQ.equals(mode)?1:threads;
        String description=in[0].getFileName()+"   /   "+mode+(cluster?"   /   "+ranks+" ranks":"")+"   /   "+n+(n==1?" thread":" threads")+(cluster?" per worker rank":"");
        describeInputs();
        displayedConfig=configKey();
        context.setVisible(false);
        context.setText("Last inspection · "+description);
        var counters=workload.start(in[0].getFileName()+" · "+mode,cluster?ranks:0,n);
        beginCapture(in[0]);
        displayAlerts(List.of());
        showPage(cluster?2:0);
        exportReady=false;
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
                    engine = new SequentialEngine(inspector).monitor(counters);
                } else if (MODE_RANKS.equals(mode)) {
                    engine = new LocalClusterEngine(rules, ranks, threads, Coordinator.DEFAULT_BATCH).monitor(counters);
                } else {
                    engine = new ThreadedEngine(inspector, threads, ThreadedEngine.DEFAULT_QUEUE_CAPACITY).monitor(counters);
                }
                result = engine.run(PacketSource.ofFile(in[0]));
                return summaryText(rules, result);
            }

            @Override
            protected void done() {
                // Runs on the Swing event thread: safe to update the window.
                try {
                    String summary=get();
                    summaryArea.setText(summary);
                    summaryArea.setCaretPosition(0);
                    alertModel.setAlerts(result.getAlerts());
                    indexCapture(result.getAlerts());
                    exportReady=true;
                    workload.finish(result.getPacketsPerWorker(),result.getAlerts().size(),result.elapsedMillis());
                    alerts.filter();
                    if(summary.contains("Rejected rule lines:")){context.setText("Rejected rules · see Run details");context.setVisible(true); }
                    if(result.getAlerts().isEmpty()){context.setText("No rule matches. Open Packet explorer to review coverage and skipped frames.");context.setVisible(true);}
                    ReadStats s = result.getReadStats();
                    setBusy(false, String.format(Locale.ROOT, "Done: %d packets, %d alerts, %.0f ms, %,.0f packets/s",
                            s.parsed.get(), result.getAlerts().size(), result.elapsedMillis(), result.packetsPerSecond()));
                } catch (Exception e) {
                    summaryArea.setText("Inspection failed. "+messageOf(e));
                    workload.abort();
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
        describeInputs();
        Path[] in = validatedInputs();
        if (in == null) {
            return;
        }
        Path home=includeMpi.isSelected()?mpiPanel.checkHome():null;
        if(includeMpi.isSelected() && home==null) return;
        showPage(3);
        int cores = Runtime.getRuntime().availableProcessors();
        Benchmark.Config cfg = new Benchmark.Config();
        cfg.pcap = in[0];
        cfg.rules = in[1];
        cfg.threads = cores >= 8 ? List.of(1, 2, 4, 8) : (cores >= 4 ? List.of(1, 2, 4) : List.of(1, 2));
        cfg.ranks = List.of(1, 2, 4);
        cfg.threadsPerRank = 2;
        cfg.runs = 3; // fewer runs than the CLI so the GUI answers quickly
        setBusy(true, "Benchmark running (this can take a minute) ...");
        int stages=1+cfg.threads.size()+cfg.ranks.size();

        new SwingWorker<Benchmark.Report, String>() {
            @Override
            protected Benchmark.Report doInBackground() throws Exception {
                return Benchmark.run(cfg, this::publish);
            }

            private int stage;
            @Override
            protected void process(List<String> lines) {
                for(String line:lines) if(line.startsWith("Running ")) stage++;
                if(stage>0) {
                    progress.setIndeterminate(false);
                    progress.setMaximum(stages);
                    progress.setValue(stage-1);
                    state.setText("Stage "+stage+" / "+stages);
                }
                statusLabel.setText(lines.get(lines.size() - 1));
            }

            @Override
            protected void done() {
                try {
                    Benchmark.Report rep = get();
                    comparison.local(rep,in[0].getFileName().toString());
                    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                    Benchmark.printTable(new PrintStream(bytes, true, StandardCharsets.UTF_8), rep);
                    summaryArea.setText(bytes.toString(StandardCharsets.UTF_8));
                    progress.setValue(stages);
                    setBusy(false, "Benchmark finished (" + rep.runs + " measured runs per configuration).");
                    if(home!=null) mpiPanel.benchmark(in,home,rep.runs,comparison::mpi);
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
                    resetPreview();
                    describeInputs();
                    setBusy(false, "Generated " + out.getFileName() + ": " + s);
                } catch (Exception e) {
                    setBusy(false, "Generation failed.");
                    showError("Could not generate the capture:\n" + messageOf(e));
                }
            }
        }.execute();
    }

    // ------------------------------------------------------------------ save

    private void exportMobile(){
        JFileChooser chooser=new JFileChooser();
        chooser.setSelectedFile(new File("ParaDPI-report.html"));
        if(chooser.showSaveDialog(this)!=JFileChooser.APPROVE_OPTION) return;
        File selected=chooser.getSelectedFile();
        Path file=Path.of(selected.toString()+(selected.getName().toLowerCase(Locale.ROOT).endsWith(".html")?"":".html"));
        if(Files.exists(file) && JOptionPane.showConfirmDialog(this,"Replace "+file.getFileName()+"?",
                "Mobile report",JOptionPane.YES_NO_OPTION)!=JOptionPane.YES_OPTION) return;
        var snapshot=MobileReport.capture(workload,comparison,alertModel);
        setBusy(true,"Saving report…");
        new SwingWorker<Void,Void>(){
            protected Void doInBackground() throws Exception {snapshot.save(file);return null;}
            protected void done(){
                try {get();setBusy(false,"Saved "+file.getFileName()+" · Contains all alerts and flow addresses");}
                catch(Exception ex){setBusy(false,"Export failed");showError(messageOf(ex));}
            }
        }.execute();
    }

    private void saveAlerts() {
        alerts.filter();
        java.util.List<com.paradpi.model.Alert> visible=new java.util.ArrayList<>();
        for(int i=0;i<alerts.table.getRowCount();i++)
            visible.add(alertModel.getAlerts().get(alerts.table.convertRowIndexToModel(i)));
        if (visible.isEmpty()) {
            showError("No visible alerts. Run an inspection or adjust your filters.");
            return;
        }
        JFileChooser fc = new JFileChooser(new File(".").getAbsoluteFile());
        fc.setSelectedFile(new File("alerts.csv"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        try {
            Reports.writeAlertsCsv(fc.getSelectedFile().toPath(), visible);
            statusLabel.setText("Saved " + visible.size() + " alerts to " + fc.getSelectedFile().getName());
        } catch (IOException e) {
            showError("Could not save the file:\n" + e.getMessage());
        }
    }
}
