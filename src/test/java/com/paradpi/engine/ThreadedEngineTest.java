package com.paradpi.engine;

import com.paradpi.bench.SyntheticPcapGenerator;
import com.paradpi.match.Inspector;
import com.paradpi.match.MatcherFactory;
import com.paradpi.model.Packet;
import com.paradpi.pcap.PacketSource;
import com.paradpi.pcap.PcapReader;
import com.paradpi.pcap.ReadStats;
import com.paradpi.rules.RuleLoader;
import com.paradpi.rules.RuleSet;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** End-to-end: the threaded engine must give exactly the same alerts as the baseline. */
class ThreadedEngineTest {

    @TempDir
    static Path dir;

    static Path capture;
    static Inspector inspector;
    static EngineResult baseline;

    @BeforeAll
    static void setUp() throws Exception {
        SyntheticPcapGenerator.Config cfg = new SyntheticPcapGenerator.Config();
        cfg.packets = 20_000;
        cfg.flows = 1_000;
        cfg.maliciousPercent = 8;
        capture = dir.resolve("e2e.pcap");
        SyntheticPcapGenerator.generate(capture, cfg);

        RuleSet rules = RuleLoader.loadFile(Path.of("rules", "default.rules"));
        inspector = new Inspector(MatcherFactory.build(rules.getRules()));
        baseline = new SequentialEngine(inspector).run(PacketSource.ofFile(capture));
    }

    @Test
    void interactiveCountersAgreeWithFinalResults() throws Exception {
        RuleSet rules = RuleLoader.loadFile(Path.of("rules", "default.rules"));
        for (int ranks : new int[]{0, 1, 4}) {
            int n = ranks > 1 ? ranks-1 : 4;
            var progress = new java.util.concurrent.atomic.AtomicLongArray(n);
            InspectionEngine engine = ranks==0
                    ? new ThreadedEngine(inspector, n, 256).monitor(progress)
                    : new com.paradpi.dist.LocalClusterEngine(rules, ranks, 4, 85).monitor(progress);
            EngineResult result = engine.run(PacketSource.ofFile(capture));
            assertEquals(baseline.getAlerts(), result.getAlerts());
            for (int i=0; i<n; i++) assertEquals(result.getPacketsPerWorker()[i], progress.get(i));
        }
    }

    @Test
    void sequentialCounterMatchesBaseline() throws Exception {
        var progress = new java.util.concurrent.atomic.AtomicLongArray(1);
        new SequentialEngine(inspector).monitor(progress).run(PacketSource.ofFile(capture));
        assertEquals(baseline.getPacketsInspected(), progress.get(0));
    }

    @Test
    void baselineFindsAlerts() {
        assertTrue(baseline.getAlerts().size() > 500, "synthetic traffic should trigger many alerts");
        assertEquals(baseline.getReadStats().parsed.get(), baseline.getPacketsInspected());
    }

    @Test
    void sameAlertsForEveryThreadCount() throws Exception {
        for (int threads : new int[]{1, 2, 3, 4, 8, 16}) {
            EngineResult r = new ThreadedEngine(inspector, threads, 256).run(PacketSource.ofFile(capture));
            assertEquals(baseline.getAlerts(), r.getAlerts(), "alerts differ with " + threads + " threads");
            assertEquals(baseline.getPacketsInspected(), r.getPacketsInspected());
            long sum = 0;
            for (long n : r.getPacketsPerWorker()) {
                sum += n;
            }
            assertEquals(r.getPacketsInspected(), sum, "per-worker counts must add up");
        }
    }

    @Test
    void tinyQueuesStillWork() throws Exception {
        // Queue capacity 1 forces the reader to block very often: tests back-pressure.
        EngineResult r = new ThreadedEngine(inspector, 4, 1).run(PacketSource.ofFile(capture));
        assertEquals(baseline.getAlerts(), r.getAlerts());
    }

    @Test
    void workIsSpreadOverAllWorkers() throws Exception {
        EngineResult r = new ThreadedEngine(inspector, 4, 256).run(PacketSource.ofFile(capture));
        for (long n : r.getPacketsPerWorker()) {
            assertTrue(n > r.getPacketsInspected() / 8, "a worker got too little work: " + n);
        }
    }

    @Test
    void engineCanBeReused() throws Exception {
        ThreadedEngine engine = new ThreadedEngine(inspector, 3, 64);
        EngineResult first = engine.run(PacketSource.ofFile(capture));
        EngineResult second = engine.run(PacketSource.ofFile(capture));
        assertEquals(first.getAlerts(), second.getAlerts());
    }

    @Test
    void inMemorySourceGivesSameResult() throws Exception {
        List<Packet> packets = new ArrayList<>();
        ReadStats stats = PcapReader.read(capture, packets::add);
        EngineResult r = new ThreadedEngine(inspector, 4, 256).run(PacketSource.ofList(packets, stats));
        assertEquals(baseline.getAlerts(), r.getAlerts());
    }

    @Test
    void readerInterruptionStopsCleanly() {
        PacketSource failing = new PacketSource() {
            @Override
            public ReadStats readAll(com.paradpi.pcap.PacketSink sink) throws InterruptedException {
                throw new InterruptedException("simulated");
            }

            @Override
            public String describe() {
                return "failing";
            }
        };
        assertThrows(InterruptedException.class, () -> new ThreadedEngine(inspector, 2, 16).run(failing));
    }

    @Test
    void rejectsInvalidSettings() {
        assertThrows(IllegalArgumentException.class, () -> new ThreadedEngine(inspector, 0, 10));
        assertThrows(IllegalArgumentException.class, () -> new ThreadedEngine(inspector, 65, 10));
        assertThrows(IllegalArgumentException.class, () -> new ThreadedEngine(inspector, 2, 0));
        assertFalse(new ThreadedEngine(inspector, 2, 1).describe().isEmpty());
    }
}
