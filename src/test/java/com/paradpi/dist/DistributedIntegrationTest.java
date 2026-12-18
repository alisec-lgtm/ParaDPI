package com.paradpi.dist;

import com.paradpi.TestData;
import com.paradpi.bench.SyntheticPcapGenerator;
import com.paradpi.engine.EngineResult;
import com.paradpi.engine.SequentialEngine;
import com.paradpi.match.Inspector;
import com.paradpi.match.MatcherFactory;
import com.paradpi.model.Alert;
import com.paradpi.model.Packet;
import com.paradpi.pcap.PacketSource;
import com.paradpi.rules.RuleLoader;
import com.paradpi.rules.RuleSet;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The distributed algorithm must give exactly the same alerts as the baseline. */
@Timeout(value = 60, unit = TimeUnit.SECONDS) // a hang (deadlock) fails the test instead of blocking forever
class DistributedIntegrationTest {

    @TempDir
    static Path dir;

    static Path capture;
    static RuleSet rules;
    static EngineResult baseline;

    @BeforeAll
    static void setUp() throws Exception {
        SyntheticPcapGenerator.Config cfg = new SyntheticPcapGenerator.Config();
        cfg.packets = 15_000;
        cfg.flows = 800;
        cfg.maliciousPercent = 8;
        capture = dir.resolve("dist.pcap");
        SyntheticPcapGenerator.generate(capture, cfg);
        rules = RuleLoader.loadFile(Path.of("rules", "default.rules"));
        baseline = new SequentialEngine(new Inspector(MatcherFactory.build(rules.getRules())))
                .run(PacketSource.ofFile(capture));
    }

    @Test
    void localRanksMatchBaseline() throws Exception {
        for (int ranks : new int[]{1, 2, 3, 4, 5}) {
            for (int threads : new int[]{1, 3}) {
                EngineResult r = new LocalClusterEngine(rules, ranks, threads, 100).run(PacketSource.ofFile(capture));
                assertEquals(baseline.getAlerts(), r.getAlerts(), "ranks=" + ranks + " threads=" + threads);
                assertEquals(baseline.getPacketsInspected(), r.getPacketsInspected());
            }
        }
    }

    @Test
    void batchSizeOneAndHugeBatchesWork() throws Exception {
        assertEquals(baseline.getAlerts(),
                new LocalClusterEngine(rules, 3, 2, 1).run(PacketSource.ofFile(capture)).getAlerts());
        assertEquals(baseline.getAlerts(),
                new LocalClusterEngine(rules, 3, 2, 1_000_000).run(PacketSource.ofFile(capture)).getAlerts());
    }

    @Test
    void everyRankGetsWork() throws Exception {
        EngineResult r = new LocalClusterEngine(rules, 5, 2, 500).run(PacketSource.ofFile(capture));
        long[] perRank = r.getPacketsPerWorker();
        assertEquals(4, perRank.length);
        for (long n : perRank) {
            assertTrue(n > r.getPacketsInspected() / 8, "rank got too little work: " + n);
        }
    }

    @Test
    void socketTransportMatchesBaseline() throws Exception {
        int port;
        try (ServerSocket probe = new ServerSocket(0)) {
            port = probe.getLocalPort(); // a free port chosen by the OS
        }
        int workers = 3;
        ExecutorService pool = Executors.newFixedThreadPool(workers + 1);
        try {
            final int p = port;
            Future<EngineResult> master = pool.submit(() -> {
                try (SocketTransport t = SocketTransport.listen(p, workers, 20_000)) {
                    return Coordinator.run(t, PacketSource.ofFile(capture), rules, 2, 250);
                }
            });
            List<Future<Object>> ws = new ArrayList<>();
            for (int i = 0; i < workers; i++) {
                ws.add(pool.submit(() -> {
                    // retry until the master is listening
                    for (int attempt = 0; ; attempt++) {
                        try (SocketTransport t = SocketTransport.connect("127.0.0.1", p, 2_000)) {
                            RankWorker.run(t);
                            return null;
                        } catch (IOException e) {
                            if (attempt > 50) throw e;
                            Thread.sleep(100);
                        }
                    }
                }));
            }
            EngineResult r = master.get(50, TimeUnit.SECONDS);
            for (Future<Object> w : ws) {
                w.get(10, TimeUnit.SECONDS);
            }
            assertEquals(baseline.getAlerts(), r.getAlerts());
            assertTrue(r.getMode().contains("socket"));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void wireRoundTrip() throws Exception {
        List<Packet> batch = List.of(
                TestData.packet(7, TestData.tcp(80), "GET /etc/passwd"),
                new Packet(8, 123, TestData.udp(65535), new byte[]{0, (byte) 0xFF, 10}),
                TestData.packet(9, TestData.tcp(1), ""));
        List<Packet> back = Wire.decodeBatch(Wire.encodeBatch(batch));
        assertEquals(3, back.size());
        for (int i = 0; i < 3; i++) {
            assertEquals(batch.get(i).getIndex(), back.get(i).getIndex());
            assertEquals(batch.get(i).getTimestampMicros(), back.get(i).getTimestampMicros());
            assertEquals(batch.get(i).getFlow(), back.get(i).getFlow());
            assertArrayEquals(batch.get(i).getPayload(), back.get(i).getPayload());
        }

        Wire.Config c = Wire.decodeConfig(Wire.encodeConfig(new Wire.Config(3, 99, rules.getSourceText())));
        assertEquals(3, c.threads);
        assertEquals(99, c.queueCapacity);
        assertEquals(rules.getSourceText(), c.rulesText);

        List<Alert> alerts = baseline.getAlerts().subList(0, 10);
        Wire.Result res = Wire.decodeResult(Wire.encodeResult(
                new Wire.Result(42, 1000, new long[]{20, 22}, alerts)), rules);
        assertEquals(alerts, res.alerts);
        assertEquals(42, res.inspected);
        assertArrayEquals(new long[]{20, 22}, res.perThread);

        assertThrows(IOException.class, () -> Wire.decodeBatch(Wire.encodeEnd()));
    }

    @Test
    void workerErrorIsReportedNotHung() {
        // Rank 1 is a fake worker that sends an ERROR after draining everything.
        List<Transport> world = LocalTransport.createWorld(2);
        Thread fake = new Thread(() -> {
            try {
                Transport t = world.get(1);
                while (Wire.typeOf(t.receive(0)) != Wire.END) {
                    // drain
                }
                t.send(0, Wire.encodeError("simulated crash"));
            } catch (Exception ignored) {
                // test thread
            }
        });
        fake.start();
        IOException e = assertThrows(IOException.class,
                () -> Coordinator.run(world.get(0), PacketSource.ofFile(capture), rules, 1, 100));
        assertTrue(e.getMessage().contains("simulated crash"));
    }

    @Test
    void workerStopsWhenCoordinatorAborts() throws Exception {
        List<Transport> world = LocalTransport.createWorld(2);
        world.get(0).send(1, Wire.encodeError("bad pcap path"));
        RankWorker.run(world.get(1)); // must return, not wait forever
    }

    @Test
    void invalidSettingsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> new LocalClusterEngine(rules, 0, 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new LocalClusterEngine(rules, 2, 0, 1));
        assertThrows(IllegalArgumentException.class, () -> new LocalClusterEngine(rules, 2, 1, 0));
        assertThrows(IllegalArgumentException.class, () -> LocalTransport.createWorld(0));
    }

    /** MPI benchmark mode: the same worker ranks run several jobs, then stop on SHUTDOWN. */
    @Test
    void serveRunsSeveralJobsThenStopsOnShutdown() throws Exception {
        List<Transport> world = LocalTransport.createWorld(3);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            List<Future<?>> workers = new ArrayList<>();
            for (int r = 1; r < 3; r++) {
                Transport t = world.get(r);
                workers.add(pool.submit(() -> {
                    RankWorker.serve(t);
                    return null;
                }));
            }
            for (int job = 0; job < 3; job++) {
                EngineResult r = Coordinator.run(world.get(0), PacketSource.ofFile(capture), rules, 2, 500);
                assertEquals(baseline.getAlerts(), r.getAlerts(), "job " + job);
            }
            for (int r = 1; r < 3; r++) {
                world.get(0).send(r, Wire.encodeShutdown());
            }
            for (Future<?> f : workers) {
                f.get(30, TimeUnit.SECONDS); // returns only if the worker stopped
            }
        } finally {
            pool.shutdownNow();
        }
    }
}
