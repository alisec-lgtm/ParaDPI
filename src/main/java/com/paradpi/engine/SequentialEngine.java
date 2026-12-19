package com.paradpi.engine;

import com.paradpi.match.Inspector;
import com.paradpi.model.Alert;
import com.paradpi.pcap.PacketSource;
import com.paradpi.pcap.ReadStats;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * The single-threaded BASELINE: read a packet, inspect it, repeat. No queues, no threads.
 *
 * <p>It is deliberately as simple as possible, because every parallel engine is checked
 * against it: they must produce exactly the same sorted alert list. It is also the
 * reference point when we talk about speedup.
 */
public final class SequentialEngine implements InspectionEngine {

    private final Inspector inspector;

    /** @param inspector the compiled rules */
    public SequentialEngine(Inspector inspector) {
        this.inspector = inspector;
    }

    private java.util.concurrent.atomic.AtomicLongArray progress;

    /** Optional counters for one interactive inspection. Configure before starting. */
    public SequentialEngine monitor(java.util.concurrent.atomic.AtomicLongArray counters) {
        this.progress = counters;
        return this;
    }

    @Override
    public EngineResult run(PacketSource source) throws IOException, InterruptedException {
        long start = System.nanoTime();
        List<Alert> alerts = new ArrayList<>();
        long[] inspected = {0};
        var session=new com.paradpi.match.Session(inspector);

        ReadStats stats = source.readAll(packet -> {
            alerts.addAll(session.inspect(packet).alerts());
            inspected[0]++;
            if (progress != null) progress.set(0, inspected[0]);
        });

        alerts.sort(Alert.ORDER);
        long elapsed = System.nanoTime() - start;
        return new EngineResult(describe(), alerts, stats, inspected[0], new long[]{inspected[0]}, elapsed);
    }

    @Override
    public String describe() {
        return "sequential";
    }
}
