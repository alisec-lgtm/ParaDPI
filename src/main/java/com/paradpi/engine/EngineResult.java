package com.paradpi.engine;

import com.paradpi.model.Alert;
import com.paradpi.pcap.ReadStats;

import java.util.Collections;
import java.util.List;

/**
 * Everything one inspection run produced: the sorted alerts, the read counters, how
 * many packets each worker handled (to show load balance) and the wall-clock time.
 */
public final class EngineResult {

    private final String mode;
    private final List<Alert> alerts;
    private final ReadStats readStats;
    private final long packetsInspected;
    private final long[] packetsPerWorker;
    private final long elapsedNanos;

    /**
     * @param mode             short description, e.g. "threads=4"
     * @param alerts           alerts sorted with {@link Alert#ORDER}
     * @param readStats        counters from reading the capture
     * @param packetsInspected packets that went through an Inspector
     * @param packetsPerWorker packets handled by each worker (index = worker number)
     * @param elapsedNanos     wall-clock time of the whole run
