package com.paradpi.engine;

import com.paradpi.pcap.PacketSource;

import java.io.IOException;

/**
 * Common interface of all engines (sequential, threaded, distributed), so the CLI, the
 * GUI and the benchmark can run any of them the same way.
 */
public interface InspectionEngine {

    /**
     * Reads every packet from the source, inspects it, and returns the result.
     *
     * @param source where the packets come from (a file or memory)
     * @return alerts and statistics
     */
    EngineResult run(PacketSource source) throws IOException, InterruptedException;

    /** Short description such as "sequential" or "threads=4". */
    String describe();
}
