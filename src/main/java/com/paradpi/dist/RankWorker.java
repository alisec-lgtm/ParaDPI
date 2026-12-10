package com.paradpi.dist;

import com.paradpi.engine.EngineResult;
import com.paradpi.engine.ThreadedEngine;
import com.paradpi.match.Inspector;
import com.paradpi.match.MatcherFactory;
import com.paradpi.model.Packet;
import com.paradpi.pcap.ReadStats;
import com.paradpi.rules.RuleLoader;
import com.paradpi.rules.RuleSet;

import java.io.IOException;

/**
 * A worker rank (1..size-1) of a distributed run.
 *
 * <ol>
 *   <li>Receive CONFIG from rank 0, compile the rules, start a {@link ThreadedEngine}
 *       (so each rank uses its own thread pool: two levels of parallelism).</li>
 *   <li>Receive BATCH messages and submit every packet to the engine.</li>
 *   <li>On END, wait for the threads and send the RESULT (alerts + counters) to rank 0.</li>
 * </ol>
 *
 * <p>Inside the rank, the thread is chosen with the flow's <i>secondary</i> hash. All
 * packets arriving here share the same value of {@code hash % (size-1)}, so reusing
 * that hash would leave some threads without work.
 *
 * <p>If something fails, the worker keeps receiving (and dropping) messages until END,
 * so rank 0 never blocks forever on a send, and then reports an ERROR message.
 */
public final class RankWorker {

    private RankWorker() {
    }

    /**
     * Runs the worker side until rank 0 sends END.
     *
     * @param transport connection to rank 0 (this must not be rank 0)
     */
    public static void run(Transport transport) throws IOException, InterruptedException {
        if (transport.rank() == 0) {
            throw new IllegalArgumentException("RankWorker must not run on rank 0");
        }
        byte[] first = transport.receive(0);
        if (Wire.typeOf(first) == Wire.ERROR) {
            // Rank 0 failed before starting (e.g. bad file name) and asks us to stop.
            System.err.println("Rank " + transport.rank() + ": coordinator aborted: " + Wire.decodeError(first));
            return;
        }
        handleJob(transport, first);
    }

    /**
     * Handles several jobs one after another (used by MPI benchmark runs, where the same
     * MPI processes run the inspection many times). Stops on SHUTDOWN or ERROR.
     *
     * @param transport connection to rank 0 (this must not be rank 0)
     */
    public static void serve(Transport transport) throws IOException, InterruptedException {
        if (transport.rank() == 0) {
            throw new IllegalArgumentException("RankWorker must not run on rank 0");
        }
        while (true) {
            byte[] first = transport.receive(0);
            byte type = Wire.typeOf(first);
            if (type == Wire.SHUTDOWN) {
                return;
            }
            if (type == Wire.ERROR) {
