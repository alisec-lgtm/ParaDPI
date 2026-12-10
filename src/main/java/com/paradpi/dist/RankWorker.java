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
                System.err.println("Rank " + transport.rank() + ": coordinator aborted: " + Wire.decodeError(first));
                return;
            }
            if (!handleJob(transport, first)) {
                return;
            }
        }
    }

    /** One job: CONFIG (already received) → batches → END → send RESULT or ERROR. Returns false if rank 0 stopped mid-job. */
    private static boolean handleJob(Transport transport, byte[] first) throws IOException, InterruptedException {
        ThreadedEngine engine = null;
        String failure = null;
        try {
            Wire.Config config = Wire.decodeConfig(first);
            RuleSet rules = RuleLoader.parse(config.rulesText);
            Inspector inspector = new Inspector(MatcherFactory.build(rules.getRules()));
            engine = new ThreadedEngine(inspector, config.threads, config.queueCapacity, true);
            engine.start();
        } catch (IOException | RuntimeException e) {
            failure = "setup failed: " + e.getMessage();
        }

        // Receive batches until END.
        while (true) {
            byte[] msg = transport.receive(0);
            byte type = Wire.typeOf(msg);
            if (type == Wire.END) {
                break;
            }
            if (type == Wire.SHUTDOWN || type == Wire.ERROR) {
                // Rank 0 gave up in the middle of a job: stop without replying.
                if (engine != null) {
                    engine.abort();
                }
                if (type == Wire.ERROR) {
                    System.err.println("Rank " + transport.rank() + ": coordinator aborted: " + Wire.decodeError(msg));
                }
                return false;
            }
            if (failure != null) {
                continue; // drain so rank 0 is never blocked; we already failed
            }
            try {
                for (Packet p : Wire.decodeBatch(msg)) {
                    engine.submit(p);
                }
            } catch (IOException | RuntimeException e) {
                failure = "bad batch: " + e.getMessage();
                engine.abort();
            }
        }

        if (failure != null) {
            if (engine != null) {
                engine.abort();
            }
            transport.send(0, Wire.encodeError(failure));
            return true;
        }
        try {
            EngineResult r = engine.finish(new ReadStats());
            transport.send(0, Wire.encodeResult(new Wire.Result(
                    r.getPacketsInspected(), r.getElapsedNanos(), r.getPacketsPerWorker(), r.getAlerts())));
        } catch (RuntimeException e) {
            transport.send(0, Wire.encodeError("inspection failed: " + e.getMessage()));
        }
        return true;
    }
}
