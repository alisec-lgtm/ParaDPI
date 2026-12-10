package com.paradpi.dist;

import mpi.MPI;
import mpi.MPIException;

import java.io.IOException;

/**
 * Transport using real MPI through MPJ Express (http://mpjexpress.org, version 0.44).
 * This is the ONLY class that calls the MPI API, so the rest of the project can be
 * compiled, tested and run without MPI.
 *
 * <p>API used (checked against the installed mpj.jar):
 * {@code MPI.Init(String[])}, {@code MPI.COMM_WORLD.Rank()}, {@code Size()},
 * {@code Send(Object buf, int offset, int count, Datatype, int dest, int tag)},
 * {@code Recv(...)} and {@code MPI.Finalize()}.
 *
 * <p>MPI needs the receiver to know how many bytes to expect, so every message is sent
 * as TWO MPI messages with the same tag: first the length (1 int), then the bytes.
 * MPI guarantees that messages between the same pair of ranks with the same tag arrive
 * in order, so the length always comes right before its data.
 */
public final class MpiTransport implements Transport {

    /** MPI tag used for all our messages. */
    private static final int TAG = 7;

    private final int rank;
    private final int size;
    private final String[] appArgs;

    /**
     * Initialises MPI. Must be called once per process, before any other MPI call.
     *
     * @param args the program arguments as given by the MPJ launcher
     */
    public MpiTransport(String[] args) throws IOException {
        try {
            // MPJ Express puts its own values (rank, config file, device) at the front of
            // args; MPI.Init returns the remaining arguments meant for our program.
            this.appArgs = MPI.Init(args);
            this.rank = MPI.COMM_WORLD.Rank();
            this.size = MPI.COMM_WORLD.Size();
        } catch (MPIException e) {
            throw new IOException("MPI initialisation failed: " + e.getMessage(), e);
        }
    }

    /** The program's own arguments (without the MPJ launcher's arguments). */
    public String[] getAppArgs() {
        return appArgs.clone();
    }

