package com.paradpi.pcap;

import io.pkts.Pcap;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Reads an offline classic PCAP file and delivers every IPv4 TCP/UDP packet to a
 * {@link PacketSink}. Uses the pure-Java pkts library for reading records.
 *
 * <p>Before handing the file to the library we check it ourselves, so the user gets a
 * clear message instead of a stack trace:
 * <ul>
 *   <li>the file exists, is readable and is not empty;</li>
 *   <li>the magic number is one of the 4 classic PCAP variants (little/big endian,
 *       microsecond/nanosecond timestamps). PCAPNG files get a specific message;</li>
 *   <li>the link type is 1 (Ethernet).</li>
 * </ul>
 */
public final class PcapReader {

    /** Size of the PCAP global header in bytes. */
    public static final int GLOBAL_HEADER_SIZE = 24;
    /** Size of each per-packet record header in bytes. */
    public static final int RECORD_HEADER_SIZE = 16;

    // Magic numbers as they appear when the first 4 bytes are read as big-endian.
    private static final int MAGIC_MICRO_BE = 0xA1B2C3D4;
    private static final int MAGIC_MICRO_LE = 0xD4C3B2A1;
    private static final int MAGIC_NANO_BE = 0xA1B23C4D;
    private static final int MAGIC_NANO_LE = 0x4D3CB2A1;
    private static final int MAGIC_PCAPNG = 0x0A0D0D0A;

    /** Information from the global header. */
    public static final class Header {
        public final ByteOrder byteOrder;
        public final boolean nanoseconds;
        public final int linkType;
        public final int versionMajor;
        public final int versionMinor;

        Header(ByteOrder byteOrder, boolean nanoseconds, int linkType, int versionMajor, int versionMinor) {
            this.byteOrder = byteOrder;
            this.nanoseconds = nanoseconds;
            this.linkType = linkType;
            this.versionMajor = versionMajor;
            this.versionMinor = versionMinor;
        }
    }

    private static final class ConsumerFailure extends RuntimeException {
        ConsumerFailure(RuntimeException cause){super(cause);}
    }

    private PcapReader() {
    }

    /**
     * Validates the file and its global header.
     *
     * @param file the capture file
     * @return the decoded header
     * @throws IOException with a user friendly message if the file cannot be used
     */
    public static Header checkFile(Path file) throws IOException {
        if (file == null || !Files.exists(file)) {
            throw new IOException("PCAP file not found: " + file);
        }
        if (!Files.isRegularFile(file) || !Files.isReadable(file)) {
            throw new IOException("PCAP path is not a readable file: " + file);
        }
        long size = Files.size(file);
        if (size == 0) {
            throw new IOException("PCAP file is empty: " + file);
        }
        if (size < GLOBAL_HEADER_SIZE) {
            throw new IOException("PCAP file is too short (" + size + " bytes) to contain a header: " + file);
        }

        byte[] bytes = new byte[GLOBAL_HEADER_SIZE];
        try (InputStream in = Files.newInputStream(file)) {
            int n = in.readNBytes(bytes, 0, bytes.length);
            if (n < GLOBAL_HEADER_SIZE) {
                throw new IOException("Could not read the PCAP header of " + file);
            }
        }

        int magic = ByteBuffer.wrap(bytes, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        ByteOrder order;
        boolean nano;
        switch (magic) {
            case MAGIC_MICRO_BE: order = ByteOrder.BIG_ENDIAN; nano = false; break;
            case MAGIC_MICRO_LE: order = ByteOrder.LITTLE_ENDIAN; nano = false; break;
            case MAGIC_NANO_BE: order = ByteOrder.BIG_ENDIAN; nano = true; break;
            case MAGIC_NANO_LE: order = ByteOrder.LITTLE_ENDIAN; nano = true; break;
            case MAGIC_PCAPNG:
                throw new IOException("This is a PCAPNG file. Please save it as classic .pcap "
                        + "(Wireshark: File > Save As > Wireshark/tcpdump - pcap).");
            default:
                throw new IOException(String.format(
                        "Not a PCAP file (unknown magic number 0x%08X): %s", magic, file));
        }

        ByteBuffer h = ByteBuffer.wrap(bytes).order(order);
        int major = h.getShort(4) & 0xFFFF;
        int minor = h.getShort(6) & 0xFFFF;
        int linkType = h.getInt(20) & 0x0FFFFFFF; // upper bits may carry FCS info
        if (linkType != PcapWriter.LINKTYPE_ETHERNET) {
            throw new IOException("Unsupported link type " + linkType
                    + " (only Ethernet = 1 is supported): " + file);
        }
        return new Header(order, nano, linkType, major, minor);
    }

    /**
     * Reads the whole file on the calling thread and sends every parsed packet to the sink.
     * Skipped and malformed frames are only counted.
     *
     * @param file the capture file
     * @param sink receives parsed packets in file order
     * @return counters for the run
     * @throws IOException          if the file is unusable (see {@link #checkFile})
     * @throws InterruptedException if the sink was interrupted (reading stops)
     */
    public static ReadStats read(Path file, PacketSink sink) throws IOException, InterruptedException {
        return read(file,sink,null);
    }

    /** Read-only observer used by the explorer. Offset points to the first Ethernet byte. */
    @FunctionalInterface
    public interface Frames {
        void visit(long index,long time,long offset,int length,PacketParser.Result parsed);
    }

    public static ReadStats read(Path file,PacketSink sink,Frames observer) throws IOException,InterruptedException {
        Header header = checkFile(file);
        long fileSize = Files.size(file);
        ReadStats stats = new ReadStats();

        // Values changed inside the library callback (a lambda) must live in an array/object.
        final long[] bytesConsumed = {GLOBAL_HEADER_SIZE};
        final InterruptedException[] interrupted = {null};

        // We open the stream ourselves: during testing we found that Pcap.close() does not
        // close the underlying file, which leaks a file handle (and locks the file on Windows).
        try (InputStream in = new BufferedInputStream(Files.newInputStream(file), 1 << 16)) {
            Pcap pcap = Pcap.openStream(in);
            try {
                // The library calls our method once per frame. Returning false stops the loop.
                pcap.loop(frame -> {
                    try {return handleFrame(frame,header,stats,sink,bytesConsumed,interrupted,observer);}
                    catch(RuntimeException e){throw new ConsumerFailure(e);}
                });
            } catch (ConsumerFailure failure) {
                throw (RuntimeException)failure.getCause();
            } catch (Exception e) {
                // A broken record in the middle of the file: keep what we have, count it.
                stats.malformed.incrementAndGet();
                System.err.println("Warning: stopped reading " + file.getFileName()
                        + " after " + stats.framesRead.get() + " frames (" + e.getClass().getSimpleName() + ")");
                bytesConsumed[0] = fileSize; // already reported, do not report again below
            }
        }

        if (interrupted[0] != null) {
            throw interrupted[0]; // pass the interruption on to our caller
        }
        // The library stops silently when the last record is incomplete. We detect that
        // by comparing the bytes it consumed with the file size.
        if (bytesConsumed[0] < fileSize) {
            stats.malformed.incrementAndGet();
            System.err.println("Warning: " + file.getFileName() + " ends with an incomplete record ("
                    + (fileSize - bytesConsumed[0]) + " bytes ignored)");
        }
        return stats;
    }

    /**
     * Handles one frame from the library: parse it, count it, and pass parsed packets on.
     *
     * @return true to continue reading, false to stop (we were interrupted)
     */
    private static boolean handleFrame(io.pkts.packet.Packet frame, Header header, ReadStats stats,
                                       PacketSink sink, long[] bytesConsumed,
                                       InterruptedException[] interrupted,Frames observer) {
        if(Thread.currentThread().isInterrupted()){
            interrupted[0]=new InterruptedException();
            return false;
        }
        long offset=bytesConsumed[0]+RECORD_HEADER_SIZE;
        long index = stats.framesRead.getAndIncrement();
        if (frame instanceof io.pkts.packet.PCapPacket) {
            bytesConsumed[0] += RECORD_HEADER_SIZE + ((io.pkts.packet.PCapPacket) frame).getCapturedLength();
        }
        PacketParser.Result r = PacketParser.parse(frame, index, header.nanoseconds);
        if(observer!=null)observer.visit(index,frame.getArrivalTime()/(header.nanoseconds?1000:1),
                offset,(int)(bytesConsumed[0]-offset),r);
        switch (r.status) {
            case PARSED:
                stats.parsed.incrementAndGet();
                stats.payloadBytes.addAndGet(r.packet.getPayload().length);
                if (r.truncated) {
                    stats.truncated.incrementAndGet();
                }
                try {
                    sink.accept(r.packet);
                } catch (InterruptedException e) {
                    interrupted[0] = e;
                    return false; // tell the library to stop the loop
                }
                return true;
            case SKIPPED:
                stats.skipped.incrementAndGet();
                return true;
            default:
                stats.malformed.incrementAndGet();
                return true;
        }
    }
}
