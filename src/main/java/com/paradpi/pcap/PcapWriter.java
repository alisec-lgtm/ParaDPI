package com.paradpi.pcap;

import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Writes a classic libpcap file (the ".pcap" format Wireshark and tcpdump use).
 * Used by the synthetic traffic generator and by the tests.
 *
 * <p>File layout:
 * <pre>
 * Global header (24 bytes):
 *   magic(4) version_major(2) version_minor(2) thiszone(4) sigfigs(4) snaplen(4) linktype(4)
 * Then for every packet a record header (16 bytes) followed by the frame bytes:
 *   ts_sec(4) ts_usec_or_nsec(4) incl_len(4) orig_len(4) data(incl_len)
 * </pre>
 * We always write little-endian. Link type 1 = Ethernet.
 */
public final class PcapWriter implements Closeable {

    /** Link type number for Ethernet. */
    public static final int LINKTYPE_ETHERNET = 1;

    private final OutputStream out;
    private final boolean nanoseconds;

    /**
     * Opens a new pcap file (overwrites it if it exists) with microsecond timestamps.
     */
    public static PcapWriter create(Path file) throws IOException {
        return new PcapWriter(Files.newOutputStream(file), false, LINKTYPE_ETHERNET);
    }

    /**
     * @param out         where to write
     * @param nanoseconds true = nanosecond timestamp variant (magic a1b23c4d)
     * @param linkType    data link type written in the header (1 = Ethernet)
     */
    public PcapWriter(OutputStream out, boolean nanoseconds, int linkType) throws IOException {
        this.out = new BufferedOutputStream(out, 1 << 16);
        this.nanoseconds = nanoseconds;
        ByteBuffer h = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        h.putInt(nanoseconds ? 0xA1B23C4D : 0xA1B2C3D4); // magic number
        h.putShort((short) 2);   // version major
        h.putShort((short) 4);   // version minor
        h.putInt(0);             // timezone offset (always 0)
        h.putInt(0);             // timestamp accuracy (always 0)
        h.putInt(65535);         // snapshot length
        h.putInt(linkType);      // link-layer type
        this.out.write(h.array());
    }

    /**
     * Writes one complete frame.
     *
     * @param timestampMicros capture time in microseconds since epoch
     * @param frame           full Ethernet frame bytes
     */
    public void writePacket(long timestampMicros, byte[] frame) throws IOException {
        writePacket(timestampMicros, frame, frame.length);
    }

    /**
     * Writes one frame whose original length may be larger than the stored bytes
     * (this is how a capture with a small "snaplen" stores cut packets).
     */
    public void writePacket(long timestampMicros, byte[] frame, int originalLength) throws IOException {
        ByteBuffer r = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        r.putInt((int) (timestampMicros / 1_000_000L));
        long fraction = timestampMicros % 1_000_000L;
        r.putInt((int) (nanoseconds ? fraction * 1000L : fraction));
        r.putInt(frame.length);
        r.putInt(originalLength);
        out.write(r.array());
        out.write(frame);
    }

    /** Writes raw bytes as-is. Only used by tests to create broken files on purpose. */
    public void writeRaw(byte[] bytes) throws IOException {
        out.write(bytes);
    }

    @Override
    public void close() throws IOException {
        out.close();
    }
}
