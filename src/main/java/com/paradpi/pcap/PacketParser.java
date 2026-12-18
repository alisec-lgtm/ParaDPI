package com.paradpi.pcap;

import com.paradpi.model.FlowKey;
import com.paradpi.model.Packet;
import io.pkts.buffer.Buffer;
import io.pkts.packet.IPv4Packet;
import io.pkts.packet.PCapPacket;
import io.pkts.packet.TransportPacket;
import io.pkts.protocol.Protocol;

/**
 * Turns one frame from the pkts library into our own {@link Packet}, or decides that
 * the frame is skipped (not IPv4 TCP/UDP) or malformed (broken).
 *
 * <p>Why we check bytes ourselves before asking the library: while testing we found
 * that pkts accepts some broken frames silently (for example an IPv4 header length of
 * 12 bytes, which gives port numbers of 0), and treats an IPv4 frame cut inside its
 * header as "not IPv4". So we first do our own bounds-checked header checks on the
 * raw bytes, and only then read the fields through the library.
 *
 * <pre>
 * byte offset: 0          12    14                      14+IHL
 *              | dst | src | type | IPv4 header (IHL bytes) | TCP/UDP header | payload
 * </pre>
 */
public final class PacketParser {

    private static final int ETHERNET_HEADER = 14;
    private static final int ETHERTYPE_IPV4 = 0x0800;
    private static final int MIN_IPV4_HEADER = 20;
    private static final int MIN_TCP_HEADER = 20;
    private static final int UDP_HEADER = 8;

    /** What happened to a frame. */
    public enum Status { PARSED, SKIPPED, MALFORMED }

    /** Result of parsing one frame. */
    public static final class Result {
        public final Status status;
        /** The packet (only when status is PARSED). */
        public final Packet packet;
        /** True if the capture cut the payload short (only for PARSED). */
        public final boolean truncated;
        /** Short reason for SKIPPED / MALFORMED, useful in tests and debug output. */
        public final String reason;

        private Result(Status status, Packet packet, boolean truncated, String reason) {
            this.status = status;
            this.packet = packet;
            this.truncated = truncated;
            this.reason = reason;
        }

        static Result parsed(Packet p, boolean truncated) {
            return new Result(Status.PARSED, p, truncated, "ok");
        }

        static Result skipped(String reason) {
            return new Result(Status.SKIPPED, null, false, reason);
        }

        static Result malformed(String reason) {
            return new Result(Status.MALFORMED, null, false, reason);
        }
    }

    private PacketParser() {
    }

    /**
     * Parses one frame. Never throws: any problem becomes a MALFORMED result.
     *
     * @param frame          frame from the pkts library (a PCAP record)
     * @param index          position of the frame in the file (0-based)
     * @param nanoTimestamps true if the file stores nanoseconds (we convert to microseconds)
     */
    public static Result parse(io.pkts.packet.Packet frame, long index, boolean nanoTimestamps) {
        try {
            return parseUnsafe(frame, index, nanoTimestamps);
        } catch (Exception e) {
            // The library threw on a broken frame: count it, never crash.
            return Result.malformed("library error: " + e.getClass().getSimpleName());
        }
    }

    private static Result parseUnsafe(io.pkts.packet.Packet frame, long index, boolean nano) throws Exception {
        Buffer frameBuffer = frame.getPayload();
        byte[] raw = (frameBuffer == null) ? new byte[0] : frameBuffer.getArray();

        // ---- Ethernet ----
        if (raw.length < ETHERNET_HEADER) {
            return Result.malformed("frame shorter than Ethernet header");
        }
        int etherType = u16(raw, 12);
        if (etherType != ETHERTYPE_IPV4) {
            return Result.skipped(String.format("ethertype 0x%04x is not IPv4", etherType));
        }

        // ---- IPv4 header checks on raw bytes ----
        int ip = ETHERNET_HEADER;
        if (raw.length < ip + MIN_IPV4_HEADER) {
            return Result.malformed("frame cut inside the IPv4 header");
        }
        int version = (raw[ip] >> 4) & 0x0F;
        int ihl = (raw[ip] & 0x0F) * 4; // header length field counts 32-bit words
        if (version != 4) {
            return Result.malformed("IP version field is " + version + ", expected 4");
        }
        if (ihl < MIN_IPV4_HEADER) {
            return Result.malformed("IPv4 header length " + ihl + " is below 20");
        }
        int totalLength = u16(raw, ip + 2);
        if (totalLength < ihl) {
            return Result.malformed("IPv4 total length " + totalLength + " smaller than header " + ihl);
        }
        if (raw.length < ip + ihl) {
            return Result.malformed("frame cut inside the IPv4 options");
        }
        int flagsAndOffset = u16(raw, ip + 6);
        boolean moreFragments = (flagsAndOffset & 0x2000) != 0;
        int fragmentOffset = flagsAndOffset & 0x1FFF;
        if (moreFragments || fragmentOffset != 0) {
            return Result.skipped("IP fragment (no reassembly)");
        }
        int protocol = raw[ip + 9] & 0xFF;
        if (protocol != FlowKey.PROTO_TCP && protocol != FlowKey.PROTO_UDP) {
            return Result.skipped("IP protocol " + protocol + " is not TCP/UDP");
        }

        // ---- Transport header checks on raw bytes ----
        int transport = ip + ihl;
        int transportHeader;
        if (protocol == FlowKey.PROTO_TCP) {
            if (raw.length < transport + MIN_TCP_HEADER) {
                return Result.malformed("frame cut inside the TCP header");
            }
            transportHeader = ((raw[transport + 12] >> 4) & 0x0F) * 4; // data offset in words
            if (transportHeader < MIN_TCP_HEADER) {
                return Result.malformed("TCP header length " + transportHeader + " is below 20");
            }
            if (raw.length < transport + transportHeader) {
                return Result.malformed("frame cut inside the TCP options");
            }
        } else {
            transportHeader = UDP_HEADER;
            if (raw.length < transport + UDP_HEADER) {
                return Result.malformed("frame cut inside the UDP header");
            }
        }
        if (totalLength < ihl + transportHeader) {
            return Result.malformed("IPv4 total length too small for the transport header");
        }

        // ---- Headers are sane: read the fields through the library ----
        IPv4Packet ipPacket = (IPv4Packet) frame.getPacket(Protocol.IPv4);
        Protocol transportProtocol = (protocol == FlowKey.PROTO_TCP) ? Protocol.TCP : Protocol.UDP;
        TransportPacket tp = (TransportPacket) frame.getPacket(transportProtocol);
        if (ipPacket == null || tp == null) {
            return Result.malformed("library could not decode the headers");
        }

        FlowKey flow = new FlowKey(
                FlowKey.ipFromBytes(ipPacket.getRawSourceIP()),
                FlowKey.ipFromBytes(ipPacket.getRawDestinationIP()),
                tp.getSourcePort(), tp.getDestinationPort(), protocol);

        Buffer payloadBuffer = tp.getPayload();
        byte[] payload = (payloadBuffer == null) ? new byte[0] : payloadBuffer.getArray();

        // The IPv4 "total length" says how long the packet really is. If the frame
        // stored fewer bytes, the capture cut it (snap length). We still inspect what we
        // have, but count it as truncated.
        int expectedPayload = totalLength - ihl - transportHeader;
        boolean truncated = payload.length < expectedPayload;
        if (frame instanceof PCapPacket) {
            PCapPacket rec = (PCapPacket) frame;
            truncated |= rec.getCapturedLength() < rec.getTotalLength();
        }
        // Ethernet frames shorter than 60 bytes get padding; never treat padding as payload.
        if (payload.length > expectedPayload) {
            byte[] trimmed = new byte[expectedPayload];
            System.arraycopy(payload, 0, trimmed, 0, expectedPayload);
            payload = trimmed;
        }

        long time = frame.getArrivalTime();
        if (nano) {
            time = time / 1000L; // pkts returns nanoseconds for nanosecond files; we use microseconds
        }
        boolean tcp=protocol==FlowKey.PROTO_TCP;
        long seq=tcp?((long)u16(raw,transport+4)<<16) | u16(raw,transport+6):-1;
        int flags=tcp?raw[transport+13]&255:0;
        return Result.parsed(new Packet(index,time,flow,payload,seq,flags),truncated);
    }

    /** Reads an unsigned 16-bit big-endian number. */
    private static int u16(byte[] b, int offset) {
        return ((b[offset] & 0xFF) << 8) | (b[offset + 1] & 0xFF);
    }
}
