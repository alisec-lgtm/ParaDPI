package com.paradpi.pcap;

import com.paradpi.model.Packet;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/**
 * Something that can deliver packets: a PCAP file, or a list already in memory.
 * The engines only depend on this interface, so they work with both.
 */
public interface PacketSource {

    /**
     * Delivers every packet to the sink, in capture order, on the calling thread.
     *
     * @param sink receives the packets
     * @return read statistics (frames, parsed, skipped, malformed, ...)
     */
    ReadStats readAll(PacketSink sink) throws IOException, InterruptedException;

    /** Short text for reports, e.g. the file name. */
    String describe();

    /** A source that reads a PCAP file with {@link PcapReader}. */
    static PacketSource ofFile(Path file) {
        return new PacketSource() {
            @Override
            public ReadStats readAll(PacketSink sink) throws IOException, InterruptedException {
                return PcapReader.read(file, sink);
            }

            @Override
            public String describe() {
                return file.getFileName().toString();
            }
        };
    }

    /**
     * A source that replays packets already in memory. Used by the benchmark, so that
     * file reading time does not hide the speed of the inspection itself.
     *
     * @param packets the packets to replay
     * @param stats   the statistics from when they were read (returned unchanged)
     */
    static PacketSource ofList(List<Packet> packets, ReadStats stats) {
        return new PacketSource() {
            @Override
            public ReadStats readAll(PacketSink sink) throws InterruptedException {
                for (Packet p : packets) {
                    sink.accept(p);
                }
                return stats;
            }

            @Override
            public String describe() {
                return packets.size() + " packets in memory";
            }
        };
    }
}
