package com.paradpi.pcap;

import com.paradpi.model.FlowKey;
import com.paradpi.model.Packet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Tests for {@link PcapReader} and {@link PacketParser} using small crafted captures. */
class PcapReaderTest {

    private static final int CLIENT = FlowKey.ipFromString("10.0.0.1");
    private static final int SERVER = FlowKey.ipFromString("192.168.1.10");
    private static final long T0 = 1_700_000_000_123_456L;

    @TempDir
    Path dir;

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    /** Reads a file and returns all parsed packets. */
    private static List<Packet> readAll(Path file, ReadStats[] statsOut) throws Exception {
        List<Packet> list = new ArrayList<>();
        statsOut[0] = PcapReader.read(file, list::add);
        return list;
    }

    @Test
    void parsesValidTcpAndUdp() throws Exception {
        Path f = dir.resolve("ok.pcap");
        try (PcapWriter w = PcapWriter.create(f)) {
            w.writePacket(T0, FrameBuilder.tcp(CLIENT, SERVER, 40000, 80, 1, bytes("GET /etc/passwd")));
            w.writePacket(T0 + 1, FrameBuilder.udp(SERVER, CLIENT, 53, 5353, bytes("dns answer")));
            w.writePacket(T0 + 2, FrameBuilder.tcp(CLIENT, SERVER, 40000, 80, 2, new byte[0]));
        }
        ReadStats[] s = new ReadStats[1];
        List<Packet> packets = readAll(f, s);

        assertEquals(3, s[0].framesRead.get());
        assertEquals(3, s[0].parsed.get());
        assertEquals(0, s[0].skipped.get() + s[0].malformed.get());

        Packet tcp = packets.get(0);
        assertEquals(0, tcp.getIndex());
        assertEquals(T0, tcp.getTimestampMicros());
        assertEquals("10.0.0.1:40000 -> 192.168.1.10:80 TCP", tcp.getFlow().toString());
        assertArrayEquals(bytes("GET /etc/passwd"), tcp.getPayload());

        Packet udp = packets.get(1);
        assertEquals("192.168.1.10:53 -> 10.0.0.1:5353 UDP", udp.getFlow().toString());
        assertArrayEquals(bytes("dns answer"), udp.getPayload());

        assertEquals(0, packets.get(2).getPayload().length); // empty TCP payload (pure ACK)
    }

    @Test
    void skipsNonIpv4AndFragments() throws Exception {
        Path f = dir.resolve("skip.pcap");
        try (PcapWriter w = PcapWriter.create(f)) {
            w.writePacket(T0, FrameBuilder.arp());
            w.writePacket(T0, FrameBuilder.ipv6Udp(bytes("v6")));
            w.writePacket(T0, FrameBuilder.ipv4Fragment(CLIENT, SERVER, new byte[30]));
            w.writePacket(T0, FrameBuilder.tcp(CLIENT, SERVER, 1, 2, 0, bytes("x")));
        }
        ReadStats[] s = new ReadStats[1];
        List<Packet> packets = readAll(f, s);
        assertEquals(4, s[0].framesRead.get());
        assertEquals(3, s[0].skipped.get());
        assertEquals(1, packets.size());
        assertEquals(3, packets.get(0).getIndex(), "index counts every frame, like Wireshark's numbering");
    }

    @Test
    void countsMalformedAndTruncatedWithoutCrashing() throws Exception {
        byte[] full = FrameBuilder.tcp(CLIENT, SERVER, 40000, 80, 1, bytes("hello world payload"));
        Path f = dir.resolve("broken.pcap");
        try (PcapWriter w = PcapWriter.create(f)) {
            w.writePacket(T0, FrameBuilder.ipv4BadHeaderLength(CLIENT, SERVER));            // malformed
            w.writePacket(T0, Arrays.copyOf(full, 14 + 10), full.length);                  // cut in IP header
            w.writePacket(T0, Arrays.copyOf(full, 14 + 20 + 10), full.length);             // cut in TCP header
            w.writePacket(T0, Arrays.copyOf(full, 14 + 20 + 20 + 5), full.length);         // payload cut (snaplen)
            w.writePacket(T0, new byte[8]);                                                 // shorter than Ethernet
            w.writePacket(T0, FrameBuilder.tcp(CLIENT, SERVER, 40000, 80, 1, bytes("ok")));
            w.writeRaw(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10});                         // incomplete last record
        }
        ReadStats[] s = new ReadStats[1];
        List<Packet> packets = readAll(f, s);
        assertEquals(6, s[0].framesRead.get());
        assertEquals(2, s[0].parsed.get());
        assertEquals(1, s[0].truncated.get());
        assertEquals(5, s[0].malformed.get(), "4 broken frames + 1 incomplete record at the end");
        assertArrayEquals(bytes("hello"), packets.get(0).getPayload(), "inspect what was captured");
        assertArrayEquals(bytes("ok"), packets.get(1).getPayload());
    }

    @Test
    void ethernetPaddingIsNotTreatedAsPayload() throws Exception {
        // A real NIC pads frames to 60 bytes. A TCP ACK with no data is 54 bytes + 6 padding.
        byte[] ack = FrameBuilder.tcp(CLIENT, SERVER, 40000, 80, 1, new byte[0]);
        byte[] padded = Arrays.copyOf(ack, 60);
        Path f = dir.resolve("pad.pcap");
        try (PcapWriter w = PcapWriter.create(f)) {
            w.writePacket(T0, padded);
        }
        ReadStats[] s = new ReadStats[1];
        List<Packet> packets = readAll(f, s);
        assertEquals(0, packets.get(0).getPayload().length);
        assertEquals(0, s[0].truncated.get());
    }

    @Test
    void nanosecondFilesGiveMicroseconds() throws Exception {
        Path f = dir.resolve("nano.pcap");
        try (PcapWriter w = new PcapWriter(Files.newOutputStream(f), true, 1)) {
            w.writePacket(T0, FrameBuilder.udp(CLIENT, SERVER, 1, 53, bytes("q")));
        }
        assertTrue(PcapReader.checkFile(f).nanoseconds);
        ReadStats[] s = new ReadStats[1];
        assertEquals(T0, readAll(f, s).get(0).getTimestampMicros());
    }

    @Test
    void acceptsAllFourMagicNumbers() throws IOException {
        // 2 byte orders x 2 timestamp precisions = the 4 classic PCAP variants
        for (ByteOrder order : new ByteOrder[]{ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN}) {
            for (int magic : new int[]{0xA1B2C3D4, 0xA1B23C4D}) {
                Path f = dir.resolve("magic" + magic + order + ".pcap");
                ByteBuffer h = ByteBuffer.allocate(24).order(order);
                h.putInt(magic).putShort((short) 2).putShort((short) 4).putInt(0).putInt(0).putInt(65535).putInt(1);
                Files.write(f, h.array());
                PcapReader.Header header = PcapReader.checkFile(f);
                assertEquals(order, header.byteOrder);
                assertEquals(magic == 0xA1B23C4D, header.nanoseconds);
            }
        }
    }

    @Test
    void rejectsBadFiles() throws IOException {
        assertThrows(IOException.class, () -> PcapReader.checkFile(dir.resolve("missing.pcap")));
        assertThrows(IOException.class, () -> PcapReader.checkFile(Files.createFile(dir.resolve("empty.pcap"))));
        assertThrows(IOException.class, () -> PcapReader.checkFile(Files.write(dir.resolve("short.pcap"), new byte[10])));
        assertThrows(IOException.class, () -> PcapReader.checkFile(dir));

        Path text = Files.writeString(dir.resolve("notes.pcap"), "this is not a capture file at all!!");
        IOException e = assertThrows(IOException.class, () -> PcapReader.checkFile(text));
        assertTrue(e.getMessage().contains("magic number"));

        byte[] ng = new byte[28];
        ng[0] = 0x0A; ng[1] = 0x0D; ng[2] = 0x0D; ng[3] = 0x0A;
        e = assertThrows(IOException.class, () -> PcapReader.checkFile(Files.write(dir.resolve("x.pcapng"), ng)));
        assertTrue(e.getMessage().contains("PCAPNG"));

        Path wifi = dir.resolve("wifi.pcap");
        new PcapWriter(Files.newOutputStream(wifi), false, 105).close(); // 105 = 802.11
        e = assertThrows(IOException.class, () -> PcapReader.checkFile(wifi));
        assertTrue(e.getMessage().contains("link type"));
    }

    @Test
    void interruptionStopsReading() throws Exception {
        Path f = dir.resolve("many.pcap");
        try (PcapWriter w = PcapWriter.create(f)) {
            for (int i = 0; i < 100; i++) {
                w.writePacket(T0 + i, FrameBuilder.udp(CLIENT, SERVER, 1, 53, bytes("q" + i)));
            }
        }
        int[] seen = {0};
        assertThrows(InterruptedException.class, () -> PcapReader.read(f, p -> {
            if (++seen[0] == 10) {
                throw new InterruptedException("stop");
            }
        }));
        assertEquals(10, seen[0], "no packets delivered after the interruption");
    }
}
