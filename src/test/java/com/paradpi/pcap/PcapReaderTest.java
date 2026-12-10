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
import static org.junit.jupiter.api.Assertions.*;

/** Tests capture reading with small, predictable Ethernet frames. */
class PcapReaderTest {
    private static final int CLIENT = FlowKey.ipFromString("10.0.0.1");
    private static final int SERVER = FlowKey.ipFromString("192.168.1.10");
    private static final long T0 = 1_700_000_000_123_456L;

    @TempDir Path dir;

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static List<Packet> readAll(Path file, ReadStats[] statsOut) throws Exception {
        List<Packet> packets = new ArrayList<>();
        statsOut[0] = PcapReader.read(file, packets::add);
        return packets;
    }

    @Test
    void parsesValidTcpAndUdp() throws Exception {
        Path f = dir.resolve("ok.pcap");
        try (PcapWriter writer = PcapWriter.create(f)) {
            writer.writePacket(T0, FrameBuilder.tcp(CLIENT, SERVER, 40000, 80, 1, bytes("GET /etc/passwd")));
            writer.writePacket(T0 + 1, FrameBuilder.udp(SERVER, CLIENT, 53, 5353, bytes("dns answer")));
            writer.writePacket(T0 + 2, FrameBuilder.tcp(CLIENT, SERVER, 40000, 80, 2, new byte[0]));
        }
        ReadStats[] stats = new ReadStats[1];
        List<Packet> packets = readAll(f, stats);
        assertEquals(3, stats[0].framesRead.get());
        assertEquals(3, stats[0].parsed.get());
        assertEquals(0, stats[0].skipped.get() + stats[0].malformed.get());
        assertEquals(0, packets.get(0).getIndex());
        assertEquals(T0, packets.get(0).getTimestampMicros());
        assertEquals("10.0.0.1:40000 -> 192.168.1.10:80 TCP", packets.get(0).getFlow().toString());
        assertArrayEquals(bytes("GET /etc/passwd"), packets.get(0).getPayload());
        assertEquals("192.168.1.10:53 -> 10.0.0.1:5353 UDP", packets.get(1).getFlow().toString());
        assertArrayEquals(bytes("dns answer"), packets.get(1).getPayload());
        assertEquals(0, packets.get(2).getPayload().length);
    }

    @Test
    void skipsNonIpv4AndFragments() throws Exception {
        Path f = dir.resolve("skip.pcap");
        try (PcapWriter writer = PcapWriter.create(f)) {
            writer.writePacket(T0, FrameBuilder.arp());
            writer.writePacket(T0, FrameBuilder.ipv6Udp(bytes("v6")));
            writer.writePacket(T0, FrameBuilder.ipv4Fragment(CLIENT, SERVER, new byte[30]));
            writer.writePacket(T0, FrameBuilder.tcp(CLIENT, SERVER, 1, 2, 0, bytes("x")));
        }
        ReadStats[] stats = new ReadStats[1];
        List<Packet> packets = readAll(f, stats);
        assertEquals(4, stats[0].framesRead.get());
        assertEquals(3, stats[0].skipped.get());
        assertEquals(1, packets.size());
        assertEquals(3, packets.get(0).getIndex());
    }

    @Test
    void countsMalformedAndTruncatedWithoutCrashing() throws Exception {
        byte[] full = FrameBuilder.tcp(CLIENT, SERVER, 40000, 80, 1, bytes("hello world payload"));
        Path f = dir.resolve("broken.pcap");
        try (PcapWriter writer = PcapWriter.create(f)) {
            writer.writePacket(T0, FrameBuilder.ipv4BadHeaderLength(CLIENT, SERVER));
            writer.writePacket(T0, Arrays.copyOf(full, 14 + 10), full.length);
            writer.writePacket(T0, Arrays.copyOf(full, 14 + 20 + 10), full.length);
            writer.writePacket(T0, Arrays.copyOf(full, 14 + 20 + 20 + 5), full.length);
            writer.writePacket(T0, new byte[8]);
            writer.writePacket(T0, FrameBuilder.tcp(CLIENT, SERVER, 40000, 80, 1, bytes("ok")));
            writer.writeRaw(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10});
        }
        ReadStats[] stats = new ReadStats[1];
        List<Packet> packets = readAll(f, stats);
        assertEquals(6, stats[0].framesRead.get());
        assertEquals(2, stats[0].parsed.get());
        assertEquals(1, stats[0].truncated.get());
        assertEquals(5, stats[0].malformed.get());
        assertArrayEquals(bytes("hello"), packets.get(0).getPayload());
        assertArrayEquals(bytes("ok"), packets.get(1).getPayload());
    }

    @Test
    void ethernetPaddingIsNotTreatedAsPayload() throws Exception {
        byte[] ack = FrameBuilder.tcp(CLIENT, SERVER, 40000, 80, 1, new byte[0]);
        Path f = dir.resolve("pad.pcap");
        try (PcapWriter writer = PcapWriter.create(f)) {
            writer.writePacket(T0, Arrays.copyOf(ack, 60));
        }
        ReadStats[] stats = new ReadStats[1];
        List<Packet> packets = readAll(f, stats);
        assertEquals(0, packets.get(0).getPayload().length);
        assertEquals(0, stats[0].truncated.get());
    }

    @Test
    void nanosecondFilesGiveMicroseconds() throws Exception {
        Path f = dir.resolve("nano.pcap");
        try (PcapWriter writer = new PcapWriter(Files.newOutputStream(f), true, 1)) {
            writer.writePacket(T0, FrameBuilder.udp(CLIENT, SERVER, 1, 53, bytes("q")));
        }
        assertTrue(PcapReader.checkFile(f).nanoseconds);
        ReadStats[] stats = new ReadStats[1];
        assertEquals(T0, readAll(f, stats).get(0).getTimestampMicros());
    }

    @Test
    void acceptsAllFourMagicNumbers() throws IOException {
        for (ByteOrder order : new ByteOrder[]{ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN}) {
            for (int magic : new int[]{0xA1B2C3D4, 0xA1B23C4D}) {
                Path f = dir.resolve("magic" + magic + order + ".pcap");
                ByteBuffer header = ByteBuffer.allocate(24).order(order);
                header.putInt(magic).putShort((short) 2).putShort((short) 4)
                        .putInt(0).putInt(0).putInt(65535).putInt(1);
                Files.write(f, header.array());
                PcapReader.Header parsed = PcapReader.checkFile(f);
                assertEquals(order, parsed.byteOrder);
                assertEquals(magic == 0xA1B23C4D, parsed.nanoseconds);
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
        new PcapWriter(Files.newOutputStream(wifi), false, 105).close();
        e = assertThrows(IOException.class, () -> PcapReader.checkFile(wifi));
        assertTrue(e.getMessage().contains("link type"));
    }

    @Test
    void interruptionStopsReading() throws Exception {
        Path f = dir.resolve("many.pcap");
        try (PcapWriter writer = PcapWriter.create(f)) {
            for (int i = 0; i < 100; i++) {
                writer.writePacket(T0 + i, FrameBuilder.udp(CLIENT, SERVER, 1, 53, bytes("q" + i)));
            }
        }
        int[] seen = {0};
        assertThrows(InterruptedException.class, () -> PcapReader.read(f, packet -> {
            if (++seen[0] == 10) throw new InterruptedException("stop");
        }));
        assertEquals(10, seen[0]);
    }
}
