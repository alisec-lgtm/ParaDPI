package com.paradpi.bench;

import com.paradpi.model.Packet;
import com.paradpi.pcap.PcapReader;
import com.paradpi.pcap.ReadStats;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SyntheticPcapGeneratorTest {

    @TempDir
    Path dir;

    @Test
    void generatedFileIsReadableAndCountsMatch() throws Exception {
        SyntheticPcapGenerator.Config cfg = new SyntheticPcapGenerator.Config();
        cfg.packets = 5_000;
        cfg.flows = 200;
        cfg.maliciousPercent = 10;
        Path f = dir.resolve("gen.pcap");
        SyntheticPcapGenerator.Summary sum = SyntheticPcapGenerator.generate(f, cfg);

        assertEquals(5_000, sum.framesWritten);
        assertEquals(Files.size(f), sum.bytesWritten);
        assertTrue(sum.maliciousPackets > 100, "about 7% of packets should be malicious");

        List<Packet> packets = new ArrayList<>();
        ReadStats stats = PcapReader.read(f, packets::add);
        assertEquals(5_000, stats.framesRead.get());
        assertEquals(stats.framesRead.get(), stats.parsed.get() + stats.skipped.get() + stats.malformed.get());
        assertTrue(stats.skipped.get() > 0, "noise frames (ARP/IPv6) are skipped");
        assertTrue(stats.malformed.get() > 0, "noise frames (bad IHL) are malformed");
        assertEquals(sum.framesWritten - sum.noiseFrames, stats.parsed.get());
    }

    @Test
    void sameSeedGivesSameFile() throws Exception {
        SyntheticPcapGenerator.Config cfg = new SyntheticPcapGenerator.Config();
        cfg.packets = 500;
        Path a = dir.resolve("a.pcap");
        Path b = dir.resolve("b.pcap");
        SyntheticPcapGenerator.generate(a, cfg);
        SyntheticPcapGenerator.generate(b, cfg);
        assertArrayEquals(Files.readAllBytes(a), Files.readAllBytes(b));
    }
}
