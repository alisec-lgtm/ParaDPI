package com.paradpi;

import com.paradpi.bench.SyntheticPcapGenerator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Command line behaviour: exit codes and validation. */
class MainTest {

    @TempDir
    Path dir;

    private PrintStream originalOut;
    private PrintStream originalErr;

    /** Hide the program's console output during these tests, so the build log stays readable. */
    @BeforeEach
    void silence() {
        originalOut = System.out;
        originalErr = System.err;
        PrintStream sink = new PrintStream(OutputStream.nullOutputStream());
        System.setOut(sink);
        System.setErr(sink);
    }

    @AfterEach
    void restore() {
        System.setOut(originalOut);
        System.setErr(originalErr);
    }

    @Test
    void helpAndBadArguments() {
        assertEquals(0, Main.run(new String[]{"help"}));
        assertEquals(2, Main.run(new String[]{"no-such-command"}));
        assertEquals(2, Main.run(new String[]{"inspect"}));                                   // missing options
        assertEquals(2, Main.run(new String[]{"inspect", "--pcap"}));                         // option without value
        assertEquals(2, Main.run(new String[]{"inspect", "--pcap", "a", "--rules", "b", "--threads", "0"}));
        assertEquals(2, Main.run(new String[]{"inspect", "--pcap", "a", "--rules", "b", "--threads", "x"}));
        assertEquals(2, Main.run(new String[]{"inspect", "--pcap", "a", "--rules", "b", "--tread", "4"})); // typo
        assertEquals(2, Main.run(new String[]{"generate", "--out", "x.pcap", "--packets", "0"}));
    }

    @Test
    void missingFilesGiveRuntimeError() {
        assertEquals(1, Main.run(new String[]{"inspect", "--pcap", dir.resolve("none.pcap").toString(),
                "--rules", "rules/default.rules"}));
    }

    @Test
    void generateCreatesMissingFolders() throws Exception {
        Path pcap = dir.resolve("new-folder").resolve("x.pcap");
        assertEquals(0, Main.run(new String[]{"generate", "--out", pcap.toString(), "--packets", "10"}));
        assertTrue(Files.exists(pcap));
        Path csv = dir.resolve("out-folder").resolve("alerts.csv");
        assertEquals(0, Main.run(new String[]{"inspect", "--pcap", pcap.toString(), "--rules", "rules/default.rules",
                "--csv", csv.toString(), "--show", "0"}));
        assertTrue(Files.exists(csv));
    }

    @Test
    void generateAndInspectInAllModes() throws Exception {
        Path pcap = dir.resolve("cli.pcap");
        assertEquals(0, Main.run(new String[]{"generate", "--out", pcap.toString(), "--packets", "3000", "--flows", "100"}));
        assertTrue(Files.size(pcap) > 0);
        for (String mode : new String[]{"seq", "threads", "ranks"}) {
            Path csv = dir.resolve(mode + ".csv");
            assertEquals(0, Main.run(new String[]{"inspect", "--pcap", pcap.toString(), "--rules", "rules/default.rules",
                    "--mode", mode, "--threads", "2", "--ranks", "3", "--csv", csv.toString(), "--show", "0"}));
            assertTrue(Files.readAllLines(csv).get(0).startsWith("packet_index,"));
        }
        // All three modes must write the same CSV.
        assertEquals(Files.readAllLines(dir.resolve("seq.csv")), Files.readAllLines(dir.resolve("threads.csv")));
        assertEquals(Files.readAllLines(dir.resolve("seq.csv")), Files.readAllLines(dir.resolve("ranks.csv")));
    }

    @Test
    void benchCommandWritesCsv() throws Exception {
        Path pcap = dir.resolve("bench.pcap");
        SyntheticPcapGenerator.Config cfg = new SyntheticPcapGenerator.Config();
        cfg.packets = 2000;
        SyntheticPcapGenerator.generate(pcap, cfg);
        Path csv = dir.resolve("bench.csv");
        assertEquals(0, Main.run(new String[]{"bench", "--pcap", pcap.toString(), "--rules", "rules/default.rules",
                "--threads", "1,2", "--ranks", "1,2", "--runs", "1", "--csv", csv.toString()}));
        // header + sequential + threads 1,2 + ranks 1,2
        assertEquals(6, Files.readAllLines(csv).size());
        assertTrue(Files.exists(dir.resolve("bench.txt")));
    }

    @Test
    void csvQuoting() {
        assertEquals("plain", com.paradpi.engine.Reports.csv("plain"));
        assertEquals("\"a,b\"", com.paradpi.engine.Reports.csv("a,b"));
        assertEquals("\"say \"\"hi\"\"\"", com.paradpi.engine.Reports.csv("say \"hi\""));
    }
}
