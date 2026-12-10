package com.paradpi.engine;

import com.paradpi.model.Alert;
import com.paradpi.model.FlowKey;
import com.paradpi.pcap.ReadStats;
import com.paradpi.rules.RuleSet;

import java.io.IOException;
import java.io.PrintStream;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/** Prints run summaries and writes alerts to CSV (hand-written, no library needed). */
public final class Reports {

    private Reports() {
    }

    /**
     * Prints a human readable summary of a run.
     *
     * @param out        where to print (System.out)
     * @param rules      the loaded rule set (for loaded/rejected counts)
     * @param result     the engine result
     * @param maxAlerts  how many alerts to list (the rest are only counted)
     */
    public static void printSummary(PrintStream out, RuleSet rules, EngineResult result, int maxAlerts) {
        ReadStats s = result.getReadStats();
        out.println("================ ParaDPI report ================");
        out.printf(Locale.ROOT, "Mode              : %s%n", result.getMode());
        out.printf(Locale.ROOT, "Rules             : %d loaded, %d rejected%n", rules.loadedCount(), rules.rejectedCount());
        out.printf(Locale.ROOT, "Frames read       : %d%n", s.framesRead.get());
        out.printf(Locale.ROOT, "  parsed (IPv4)   : %d   (truncated payload: %d)%n", s.parsed.get(), s.truncated.get());
        out.printf(Locale.ROOT, "  skipped         : %d   (ARP, IPv6, ICMP, fragments, ...)%n", s.skipped.get());
        out.printf(Locale.ROOT, "  malformed       : %d%n", s.malformed.get());
        out.printf(Locale.ROOT, "Packets inspected : %d%n", result.getPacketsInspected());
        out.printf(Locale.ROOT, "Alerts            : %d%n", result.getAlerts().size());
        out.printf(Locale.ROOT, "Elapsed           : %.1f ms%n", result.elapsedMillis());
        out.printf(Locale.ROOT, "Throughput        : %,.0f packets/s%n", result.packetsPerSecond());
        long[] perWorker = result.getPacketsPerWorker();
        if (perWorker.length > 1) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < perWorker.length; i++) {
                sb.append(i == 0 ? "" : ", ").append(perWorker[i]);
            }
