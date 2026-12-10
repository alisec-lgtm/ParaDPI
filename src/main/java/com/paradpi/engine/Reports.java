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
            out.println("Packets per worker: " + sb);
        }
        List<Alert> alerts = result.getAlerts();
        // maxAlerts 0 means "do not list alerts here" (the GUI shows them in its table).
        if (!alerts.isEmpty() && maxAlerts > 0) {
            out.println("------------------------------------------------");
            int n = Math.min(maxAlerts, alerts.size());
            for (int i = 0; i < n; i++) {
                out.println(alerts.get(i));
            }
            if (alerts.size() > n) {
                out.println("... and " + (alerts.size() - n) + " more (use --csv to save all)");
            }
        }
        out.println("================================================");
    }

    /**
     * Writes all alerts to a CSV file with a header row.
     * Columns: packet_index,time_utc,src_ip,src_port,dst_ip,dst_port,protocol,rule_id,severity,description
     */
    public static void writeAlertsCsv(Path file, List<Alert> alerts) throws IOException {
        if (file.toAbsolutePath().getParent() != null) {
            Files.createDirectories(file.toAbsolutePath().getParent());
        }
        try (Writer w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            w.write("packet_index,time_utc,src_ip,src_port,dst_ip,dst_port,protocol,rule_id,severity,description\n");
            for (Alert a : alerts) {
                w.write(a.getPacketIndex() + "," + a.formattedTime() + ","
                        + FlowKey.ipToString(a.getFlow().getSrcIp()) + "," + a.getFlow().getSrcPort() + ","
                        + FlowKey.ipToString(a.getFlow().getDstIp()) + "," + a.getFlow().getDstPort() + ","
                        + a.getFlow().protocolName() + "," + a.getRule().getId() + ","
                        + a.getRule().getSeverity() + "," + csv(a.getRule().getDescription()) + "\n");
            }
        }
    }

    /**
     * Quotes a CSV field if needed: fields with a comma, quote or newline are wrapped in
     * double quotes, and quotes inside are doubled (RFC 4180).
     */
    public static String csv(String field) {
        if (field.contains(",") || field.contains("\"") || field.contains("\n") || field.contains("\r")) {
            return "\"" + field.replace("\"", "\"\"") + "\"";
        }
        return field;
    }
}
