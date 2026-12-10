package com.paradpi.model;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.Objects;

/**
 * An alert: rule {@code rule} matched packet number {@code packetIndex}.
 *
 * <p>Two alerts are "equal" when they are for the same packet and the same rule.
 * Alerts are sorted by packet index, then rule id. Because the packet index comes from
 * the capture file, every engine (1 thread, 8 threads, 4 ranks, ...) produces the same
 * sorted list. That is how we check correctness.
 */
public final class Alert implements Comparable<Alert> {

    /** Sort order: packet index first, then rule id. */
    public static final Comparator<Alert> ORDER =
            Comparator.comparingLong(Alert::getPacketIndex).thenComparingInt(a -> a.getRule().getId());

    private static final DateTimeFormatter TIME_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSSSSS").withZone(ZoneOffset.UTC);

    private final long packetIndex;
    private final long timestampMicros;
    private final FlowKey flow;
    private final Rule rule;

    /**
     * @param packetIndex     index of the packet in the capture
     * @param timestampMicros packet capture time (microseconds since epoch, UTC)
     * @param flow            the packet's 5-tuple
     * @param rule            the rule that matched
     */
    public Alert(long packetIndex, long timestampMicros, FlowKey flow, Rule rule) {
        this.packetIndex = packetIndex;
        this.timestampMicros = timestampMicros;
        this.flow = flow;
        this.rule = rule;
    }

    public long getPacketIndex() { return packetIndex; }
    public long getTimestampMicros() { return timestampMicros; }
    public FlowKey getFlow() { return flow; }
    public Rule getRule() { return rule; }

    /** Capture time as readable UTC text, e.g. "2026-12-07 10:15:00.000123". */
    public String formattedTime() {
        Instant t = Instant.ofEpochSecond(timestampMicros / 1_000_000L, (timestampMicros % 1_000_000L) * 1000L);
        return TIME_FORMAT.format(t);
    }

    @Override
    public int compareTo(Alert other) {
        return ORDER.compare(this, other);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Alert)) return false;
        Alert a = (Alert) o;
        return packetIndex == a.packetIndex && rule.getId() == a.rule.getId();
    }

    @Override
    public int hashCode() {
        return Objects.hash(packetIndex, rule.getId());
    }

    @Override
    public String toString() {
        return "[" + rule.getSeverity() + "] packet " + packetIndex + " " + flow
                + " rule " + rule.getId() + ": " + rule.getDescription();
    }
}
