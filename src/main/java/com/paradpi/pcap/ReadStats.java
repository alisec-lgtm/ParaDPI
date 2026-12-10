package com.paradpi.pcap;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Counters filled while reading a capture. AtomicLong is used so another thread
 * (for example the GUI) can safely look at the numbers while reading is in progress.
 */
public final class ReadStats {

    /** Every frame found in the file. */
    public final AtomicLong framesRead = new AtomicLong();
    /** Frames that became an IPv4 TCP/UDP {@code Packet} and were handed to the engine. */
    public final AtomicLong parsed = new AtomicLong();
    /** Valid frames we do not handle (ARP, IPv6, VLAN, ICMP, IP fragments, ...). */
    public final AtomicLong skipped = new AtomicLong();
    /** Broken frames (bad header lengths, cut inside a header, broken record at end of file). */
    public final AtomicLong malformed = new AtomicLong();
    /** Parsed packets whose payload was cut short by the capture (snap length). Subset of parsed. */
    public final AtomicLong truncated = new AtomicLong();
    /** Total payload bytes of the parsed packets. */
    public final AtomicLong payloadBytes = new AtomicLong();

    /** Copies all counters from another object (used when results come from another rank). */
    public void addAll(ReadStats other) {
        framesRead.addAndGet(other.framesRead.get());
        parsed.addAndGet(other.parsed.get());
        skipped.addAndGet(other.skipped.get());
        malformed.addAndGet(other.malformed.get());
        truncated.addAndGet(other.truncated.get());
        payloadBytes.addAndGet(other.payloadBytes.get());
    }

    @Override
    public String toString() {
        return "frames=" + framesRead.get() + " parsed=" + parsed.get() + " skipped=" + skipped.get()
                + " malformed=" + malformed.get() + " truncated=" + truncated.get();
    }
}
