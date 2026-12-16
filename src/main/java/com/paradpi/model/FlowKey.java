package com.paradpi.model;

/**
 * The 5-tuple that identifies a network flow (a "connection"):
 * source IP, destination IP, source port, destination port and protocol.
 *
 * <p>IPv4 addresses are stored as a 32-bit {@code int} (for example 10.0.0.1 is
 * 0x0A000001). This is compact and fast to hash and to send over the network.
 *
 * <p>Objects of this class are immutable, so they are safe to share between threads.
 */
public final class FlowKey {

    /** IP protocol number of TCP. */
    public static final int PROTO_TCP = 6;
    /** IP protocol number of UDP. */
    public static final int PROTO_UDP = 17;

    private final int srcIp;
    private final int dstIp;
    private final int srcPort;
    private final int dstPort;
    private final int protocol;

    /**
     * Creates a flow key.
     *
     * @param srcIp    source IPv4 address as an int
     * @param dstIp    destination IPv4 address as an int
     * @param srcPort  source port 0..65535
     * @param dstPort  destination port 0..65535
     * @param protocol {@link #PROTO_TCP} or {@link #PROTO_UDP}
     */
    public FlowKey(int srcIp, int dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.protocol = protocol;
    }

    public int getSrcIp() { return srcIp; }
    public int getDstIp() { return dstIp; }
    public int getSrcPort() { return srcPort; }
    public int getDstPort() { return dstPort; }
    public int getProtocol() { return protocol; }

    /**
     * Symmetric flow hash: A→B and B→A give the SAME value, so a request and its reply
     * are handled by the same worker.
     *
     * <p>How: we put the two endpoints (ip, port) into a fixed order (smaller one first)
     * before hashing. After that the direction of the packet no longer matters.
     * The result is passed through a "mixing" function so that similar flows
     * (e.g. ports 1000 and 1001) still spread evenly over the workers.
     *
     * @return a well-mixed hash, may be negative (use Math.floorMod to pick a worker)
     */
    public int symmetricHash() {
        // Pack each endpoint into one positive 48-bit number: [32-bit ip][16-bit port].
        // "& 0xFFFFFFFFL" treats the ip as unsigned so 200.x.x.x is not negative.
        long endpointA = ((srcIp & 0xFFFFFFFFL) << 16) | srcPort;
        long endpointB = ((dstIp & 0xFFFFFFFFL) << 16) | dstPort;
        long low = Math.min(endpointA, endpointB);
        long high = Math.max(endpointA, endpointB);

        int h = 17;
        h = 31 * h + Long.hashCode(low);
        h = 31 * h + Long.hashCode(high);
        h = 31 * h + protocol;
        return mix(h);
    }

    /**
     * A second, independent hash of the same flow, used to choose a thread INSIDE a
     * rank. If we reused {@link #symmetricHash()} there, all packets that reached one
     * rank would share the same remainder and some threads would get no work.
     */
    public int secondaryHash() {
        return mix(symmetricHash() ^ 0x5BD1E995);
    }

    /**
     * MurmurHash3 "fmix32" finalizer: spreads the bits of h so that every input bit
     * influences every output bit. Simple, fast and well known.
     */
    static int mix(int h) {
        h ^= h >>> 16;
        h *= 0x85EBCA6B;
        h ^= h >>> 13;
        h *= 0xC2B2AE35;
        h ^= h >>> 16;
        return h;
    }

    /** Returns "TCP" or "UDP" (or the number for anything else). */
    public String protocolName() {
        if (protocol == PROTO_TCP) return "TCP";
        if (protocol == PROTO_UDP) return "UDP";
        return Integer.toString(protocol);
    }

    /** Converts an int IPv4 address to dotted text, e.g. 0x0A000001 → "10.0.0.1". */
    public static String ipToString(int ip) {
        return ((ip >>> 24) & 0xFF) + "." + ((ip >>> 16) & 0xFF) + "."
                + ((ip >>> 8) & 0xFF) + "." + (ip & 0xFF);
    }

    /** Converts 4 raw address bytes (network order) to an int. */
    public static int ipFromBytes(byte[] b) {
        return ((b[0] & 0xFF) << 24) | ((b[1] & 0xFF) << 16) | ((b[2] & 0xFF) << 8) | (b[3] & 0xFF);
    }

    /** Parses dotted text such as "10.0.0.1" into an int. Used by tests and the generator. */
    public static int ipFromString(String text) {
        String[] parts = text.split("\\.");
        if (parts.length != 4) {
            throw new IllegalArgumentException("Not an IPv4 address: " + text);
        }
        int ip = 0;
        for (String p : parts) {
            int v = Integer.parseInt(p);
            if (v < 0 || v > 255) {
                throw new IllegalArgumentException("Not an IPv4 address: " + text);
            }
            ip = (ip << 8) | v;
        }
        return ip;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FlowKey)) return false;
        FlowKey f = (FlowKey) o;
        return srcIp == f.srcIp && dstIp == f.dstIp && srcPort == f.srcPort
                && dstPort == f.dstPort && protocol == f.protocol;
    }

    @Override
    public int hashCode() {
        int h = srcIp;
        h = 31 * h + dstIp;
        h = 31 * h + srcPort;
        h = 31 * h + dstPort;
        h = 31 * h + protocol;
        return h;
    }

    /** Example: "10.0.0.5:51000 -> 192.168.1.10:80 TCP". */
    @Override
    public String toString() {
        return ipToString(srcIp) + ":" + srcPort + " -> " + ipToString(dstIp) + ":" + dstPort
                + " " + protocolName();
    }
}
