package com.paradpi.model;

/**
 * One parsed IPv4 TCP or UDP packet: where it came from, where it goes, and its payload
 * (the application data after the TCP/UDP header). This is the unit of work that the
 * engine hands to worker threads.
 *
 * <p>Immutable after construction, so it can be passed between threads safely.
 * (The payload array is not copied for speed; by convention nobody modifies it.)
 */
public final class Packet {

    /**
     * Special marker object ("poison pill"). A worker that takes it from its queue
     * knows there is no more work and stops. It is never inspected.
     */
    public static final Packet POISON = new Packet(-1, 0, new FlowKey(0, 0, 0, 0, 0), new byte[0]);

    private final long index;
    private final long timestampMicros;
    private final FlowKey flow;
    private final byte[] payload;
    private final long sequence;
    private final int flags;
    public long sequence(){return sequence;}
    public int flags(){return flags;}

    /**
     * @param index           position of the packet in the capture file (0, 1, 2, ...).
     *                        Used to sort alerts so all engines produce the same order.
     * @param timestampMicros capture time in microseconds since 1970-01-01 (UTC)
     * @param flow            the 5-tuple of the packet
     * @param payload         application payload bytes (may be empty, never null)
     */
    public Packet(long index, long timestampMicros, FlowKey flow, byte[] payload) {
        this(index,timestampMicros,flow,payload,-1,0);
    }

    public Packet(long index,long timestampMicros,FlowKey flow,byte[] payload,long sequence,int flags){
        this.sequence=sequence;
        this.flags=flags;
        this.index = index;
        this.timestampMicros = timestampMicros;
        this.flow = flow;
        this.payload = (payload == null) ? new byte[0] : payload;
    }

    public long getIndex() { return index; }
    public long getTimestampMicros() { return timestampMicros; }
    public FlowKey getFlow() { return flow; }
    public byte[] getPayload() { return payload; }

    @Override
    public String toString() {
        return "Packet#" + index + " " + flow + " payload=" + payload.length + "B";
    }
}
