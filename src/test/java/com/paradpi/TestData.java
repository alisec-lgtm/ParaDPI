package com.paradpi;

import com.paradpi.model.FlowKey;
import com.paradpi.model.Packet;

import java.nio.charset.StandardCharsets;

/** Small helpers shared by the tests. */
public final class TestData {

    private TestData() {
    }

    /** A TCP flow 10.0.0.1:40000 → 192.168.1.10:dstPort. */
    public static FlowKey tcp(int dstPort) {
        return new FlowKey(FlowKey.ipFromString("10.0.0.1"), FlowKey.ipFromString("192.168.1.10"),
                40000, dstPort, FlowKey.PROTO_TCP);
    }

    /** A UDP flow 10.0.0.1:40000 → 192.168.1.10:dstPort. */
    public static FlowKey udp(int dstPort) {
        return new FlowKey(FlowKey.ipFromString("10.0.0.1"), FlowKey.ipFromString("192.168.1.10"),
                40000, dstPort, FlowKey.PROTO_UDP);
    }

    /** A packet with the given flow and text payload. */
    public static Packet packet(long index, FlowKey flow, String payload) {
        return new Packet(index, 1_700_000_000_000_000L + index, flow,
                payload.getBytes(StandardCharsets.ISO_8859_1));
    }
}
