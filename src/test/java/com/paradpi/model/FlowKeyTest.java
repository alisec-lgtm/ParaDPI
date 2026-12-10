package com.paradpi.model;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FlowKeyTest {

    @Test
    void hashIsSymmetric() {
        Random rnd = new Random(42);
        for (int i = 0; i < 10_000; i++) {
            int a = rnd.nextInt();
            int b = rnd.nextInt();
            int pa = rnd.nextInt(65536);
            int pb = rnd.nextInt(65536);
            int proto = rnd.nextBoolean() ? FlowKey.PROTO_TCP : FlowKey.PROTO_UDP;
            FlowKey forward = new FlowKey(a, b, pa, pb, proto);
            FlowKey reverse = new FlowKey(b, a, pb, pa, proto);
            assertEquals(forward.symmetricHash(), reverse.symmetricHash());
            assertEquals(forward.secondaryHash(), reverse.secondaryHash());
        }
    }

    @Test
    void hashDependsOnProtocolAndPorts() {
        int a = FlowKey.ipFromString("10.0.0.1");
        int b = FlowKey.ipFromString("10.0.0.2");
        assertNotEquals(new FlowKey(a, b, 1000, 80, 6).symmetricHash(),
                new FlowKey(a, b, 1000, 80, 17).symmetricHash());
        assertNotEquals(new FlowKey(a, b, 1000, 80, 6).symmetricHash(),
                new FlowKey(a, b, 1001, 80, 6).symmetricHash());
    }

    @Test
    void sameIpDifferentPortsIsHandled() {
        // Endpoints with the same IP: order must be decided by the port.
        int ip = FlowKey.ipFromString("127.0.0.1");
        assertEquals(new FlowKey(ip, ip, 5000, 80, 6).symmetricHash(),
                new FlowKey(ip, ip, 80, 5000, 6).symmetricHash());
    }

    @Test
    void hashSpreadsFlowsEvenlyOverWorkers() {
        int workers = 8;
        int[] counts = new int[workers];
        int client = FlowKey.ipFromString("10.0.0.1");
        int server = FlowKey.ipFromString("192.168.1.10");
        int flows = 80_000;
        for (int port = 0; port < flows; port++) {
            FlowKey f = new FlowKey(client, server, 1024 + (port % 60000), 80 + port / 60000, 6);
            counts[Math.floorMod(f.symmetricHash(), workers)]++;
        }
        for (int c : counts) {
            // each worker should get roughly flows/workers = 10000 (allow +-10%)
            assertTrue(c > 9_000 && c < 11_000, "unbalanced: " + c);
        }
    }

    @Test
    void ipConversions() {
        int ip = FlowKey.ipFromString("200.1.2.3");
        assertEquals("200.1.2.3", FlowKey.ipToString(ip));
        assertEquals(ip, FlowKey.ipFromBytes(new byte[]{(byte) 200, 1, 2, 3}));
        assertEquals("10.0.0.5:51000 -> 192.168.1.10:80 TCP",
                new FlowKey(FlowKey.ipFromString("10.0.0.5"), FlowKey.ipFromString("192.168.1.10"),
                        51000, 80, FlowKey.PROTO_TCP).toString());
    }

    @Test
    void distinctFlowsMostlyGetDistinctHashes() {
        Set<Integer> seen = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            seen.add(new FlowKey(i, 99, 1, 2, 6).symmetricHash());
        }
        assertTrue(seen.size() > 990);
    }
}
