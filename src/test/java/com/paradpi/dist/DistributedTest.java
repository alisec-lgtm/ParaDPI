package com.paradpi.dist;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@Timeout(10)
class DistributedTest {
    @Test
    void invalidWorldSizeIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> LocalTransport.createWorld(0));
    }

    @Test
    void negativeWorldSize() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> LocalTransport.createWorld(-1));
    }

    @Test
    void singleRankWorld() throws Exception {
        Transport rank = LocalTransport.createWorld(1).get(0);
        assertEquals(0, rank.rank());
        assertEquals(1, rank.size());
    }

    @Test
    void rankNumbering() throws Exception {
        List<Transport> world = LocalTransport.createWorld(4);
        assertEquals(4, world.size());
        for (int i = 0; i < world.size(); i++) {
            assertEquals(i, world.get(i).rank());
            assertEquals(4, world.get(i).size());
        }
    }

    @Test
    void transportName() throws Exception {
        assertEquals("local", LocalTransport.createWorld(1).get(0).name());
    }

    @Test
    void binaryDelivery() throws Exception {
        List<Transport> world = LocalTransport.createWorld(2);
        byte[] data = {0, 1, (byte) 255};
        world.get(0).send(1, data);
        assertArrayEquals(data, world.get(1).receive(0));
    }

    @Test
    void emptyDelivery() throws Exception {
        List<Transport> world = LocalTransport.createWorld(2);
        world.get(0).send(1, new byte[0]);
        assertArrayEquals(new byte[0], world.get(1).receive(0));
    }

    @Test
    void fifoDelivery() throws Exception {
        List<Transport> world = LocalTransport.createWorld(2);
        world.get(0).send(1, new byte[]{1});
        world.get(0).send(1, new byte[]{2});
        assertArrayEquals(new byte[]{1}, world.get(1).receive(0));
        assertArrayEquals(new byte[]{2}, world.get(1).receive(0));
    }

    @Test
    void bidirectionalDelivery() throws Exception {
        List<Transport> world = LocalTransport.createWorld(2);
        world.get(0).send(1, new byte[]{1});
        world.get(1).send(0, new byte[]{2});
        assertArrayEquals(new byte[]{2}, world.get(0).receive(1));
        assertArrayEquals(new byte[]{1}, world.get(1).receive(0));
    }

    @Test
    void senderIsolation() throws Exception {
        List<Transport> world = LocalTransport.createWorld(3);
        world.get(1).send(0, new byte[]{1});
        world.get(2).send(0, new byte[]{2});
        assertArrayEquals(new byte[]{2}, world.get(0).receive(2));
        assertArrayEquals(new byte[]{1}, world.get(0).receive(1));
    }

    @Test
    void invalidDestination() throws Exception {
        Transport rank = LocalTransport.createWorld(2).get(0);
        assertThrows(IllegalArgumentException.class, () -> rank.send(2, new byte[0]));
        assertThrows(IllegalArgumentException.class, () -> rank.send(-1, new byte[0]));
    }

    @Test
    void invalidSource() throws Exception {
        Transport rank = LocalTransport.createWorld(2).get(0);
        assertThrows(IllegalArgumentException.class, () -> rank.receive(2));
        assertThrows(IllegalArgumentException.class, () -> rank.receive(-1));
    }

    @Test
    void selfCommunication() throws Exception {
        Transport rank = LocalTransport.createWorld(2).get(0);
        assertThrows(IllegalArgumentException.class, () -> rank.send(0, new byte[0]));
        assertThrows(IllegalArgumentException.class, () -> rank.receive(0));
    }

    @Test
    void endMarker() throws Exception {
        assertArrayEquals(new byte[]{Wire.END}, Wire.encodeEnd());
        assertEquals(Wire.END, Wire.typeOf(Wire.encodeEnd()));
    }

    @Test
    void shutdownMarker() throws Exception {
        assertArrayEquals(new byte[]{Wire.SHUTDOWN}, Wire.encodeShutdown());
        assertEquals(Wire.SHUTDOWN, Wire.typeOf(Wire.encodeShutdown()));
    }

    @Test
    void emptyWireMessage() throws Exception {
        assertThrows(java.io.IOException.class, () -> Wire.typeOf(null));
        assertThrows(java.io.IOException.class, () -> Wire.typeOf(new byte[0]));
    }

    @Test
    void errorRoundTrip() throws Exception {
        assertEquals("worker failed", Wire.decodeError(Wire.encodeError("worker failed")));
    }

    @Test
    void nullError() throws Exception {
        assertEquals("unknown error", Wire.decodeError(Wire.encodeError(null)));
    }

    @Test
    void wrongMessageType() throws Exception {
        assertThrows(java.io.IOException.class, () -> Wire.decodeError(Wire.encodeEnd()));
    }

    @Test
    void configRoundTrip() throws Exception {
        Wire.Config config = Wire.decodeConfig(Wire.encodeConfig(new Wire.Config(4, 32, "rules")));
        assertEquals(4, config.threads);
        assertEquals(32, config.queueCapacity);
        assertEquals("rules", config.rulesText);
    }

    @Test
    void truncatedConfig() {
        assertThrows(java.io.IOException.class, () -> Wire.decodeConfig(new byte[]{Wire.CONFIG}));
    }

    @Test
    void emptyBatch() throws Exception {
        assertTrue(Wire.decodeBatch(Wire.encodeBatch(List.of())).isEmpty());
    }

    @Test
    void unicodeConfig() throws Exception {
        assertEquals("é漢", Wire.decodeConfig(Wire.encodeConfig(new Wire.Config(1, 1, "é漢"))).rulesText);
    }

    @Test
    void emptyRules() throws Exception {
        assertEquals("", Wire.decodeConfig(Wire.encodeConfig(new Wire.Config(1, 1, ""))).rulesText);
    }

    @Test
    void emptyError() throws Exception {
        assertEquals("", Wire.decodeError(Wire.encodeError("")));
    }

    @Test
    void unicodeError() throws Exception {
        assertEquals("é漢", Wire.decodeError(Wire.encodeError("é漢")));
    }

    @Test
    void truncatedBatch() throws Exception {
        assertThrows(java.io.IOException.class, () -> Wire.decodeBatch(new byte[]{Wire.BATCH}));
    }

    @Test
    void negativeBatchCount() throws Exception {
        assertThrows(java.io.IOException.class, () -> Wire.decodeBatch(new byte[]{Wire.BATCH, -1, -1, -1, -1}));
    }

    @Test
    void wrongBatchType() throws Exception {
        assertThrows(java.io.IOException.class, () -> Wire.decodeBatch(Wire.encodeShutdown()));
        assertThrows(java.io.IOException.class, () -> Wire.decodeBatch(Wire.encodeEnd()));
    }

    @Test
    void wrongConfigType() throws Exception {
        assertThrows(java.io.IOException.class, () -> Wire.decodeConfig(Wire.encodeError("error")));
    }

    @Test
    void truncatedError() throws Exception {
        assertThrows(java.io.IOException.class, () -> Wire.decodeError(new byte[]{Wire.ERROR}));
    }
}
