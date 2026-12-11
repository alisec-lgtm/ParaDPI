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
}
