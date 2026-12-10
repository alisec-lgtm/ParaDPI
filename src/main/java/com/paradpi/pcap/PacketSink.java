package com.paradpi.pcap;

import com.paradpi.model.Packet;

/**
 * Receives packets one by one from a {@link PacketSource}. The engines implement this
 * to put packets into their worker queues. It may block (for example when a queue is
 * full), so it can throw {@link InterruptedException}.
 */
@FunctionalInterface
public interface PacketSink {

    /**
     * Accepts the next packet.
     *
     * @throws InterruptedException if the thread was interrupted while waiting
     */
    void accept(Packet packet) throws InterruptedException;
}
