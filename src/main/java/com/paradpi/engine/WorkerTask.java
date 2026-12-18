package com.paradpi.engine;

import com.paradpi.match.Inspector;
import com.paradpi.model.Alert;
import com.paradpi.model.Packet;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The CONSUMER side of the producer-consumer pattern. One WorkerTask runs on one
 * worker thread and owns exactly one queue.
 *
 * <p>Loop: take a packet from my queue (wait if empty) → inspect it → keep the alerts
 * in my own list. When I take the POISON packet, there is no more work: I hand my
 * alerts to the collector and finish.
 *
 * <p>No state is shared with other workers except the read-only Inspector, the
 * thread-safe collector and the AtomicLong counter, so no locks are needed while working.
 */
final class WorkerTask implements Callable<Long> {

    private final int id;
    private final java.util.concurrent.atomic.AtomicLongArray progress;
    private final BlockingQueue<Packet> queue;
    private final Inspector inspector;
    private final AlertCollector collector;
    private final AtomicLong totalInspected;
    private final AtomicReference<RuntimeException> failure;

    WorkerTask(int id, BlockingQueue<Packet> queue, Inspector inspector,
               AlertCollector collector, AtomicLong totalInspected,
               AtomicReference<RuntimeException> failure, java.util.concurrent.atomic.AtomicLongArray progress) {
        this.progress = progress;
        this.id = id;
        this.queue = queue;
        this.inspector = inspector;
        this.collector = collector;
        this.totalInspected = totalInspected;
        this.failure = failure;
    }

    /**
     * Runs until the poison pill arrives.
     *
     * @return number of packets this worker inspected
     */
    @Override
    public Long call() throws InterruptedException {
        List<Alert> myAlerts = new ArrayList<>();
        long myCount = 0;
        var session=new com.paradpi.match.Session(inspector);
        while (true) {
            Packet p = queue.take(); // blocks while the queue is empty
            if (p == Packet.POISON) {
                break; // compared by reference: POISON is one unique object
            }
            try {
                myAlerts.addAll(session.inspect(p).alerts());
            } catch (RuntimeException e) {
                // Remember the first error but KEEP TAKING packets: if this worker stopped,
                // its queue would fill up and the reader would block forever (deadlock).
                failure.compareAndSet(null, new IllegalStateException(
                        "inspection of packet " + p.getIndex() + " failed on " + this, e));
            }
            myCount++;
            if (progress != null) progress.lazySet(id, myCount);
        }
        totalInspected.addAndGet(myCount);
        collector.addAll(myAlerts);
        return myCount;
    }

    @Override
    public String toString() {
        return "worker-" + id;
    }
}
