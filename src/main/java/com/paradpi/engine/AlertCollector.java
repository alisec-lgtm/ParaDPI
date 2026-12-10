package com.paradpi.engine;

import com.paradpi.model.Alert;

import java.util.ArrayList;
import java.util.List;

/**
 * Thread-safe place where workers drop their alerts.
 *
 * <p>To keep lock contention low, a worker does NOT call this for every alert. It keeps
 * its own private list while working and hands the whole list over once, when it
 * finishes. So the lock is taken only once per worker.
 */
public final class AlertCollector {

    private final List<Alert> alerts = new ArrayList<>();

    /** Adds a worker's alerts. Safe to call from many threads at the same time. */
    public synchronized void addAll(List<Alert> workerAlerts) {
        alerts.addAll(workerAlerts);
    }

    /**
     * Returns all collected alerts, sorted by (packet index, rule id). Sorting makes the
     * output independent of thread timing, so it can be compared with the baseline.
     */
    public synchronized List<Alert> sortedAlerts() {
        List<Alert> copy = new ArrayList<>(alerts);
        copy.sort(Alert.ORDER);
        return copy;
    }
}
