package com.paradpi.dist;

import com.paradpi.model.Alert;
import com.paradpi.model.FlowKey;
import com.paradpi.model.Packet;
import com.paradpi.model.Rule;
import com.paradpi.rules.RuleSet;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Turns our messages into bytes and back (serialization). We use DataOutputStream /
 * DataInputStream: simple, fast, no library, and the format is easy to explain.
 *
 * <p>Every message starts with one TYPE byte:
 * <pre>
 * CONFIG : type | threads:int | queue:int | rulesLength:int | rulesText:UTF-8 bytes
 * BATCH  : type | count:int | count x PACKET
 *          PACKET = index:long | time:long | srcIp:int | dstIp:int | srcPort:u16 | dstPort:u16
 *                   | protocol:byte | payloadLength:int | payload bytes
 * END    : type                                   (no more batches)
 * RESULT : type | inspected:long | elapsedNanos:long | threads:int | threads x count:long
 *          | alertCount:int | alertCount x ALERT
 *          ALERT = index:long | time:long | srcIp:int | dstIp:int | srcPort:u16 | dstPort:u16
 *                  | protocol:byte | ruleId:int
 * ERROR  : type | message:UTF
 * SHUTDOWN: type                                  (no more jobs, MPI benchmark mode)
 * </pre>
 * All numbers are big-endian (Java's default), so ranks on different machines agree.
 * Alerts carry only the rule ID: rank 0 looks the full rule up in its own rule set.
 */
public final class Wire {

    public static final byte CONFIG = 1;
    public static final byte BATCH = 2;
    public static final byte END = 3;
    public static final byte RESULT = 4;
    public static final byte ERROR = 5;
    /** No more jobs: a worker running {@code RankWorker.serve} stops. */
    public static final byte SHUTDOWN = 6;

    /** Upper limit for one message, protects against corrupted length fields. */
    public static final int MAX_MESSAGE_BYTES = 256 * 1024 * 1024;

    private Wire() {
    }

    /** Settings rank 0 sends to every worker rank. */
    public static final class Config {
        public final int threads;
        public final int queueCapacity;
        public final String rulesText;

        public Config(int threads, int queueCapacity, String rulesText) {
            this.threads = threads;
            this.queueCapacity = queueCapacity;
            this.rulesText = rulesText;
        }
    }

    /** What a worker rank sends back. */
    public static final class Result {
        public final long inspected;
        public final long elapsedNanos;
        public final long[] perThread;
        public final List<Alert> alerts;

        public Result(long inspected, long elapsedNanos, long[] perThread, List<Alert> alerts) {
            this.inspected = inspected;
            this.elapsedNanos = elapsedNanos;
            this.perThread = perThread;
            this.alerts = alerts;
        }
    }

    /** Returns the type byte of a message. */
    public static byte typeOf(byte[] message) throws IOException {
        if (message == null || message.length == 0) {
            throw new IOException("empty message");
        }
        return message[0];
    }
