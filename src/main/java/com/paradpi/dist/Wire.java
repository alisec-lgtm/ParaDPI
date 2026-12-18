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
 *                   | protocol:byte | sequence:long | flags:byte | payloadLength:int | payload bytes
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
    public static final byte BATCH = 7; // V3 includes TCP sequence numbers and flags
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

    // ------------------------------------------------------------------ CONFIG

    public static byte[] encodeConfig(Config c) {
        return build(out -> {
            out.writeByte(CONFIG);
            out.writeInt(c.threads);
            out.writeInt(c.queueCapacity);
            byte[] text = c.rulesText.getBytes(StandardCharsets.UTF_8);
            out.writeInt(text.length);
            out.write(text);
        });
    }

    public static Config decodeConfig(byte[] msg) throws IOException {
        DataInputStream in = open(msg, CONFIG);
        int threads = in.readInt();
        int queue = in.readInt();
        byte[] text = new byte[checkedLength(in.readInt())];
        in.readFully(text);
        return new Config(threads, queue, new String(text, StandardCharsets.UTF_8));
    }

    // ------------------------------------------------------------------ BATCH

    public static byte[] encodeBatch(List<Packet> packets) {
        return build(out -> {
            out.writeByte(BATCH);
            out.writeInt(packets.size());
            for (Packet p : packets) {
                out.writeLong(p.getIndex());
                out.writeLong(p.getTimestampMicros());
                writeFlow(out, p.getFlow());
                out.writeLong(p.sequence());
                out.writeByte(p.flags());
                out.writeInt(p.getPayload().length);
                out.write(p.getPayload());
            }
        });
    }

    public static List<Packet> decodeBatch(byte[] msg) throws IOException {
        DataInputStream in = open(msg, BATCH);
        int count = checkedLength(in.readInt());
        List<Packet> packets = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            long index = in.readLong();
            long time = in.readLong();
            FlowKey flow = readFlow(in);
            long sequence=in.readLong();
            int flags=in.readUnsignedByte();
            byte[] payload = new byte[checkedLength(in.readInt())];
            in.readFully(payload);
            packets.add(new Packet(index,time,flow,payload,sequence,flags));
        }
        return packets;
    }

    // ------------------------------------------------------------------ END / ERROR

    public static byte[] encodeEnd() {
        return new byte[]{END};
    }

    public static byte[] encodeShutdown() {
        return new byte[]{SHUTDOWN};
    }

    public static byte[] encodeError(String message) {
        return build(out -> {
            out.writeByte(ERROR);
            out.writeUTF(message == null ? "unknown error" : message);
        });
    }

    public static String decodeError(byte[] msg) throws IOException {
        return open(msg, ERROR).readUTF();
    }

    // ------------------------------------------------------------------ RESULT

    public static byte[] encodeResult(Result r) {
        return build(out -> {
            out.writeByte(RESULT);
            out.writeLong(r.inspected);
            out.writeLong(r.elapsedNanos);
            out.writeInt(r.perThread.length);
            for (long n : r.perThread) {
                out.writeLong(n);
            }
            out.writeInt(r.alerts.size());
            for (Alert a : r.alerts) {
                out.writeLong(a.getPacketIndex());
                out.writeLong(a.getTimestampMicros());
                writeFlow(out, a.getFlow());
                out.writeInt(a.getRule().getId());
            }
        });
    }

    /**
     * Decodes a result. Rule IDs are turned back into full rules using {@code rules}.
     *
     * @throws IOException if a rule ID is unknown (the ranks used different rules)
     */
    public static Result decodeResult(byte[] msg, RuleSet rules) throws IOException {
        DataInputStream in = open(msg, RESULT);
        long inspected = in.readLong();
        long elapsed = in.readLong();
        long[] perThread = new long[checkedLength(in.readInt())];
        for (int i = 0; i < perThread.length; i++) {
            perThread[i] = in.readLong();
        }
        int count = checkedLength(in.readInt());
        List<Alert> alerts = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            long index = in.readLong();
            long time = in.readLong();
            FlowKey flow = readFlow(in);
            int ruleId = in.readInt();
            Rule rule = rules.byId(ruleId);
            if (rule == null) {
                throw new IOException("worker reported unknown rule id " + ruleId);
            }
            alerts.add(new Alert(index, time, flow, rule));
        }
        return new Result(inspected, elapsed, perThread, alerts);
    }

    // ------------------------------------------------------------------ helpers

    private static void writeFlow(DataOutputStream out, FlowKey f) throws IOException {
        out.writeInt(f.getSrcIp());
        out.writeInt(f.getDstIp());
        out.writeShort(f.getSrcPort()); // written as 16 bits; read back unsigned
        out.writeShort(f.getDstPort());
        out.writeByte(f.getProtocol());
    }

    private static FlowKey readFlow(DataInputStream in) throws IOException {
        int src = in.readInt();
        int dst = in.readInt();
        int sp = in.readUnsignedShort();
        int dp = in.readUnsignedShort();
        int proto = in.readUnsignedByte();
        return new FlowKey(src, dst, sp, dp, proto);
    }

    private static int checkedLength(int n) throws IOException {
        if (n < 0 || n > MAX_MESSAGE_BYTES) {
            throw new IOException("corrupted message (length " + n + ")");
        }
        return n;
    }

    private static DataInputStream open(byte[] msg, byte expectedType) throws IOException {
        if (typeOf(msg) != expectedType) {
            throw new IOException("expected message type " + expectedType + " but got " + msg[0]);
        }
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(msg));
        in.readByte(); // skip the type
        return in;
    }

    /** Something that writes into a DataOutputStream. */
    private interface Body {
        void write(DataOutputStream out) throws IOException;
    }

    private static byte[] build(Body body) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            body.write(out);
            out.flush();
            return bytes.toByteArray();
        } catch (IOException e) {
            // Cannot happen when writing to memory, but Java requires us to handle it.
            throw new UncheckedIOException(e);
        }
    }
}
