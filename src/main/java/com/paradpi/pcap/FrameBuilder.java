package com.paradpi.pcap;

import java.nio.ByteBuffer;

/**
 * Builds raw Ethernet frames byte by byte (network byte order = big-endian).
 * Used by the traffic generator and the tests so we do not need real capture files.
 *
 * <pre>
 * Ethernet (14) | IPv4 (20)                     | TCP (20) or UDP (8) | payload
 * dst src type  | ver/ihl tos len id frag ttl   | ports seq ack ...   |
 *               | proto checksum src dst        |                     |
 * </pre>
 */
public final class FrameBuilder {

    private static final byte[] DST_MAC = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    private static final byte[] SRC_MAC = {0x00, 0x66, 0x77, (byte) 0x88, (byte) 0x99, (byte) 0xAA};

    private static final int ETHERTYPE_IPV4 = 0x0800;
    private static final int ETHERTYPE_ARP = 0x0806;
    private static final int ETHERTYPE_IPV6 = 0x86DD;

    private FrameBuilder() {
    }

    /** Ethernet + IPv4 + TCP (flags PSH+ACK) + payload. */
    public static byte[] tcp(int srcIp, int dstIp, int srcPort, int dstPort, long seq, byte[] payload) {
        ByteBuffer tcp = ByteBuffer.allocate(20 + payload.length);
        tcp.putShort((short) srcPort);
        tcp.putShort((short) dstPort);
        tcp.putInt((int) seq);          // sequence number
        tcp.putInt(0);                  // acknowledgement number
        tcp.put((byte) (5 << 4));       // data offset = 5 words (20 bytes), no options
        tcp.put((byte) 0x18);           // flags: PSH + ACK
        tcp.putShort((short) 65535);    // window size
        tcp.putShort((short) 0);        // checksum (not computed; parsers do not need it)
        tcp.putShort((short) 0);        // urgent pointer
        tcp.put(payload);
        return ethernet(ETHERTYPE_IPV4, ipv4(srcIp, dstIp, 6, tcp.array(), 5, 0));
    }

    /** Ethernet + IPv4 + UDP + payload. */
    public static byte[] udp(int srcIp, int dstIp, int srcPort, int dstPort, byte[] payload) {
        ByteBuffer udp = ByteBuffer.allocate(8 + payload.length);
        udp.putShort((short) srcPort);
        udp.putShort((short) dstPort);
        udp.putShort((short) (8 + payload.length)); // UDP length
        udp.putShort((short) 0);                    // checksum 0 = "not used" (allowed in IPv4)
        udp.put(payload);
        return ethernet(ETHERTYPE_IPV4, ipv4(srcIp, dstIp, 17, udp.array(), 5, 0));
    }

    /** An ARP request frame (not IP, must be skipped by the parser). */
    public static byte[] arp() {
        ByteBuffer a = ByteBuffer.allocate(28);
        a.putShort((short) 1);          // hardware type Ethernet
        a.putShort((short) 0x0800);     // protocol type IPv4
        a.put((byte) 6).put((byte) 4);  // address lengths
        a.putShort((short) 1);          // operation: request
        a.put(SRC_MAC).putInt(0x0A000001);
        a.put(new byte[6]).putInt(0x0A000002);
        return ethernet(ETHERTYPE_ARP, a.array());
    }

    /** An IPv6 + UDP frame (out of scope, must be skipped). */
    public static byte[] ipv6Udp(byte[] payload) {
        ByteBuffer ip6 = ByteBuffer.allocate(40 + 8 + payload.length);
        ip6.putInt(0x60000000);                      // version 6
        ip6.putShort((short) (8 + payload.length));  // payload length
        ip6.put((byte) 17).put((byte) 64);           // next header UDP, hop limit
        ip6.put(new byte[16]).put(new byte[16]);     // :: -> ::
        ip6.putShort((short) 5000).putShort((short) 53).putShort((short) (8 + payload.length)).putShort((short) 0);
        ip6.put(payload);
        return ethernet(ETHERTYPE_IPV6, ip6.array());
    }

    /**
     * An IPv4 packet whose header-length field (IHL) is 3, i.e. 12 bytes. The minimum
     * legal value is 5 (20 bytes), so this packet is malformed.
     */
    public static byte[] ipv4BadHeaderLength(int srcIp, int dstIp) {
        byte[] body = new byte[20];
        return ethernet(ETHERTYPE_IPV4, ipv4(srcIp, dstIp, 6, body, 3, 0));
    }

    /** An IPv4 TCP packet that is a fragment (fragment offset != 0). Must be skipped. */
    public static byte[] ipv4Fragment(int srcIp, int dstIp, byte[] data) {
        return ethernet(ETHERTYPE_IPV4, ipv4(srcIp, dstIp, 6, data, 5, 100));
    }

    /** Builds an IPv4 header and appends the transport bytes. */
    private static byte[] ipv4(int srcIp, int dstIp, int protocol, byte[] transport, int ihl, int fragOffset) {
        ByteBuffer ip = ByteBuffer.allocate(20 + transport.length);
        ip.put((byte) ((4 << 4) | ihl));                 // version 4 + header length in 32-bit words
        ip.put((byte) 0);                                // type of service
        ip.putShort((short) (20 + transport.length));    // total length
        ip.putShort((short) 0x1234);                     // identification
        int flags = (fragOffset == 0) ? 0x4000 : 0x0000; // "don't fragment" unless a fragment
        ip.putShort((short) (flags | fragOffset));
        ip.put((byte) 64);                               // time to live
        ip.put((byte) protocol);                         // 6 = TCP, 17 = UDP
        ip.putShort((short) 0);                          // checksum placeholder
        ip.putInt(srcIp);
        ip.putInt(dstIp);
        ip.put(transport);
        byte[] bytes = ip.array();
        int checksum = ipChecksum(bytes, 20);
        bytes[10] = (byte) (checksum >>> 8);
        bytes[11] = (byte) checksum;
        return bytes;
    }

    /** Standard Internet checksum (RFC 1071) over the first {@code len} bytes. */
    private static int ipChecksum(byte[] b, int len) {
        int sum = 0;
        for (int i = 0; i < len; i += 2) {
            sum += ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
        }
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >>> 16);
        }
        return ~sum & 0xFFFF;
    }

    private static byte[] ethernet(int etherType, byte[] body) {
        ByteBuffer eth = ByteBuffer.allocate(14 + body.length);
        eth.put(DST_MAC).put(SRC_MAC).putShort((short) etherType).put(body);
        return eth.array();
    }
}
