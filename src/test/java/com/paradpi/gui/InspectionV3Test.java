package com.paradpi.gui;

import com.paradpi.model.*;
import com.paradpi.match.*;
import com.paradpi.rules.*;
import com.paradpi.engine.*;
import com.paradpi.dist.*;
import com.paradpi.pcap.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class InspectionV3Test {
    @TempDir Path dir;
    private static final FlowKey FLOW=new FlowKey(1,2,4567,80,6);
    private static final String RULES="""
        1|TCP|80|hello world|false|LOW|Literal
        2|TCP|ANY|@http.uri=/blue sky|false|LOW|Decoded
        3|UDP|53|@dns.name=demo.test|false|LOW|DNS
        4|TCP|443|@tls.sni=demo.test|false|LOW|TLS
        5|TCP|80|@http.host=demo.test|false|LOW|Host
        """;
    private static final RuleSet RULESET=RuleLoader.parse(RULES);
    private static final Inspector INSPECTOR=new Inspector(MatcherFactory.build(RULESET.getRules()));
    static byte[] data(String s){return s.getBytes(StandardCharsets.ISO_8859_1);}
    static Packet seg(long seq,String s){return new Packet(seq,1,FLOW,data(s),seq,16);}
    static final byte[] DNS=HexFormat.of().parseHex("1234010000010000000000000464656d6f04746573740000010001");
    // ClientHello with SNI demo.test and supported_versions TLS 1.3.
    static final byte[] TLS=HexFormat.of().parseHex("1603010048010000440303"+"00".repeat(32)
            +"0000021301010000190000000e000c00000964656d6f2e74657374002b0003020304");
    private static byte[] tcp(long seq,String s){return FrameBuilder.tcp(0x0a000001,0xc0000201,50001,80,seq,data(s));}

    static void demo(Path file)throws Exception{
        try(PcapWriter w=PcapWriter.create(file)){
            long t=1767225600000000L;
            String a="GET /blue%",b="20sky HTTP/1.1\r\nHost: de",c="mo.test\r\nUser-Agent: ParaDPI\r\n\r\n";
            w.writePacket(t++,tcp(100,a));
            w.writePacket(t++,tcp(100+a.length()+b.length(),c));
            w.writePacket(t++,tcp(100+a.length(),b));
            w.writePacket(t++,tcp(100+a.length(),b));
            w.writePacket(t++,FrameBuilder.udp(0x0a000001,0xc0000235,50002,53,DNS));
            w.writePacket(t++,FrameBuilder.tcp(0x0a000001,0xc0000201,50003,443,50,Arrays.copyOf(TLS,42)));
            w.writePacket(t++,FrameBuilder.tcp(0x0a000001,0xc0000201,50003,443,92,Arrays.copyOfRange(TLS,42,TLS.length)));
            w.writePacket(t++,FrameBuilder.arp());
            w.writePacket(t++,FrameBuilder.ipv6Udp(data("sample")));
            w.writePacket(t++,FrameBuilder.ipv4BadHeaderLength(1,2));
            w.writePacket(t,tcp(180,""));
        }
    }
    public static void main(String[] args)throws Exception{demo(Path.of(args[0]));}

    @Test void reorderedGapReplayAndOverlap(){
        Session s=new Session(INSPECTOR);
        assertTrue(s.inspect(seg(100,"hello")).alerts().isEmpty());
        assertTrue(s.inspect(seg(106,"world")).alerts().isEmpty());
        assertEquals(1,s.inspect(seg(105," ")).alerts().size());
        assertEquals(0,s.inspect(seg(106,"world")).alerts().size());
        assertEquals(0,s.inspect(seg(110,"d again")).alerts().size());
        assertEquals(1,s.inspect(seg(130,"hello world")).alerts().size());
    }
    @Test void wraparoundAndIsolation(){
        Session s=new Session(INSPECTOR);
        s.inspect(seg(0xfffffffaL,"hello "));
        Packet reverse=new Packet(1,1,new FlowKey(2,1,80,4567,6),data("world"),0,16);
        assertTrue(s.inspect(reverse).alerts().isEmpty());
        assertEquals(1,s.inspect(seg(0,"world")).alerts().size());
        assertTrue(new Session(INSPECTOR).inspect(seg(0,"world")).alerts().isEmpty());
    }
    @Test void lifecycleAndTimeout(){
        for(int flag:new int[]{1,2,4}){
            Session s=new Session(INSPECTOR);
            s.inspect(seg(1,"hello "));
            s.inspect(new Packet(2,2,FLOW,new byte[0],7,flag));
            assertTrue(s.inspect(seg(7,"world")).alerts().isEmpty());
        }
        Session s=new Session(INSPECTOR);
        s.inspect(seg(1,"hello "));
        assertTrue(s.inspect(new Packet(2,121_000_000,FLOW,data("world"),7,16)).alerts().isEmpty());
    }
    @Test void overlapKeepsFirstSeenAndSynConsumesSequence(){
        Session s=new Session(INSPECTOR);
        s.inspect(new Packet(1,1,FLOW,data("hello "),100,2));
        assertEquals(1,s.inspect(seg(105,"XXworld")).alerts().size());
        assertTrue(s.inspect(seg(101,"hello world")).alerts().isEmpty());
    }
    @Test void splitDnsOverTcpAndNonMatchingHeader(){
        var flow=new FlowKey(1,2,7777,53,6);
        byte[] framed=java.nio.ByteBuffer.allocate(DNS.length+2).putShort((short)DNS.length).put(DNS).array();
        var session=new Session(null);
        session.inspect(new Packet(1,1,flow,Arrays.copyOf(framed,8),45,16));
        var result=session.inspect(new Packet(2,2,flow,Arrays.copyOfRange(framed,8,framed.length),53,16));
        assertEquals("DNS",result.protocol());
        assertTrue(result.details().contains("demo.test"));
        assertTrue(INSPECTOR.inspect(new Packet(3,3,flow,framed)).isEmpty());
        assertTrue(INSPECTOR.inspect(seg(77,"GET / HTTP/1.1\r\nX-Note: demo.test\r\n\r\n")).isEmpty());
    }
    @Test void brokenConsumerDoesNotSilentlyReturnAnIncompleteReport()throws Exception{
        Path f=dir.resolve("input.pcap");demo(f);
        assertThrows(IllegalStateException.class,()->PcapReader.read(f,p->{throw new IllegalStateException("consumer");}));
    }
    @Test void validFieldsAndWire() throws Exception {
        assertEquals(5,RULESET.loadedCount());
        Path f=dir.resolve("sample.pcap");demo(f);
        var seq=new SequentialEngine(INSPECTOR).run(PacketSource.ofFile(f));
        assertEquals(List.of(2,5,3,4),seq.getAlerts().stream().map(a->a.getRule().getId()).toList());
        assertEquals(List.of(2L,2L,4L,6L),seq.getAlerts().stream().map(Alert::getPacketIndex).toList());
        assertEquals(seq.getAlerts(),new ThreadedEngine(INSPECTOR,4,32).run(PacketSource.ofFile(f)).getAlerts());
        assertEquals(seq.getAlerts(),new LocalClusterEngine(RULESET,4,2,1).run(PacketSource.ofFile(f)).getAlerts());
        CaptureIndex index=new CaptureIndex(f,seq.getAlerts(),i->{});
        assertEquals(11,index.rows.size());
        assertEquals("HTTP",index.rows.get(2).proto());
        assertEquals("Duplicate",index.rows.get(3).status());
        assertTrue(index.details(index.rows.get(2)).contains("/blue sky"));
        assertTrue(index.details(index.rows.get(6)).contains("TLS 1.3"));
        assertTrue(index.hex(index.rows.get(0)).contains("GET /blue%"));
        assertEquals("Skipped",index.rows.get(7).status());
        assertEquals("Malformed",index.rows.get(9).status());
        assertEquals("Empty",index.rows.get(10).status());
    }
    @Test void malformedAndTruncatedDataDoesNotCrash(){
        for(int i=0;i<TLS.length;i++){
            Packet p=new Packet(i,1,new FlowKey(1,2,100,443,6),Arrays.copyOf(TLS,i),0,16);
            assertTrue(new Session(INSPECTOR).inspect(p).alerts().isEmpty());
        }
        for(int i=0;i<DNS.length;i++){
            Packet p=new Packet(i,1,new FlowKey(1,2,100,53,17),Arrays.copyOf(DNS,i));
            assertTrue(INSPECTOR.inspect(p).isEmpty());
        }
        assertEquals(1,RuleLoader.parse("60|TCP|80|@http.unknown=x|true|LOW|Bad").rejectedCount());
        assertTrue(INSPECTOR.inspect(seg(1,"@http.host=demo.test")).isEmpty());
    }
}
