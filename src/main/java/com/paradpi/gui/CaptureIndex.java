package com.paradpi.gui;

import com.paradpi.model.*;
import com.paradpi.pcap.*;
import com.paradpi.match.Session;
import java.io.*;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.function.IntConsumer;

/** Frame metadata only. Raw packet bytes stay in the original capture. */
final class CaptureIndex {
    record Row(int index,long micros,long offset,int length,FlowKey flow,String proto,String status,
               String info,String fields,long sequence,int flags,int payload) {
        String route(){return flow==null?"—":flow.toString();}
        String summary(){
            if(fields.isEmpty())return info;
            String key=switch(proto){case "HTTP"->"http.uri";case "TLS"->"tls.sni";default->"dns.name";};
            int pos=fields.indexOf(key+"   ");
            int start=pos<0?0:pos+key.length()+3;
            int end=fields.indexOf('\n',start);
            String value=fields.substring(start,end<0?fields.length():end);
            return value.stripLeading().toLowerCase(Locale.ROOT).startsWith("<html")?" "+value:value;
        }
        String timestamp(){return Instant.ofEpochSecond(micros/1000000,(micros%1000000)*1000).toString();}
    }
    final Path file;
    final long modified,size;
    final List<Row> rows=new ArrayList<>();
    final Map<Long,List<Alert>> alerts=new HashMap<>();
    final boolean inspected;
    ReadStats stats;
    private int remaining=24<<20;
    private int empty;
    private int reassembled;
    CaptureIndex(Path file,List<Alert> matches,IntConsumer progress) throws Exception {
        this.file=file;
        this.modified=Files.getLastModifiedTime(file).toMillis();
        this.size=Files.size(file);
        inspected=matches!=null;
        if(inspected) for(Alert a:matches) alerts.computeIfAbsent(a.getPacketIndex(),k->new ArrayList<>()).add(a);
        Session session=new Session(null);
        stats=PcapReader.read(file,p->{},(id,time,offset,length,r)->{
            if(id%10000==0)progress.accept((int)id);
            Packet p=r.packet;
            if(p==null){
                String proto=r.reason.contains("0x86dd")?"IPv6":r.reason.contains("0x0806")?"ARP":
                        r.reason.startsWith("IP protocol 1 ")?"ICMP":"Other";
                rows.add(new Row((int)id,time,offset,length,null,proto,
                        r.status==PacketParser.Status.SKIPPED?"Skipped":"Malformed",r.reason,"",-1,0,0));
                return;
            }
            var decoded=session.inspect(p);
            String fields=decoded.details();
            if(!fields.isEmpty()){
                int limit=Math.min(remaining,1536);
                if(fields.length()>limit)fields=limit==0?"Metadata limit reached":fields.substring(0,limit)+"…";
                remaining=Math.max(0,remaining-fields.length());
            }
            String info=decoded.transportState();
            if(info.equals("Reassembled"))reassembled++;
            if(p.getPayload().length==0)empty++;
            String status=alerts.containsKey(id)?"Alert":p.getPayload().length==0?"Empty":
                    info.equals("Retransmission")?"Duplicate":inspected?"No match":"Parsed";
            rows.add(new Row((int)id,time,offset,length,p.getFlow(),decoded.protocol(),status,
                    info+(r.truncated?" · Truncated":""),fields,p.sequence(),p.flags(),p.getPayload().length));
        });
        verify();
    }

    void verify() throws IOException {
        if(Files.size(file)!=size || Files.getLastModifiedTime(file).toMillis()!=modified)
            throw new IOException("Capture changed. Reload it before viewing frame bytes.");
    }

    String coverage(){
        return Workload.fmt("%,d frames    ·    %,d parsed    ·    %,d empty    ·    %,d skipped    ·    %,d malformed    ·    %,d reassembled",
                rows.size(),stats.parsed.get(),empty,stats.skipped.get(),stats.malformed.get(),reassembled);
    }

    String details(Row r){
        StringBuilder text=new StringBuilder("Frame "+(r.index+1)+"   ·   "+r.timestamp()+"\n");
        text.append(r.proto()).append("   ·   ").append(r.status).append("   /   ").append(r.info);
        if(!r.fields.isEmpty())text.append("\n").append(r.fields);
        text.append("\n").append(r.route());
        text.append("\nCaptured ").append(r.length).append(" B   ·   Payload ").append(r.payload).append(" B");
        if(r.sequence>=0)text.append("\nTCP sequence ").append(r.sequence).append("   ·   Flags 0x").append(Integer.toHexString(r.flags));
        for(Alert a:alerts.getOrDefault((long)r.index,List.of())){
            Rule rule=a.getRule();
            text.append("\nRule ").append(rule.getId()).append(" · ").append(rule.getSeverity()).append(" · ").append(rule.getDescription());
        }
        return text.toString();
    }

    String hex(Row r) throws IOException {
        verify();
        int n=Math.max(0,Math.min(65536,r.length));
        byte[] b=new byte[n];
        try(RandomAccessFile in=new RandomAccessFile(file.toFile(),"r")){
            in.seek(r.offset);in.readFully(b);
        }
        StringBuilder out=new StringBuilder();
        HexFormat hex=HexFormat.of();
        for(int i=0;i<n;i+=16){
            out.append(hex.toHexDigits((short)i)).append("  ");
            for(int j=i;j<i+16;j++)out.append(j<n?hex.toHexDigits(b[j]):"  ").append(' ');
            out.append("  ");
            for(int j=i;j<Math.min(i+16,n);j++)out.append(b[j]>=32 && b[j]<127?(char)b[j]:'.');
            out.append('\n');
        }
        if(n<r.length)out.append("Preview limited to 64 KiB.");
        return out.toString();
    }
}
