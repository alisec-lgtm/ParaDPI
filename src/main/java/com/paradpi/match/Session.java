package com.paradpi.match;

import com.paradpi.model.Alert;
import com.paradpi.model.Packet;
import java.nio.charset.StandardCharsets;
import java.util.List;

/** Create once per worker per run. Only the immutable rule matcher is shared. */
public final class Session {
    public record Result(String protocol,String transportState,String details,List<Alert> alerts){}
    private final Inspector inspector;
    private final TcpStreams streams=new TcpStreams();
    public Session(Inspector inspector){this.inspector=inspector;}

    public Result inspect(Packet p){
        TcpStreams.Window w=streams.accept(p);
        String proto=p.getFlow().protocolName();
        if(w.data.length==0)return new Result(proto,w.status,"",List.of());
        String text=new String(w.data,StandardCharsets.ISO_8859_1);
        var messages=Protocols.parse(p.getFlow(),w.data,text);
        StringBuilder details=new StringBuilder();
        if (inspector==null) {
            for(var message:messages)if(w.fresh(message.from(),message.until())){
                proto=message.protocol();
                if(details.length()>0)details.append("\n\n");
                details.append(message.description());
                if(details.length()>2048)break;
            }
        } else if(!messages.isEmpty()) proto=messages.get(0).protocol();
        var hits=inspector==null ? List.<Alert>of() : inspector.match(p,text,w,messages);
        return new Result(proto,w.status,details.toString(),hits);
    }
}
