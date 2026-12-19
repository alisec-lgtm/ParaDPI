package com.paradpi.match;

import com.paradpi.model.FlowKey;
import com.paradpi.model.Packet;
import java.util.*;

/** Worker-local, directional, first-seen TCP byte ranges. Never bridge missing data. */
final class TcpStreams {
    private static final int HISTORY=16384, MAX_PARTS=32, MAX_FLOWS=16384, BUDGET=8<<20;
    private static final long IDLE=120_000_000L;
    private final LinkedHashMap<FlowKey,State> flows=new LinkedHashMap<>(128,.75f,true);
    private int bytes;
    private record Part(long start,byte[] data){
        long end(){return start+data.length;}
    }

    static final class Window {
        final byte[] data;
        final String status;
        private final long start;
        private final List<Part> previous;
        Window(byte[] data,String status){this(data,status,0,List.of());}
        Window(byte[] data,String status,long start,List<Part> previous){
            this.data=data;this.status=status;this.start=start;this.previous=previous;
        }
        // A match entirely inside one old range has already been emitted.
        boolean fresh(int from,int until){
            for(Part part:previous)
                if(start+from>=part.start && start+until<=part.end()) return false;
            return true;
        }
    }

    private static final class State {
        long latest, time, syn=-1;
        int retained;
        final List<Part> parts=new ArrayList<>();
        State(Packet p){
            latest=p.sequence();
            if((p.flags()&2)!=0) syn=p.sequence();
        }

        Window append(Packet p){
            time=p.getTimestampMicros();
            byte[] payload=p.getPayload();
            if(payload.length==0)return new Window(payload,"No payload");
            // Interpret the signed modular delta relative to the most recent right edge.
            long pos=latest+(int)(p.sequence()-latest)+((p.flags()&2)!=0?1:0);
            long lo=pos, hi=pos+payload.length;
            List<Part> old=new ArrayList<>(2);
            for(Part r:parts){
                if(pos>=r.start && hi<=r.end())return new Window(new byte[0],"Retransmission");
                if(pos<=r.end() && hi>=r.start)old.add(r);
            }
            for(Part r:old){
                lo=Math.min(lo,r.start);hi=Math.max(hi,r.end());
                retained-=r.data.length;
                parts.remove(r);
            }
            byte[] merged=payload;
            if(!old.isEmpty()){
                merged=new byte[(int)(hi-lo)];
                System.arraycopy(payload,0,merged,(int)(pos-lo),payload.length);
                for(Part r:old)System.arraycopy(r.data,0,merged,(int)(r.start-lo),r.data.length);
            }
            String status=!old.isEmpty()?"Reassembled":parts.isEmpty()?"Segment":"Separate range";
            latest=Math.max(latest,hi);
            int keep=Math.min(HISTORY,merged.length);
            parts.add(new Part(hi-keep,keep==merged.length?merged:Arrays.copyOfRange(merged,merged.length-keep,merged.length)));
            retained+=keep;
            while(parts.size()>MAX_PARTS || retained>4*HISTORY){
                retained-=parts.remove(0).data.length;
            }
            return new Window(merged,status,lo,old);
        }
    }

    private void discard(FlowKey f){
        State s=flows.remove(f);
        if(s!=null) bytes-=s.retained;
    }
    Window accept(Packet p){
        FlowKey f=p.getFlow();
        if(f.getProtocol()!=6 || p.sequence()<0)return new Window(p.getPayload(),p.getPayload().length==0?"No payload":"Datagram");
        int flags=p.flags();
        State s=flows.get(f);
        boolean reset=(flags&4)!=0;
        boolean syn=(flags&2)!=0;
        if(reset || (syn && (s==null || s.syn!=p.sequence()))){
            discard(f);
            if(reset || (flags&16)==0)
                discard(new FlowKey(f.getDstIp(),f.getSrcIp(),f.getDstPort(),f.getSrcPort(),6));
            s=null;
        }
        if(s!=null && p.getTimestampMicros()-s.time>IDLE){discard(f);s=null;}
        if(s==null && !syn && p.getPayload().length==0)return new Window(p.getPayload(),"No payload");
        if(s==null){s=new State(p);flows.put(f,s);}
        bytes-=s.retained;
        Window w=s.append(p);
        bytes+=s.retained;
        if((flags&5)!=0)discard(f);
        while(bytes>BUDGET || flows.size()>MAX_FLOWS)discard(flows.keySet().iterator().next());
        return w;
    }
}
