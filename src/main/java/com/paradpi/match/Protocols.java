package com.paradpi.match;

import com.paradpi.model.FlowKey;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Decode visible application fields. A port alone never establishes the application protocol. */
final class Protocols {
    record Message(String protocol,int from,int until,Map<String,String> fields){
        String description(){
            StringJoiner out=new StringJoiner("\n");
            fields.forEach((k,v)->out.add(k+"   "+v));
            return out.toString();
        }
    }
    private static final Set<String> VERBS=Set.of("GET","HEAD","POST","PUT","DELETE","CONNECT","OPTIONS","TRACE","PATCH");
    static List<Message> parse(FlowKey flow,byte[] data,String text){
        if(data.length==0)return List.of();
        boolean tcp=flow.getProtocol()==6;
        if(flow.getDstPort()==53 || flow.getSrcPort()==53){
            List<Message> found=new ArrayList<>();
            int i=0;
            while(i<data.length && found.size()<64){
                if(tcp && data.length-i<2)break;
                int n=tcp?u16(data,i):data.length, start=tcp?i+2:0;
                if(n<12 || start+n>data.length)break;
                Message m=dns(data,start,n,i);
                if(m==null)break;
                found.add(m);
                i=start+n;
            }
            if(!found.isEmpty())return found;
        }
        if(!tcp)return List.of();
        if(data.length>=5 && data[0]>=20 && data[0]<=23 && data[1]==3)return tls(data);
        if(data[0]<'A' || data[0]>'Z')return List.of();
        return http(text);
    }

    private static List<Message> http(String text){
        List<Message> messages=new ArrayList<>();
        int start=0;
        while(start<text.length() && messages.size()<32){
            int first=text.indexOf("\r\n",start);
            if(first<0 || first-start>8192)break;
            String[] line=text.substring(start,first).split(" ",3);
            if(line.length<2)break;
            int end=text.indexOf("\r\n\r\n",first);
            if(end<0 || end-start>16384)break;
            Map<String,String> fields=new LinkedHashMap<>();
            if(line[0].startsWith("HTTP/1."))fields.put("http.status",line[1]);
            else if(line.length==3 && VERBS.contains(line[0]) && line[2].startsWith("HTTP/1.")){
                fields.put("http.method",line[0]);
                fields.put("http.uri",decode(line[1]));
                if(!fields.get("http.uri").equals(line[1]))fields.put("http.raw_uri",line[1]);
            } else break;
            int length=0;
            String headers=end>first?text.substring(first+2,end):"";
            for(String header:headers.split("\r\n")){
                int colon=header.indexOf(':');
                if(colon<1)continue;
                String value=header.substring(colon+1).trim();
                switch(header.substring(0,colon).toLowerCase(Locale.ROOT)){
                    case "host" -> fields.put("http.host",value);
                    case "user-agent" -> fields.put("http.user_agent",value);
                    case "content-length" -> {
                        try{length=Integer.parseInt(value);}catch(NumberFormatException e){length=-1;}
                    }
                    default -> {}
                }
            }
            if(!headers.isEmpty())fields.put("http.headers",headers);
            messages.add(new Message("HTTP",start,end+4,fields));
            if(length<0 || length>text.length()-end-4)break;
            start=end+4+length;
        }
        return messages;
    }

    private static String decode(String s){
        StringBuilder result=new StringBuilder();
        for(int i=0;i<s.length();i++){
            if(s.charAt(i)=='%' && i+2<s.length()){
                int a=Character.digit(s.charAt(i+1),16), b=Character.digit(s.charAt(i+2),16);
                if(a>=0 && b>=0){result.append((char)(16*a+b));i+=2;continue;}
            }
            result.append(s.charAt(i));
        }
        return result.toString();
    }

    private static int u16(byte[] b,int i){return ((b[i]&255)<<8)|(b[i+1]&255);}
    private static Message dns(byte[] b,int start,int size,int from){
        int end=start+size;
        if(u16(b,start+4)==0 || (b[start+2]&120)!=0)return null;
        StringBuilder name=new StringBuilder();
        int pos=start+12,after=-1;
        for(int step=0;step<128 && pos<end;step++){
            int len=b[pos++]&255;
            if(len==0){
                if(after<0)after=pos;
                if(after+4>end || u16(b,after+2)!=1)return null;
                int type=u16(b,after);
                String qtype=switch(type){
                    case 1->"A";case 2->"NS";case 5->"CNAME";case 6->"SOA";case 12->"PTR";
                    case 15->"MX";case 16->"TXT";case 28->"AAAA";case 33->"SRV";case 65->"HTTPS";
                    default->"TYPE"+type;
                };
                Map<String,String> fields=new LinkedHashMap<>();
                fields.put("dns.kind",(b[start+2]&128)==0?"Query":"Response");
                fields.put("dns.name",name.isEmpty()?".":name.toString());
                fields.put("dns.type",qtype);
                return new Message("DNS",from,end,fields);
            }
            if((len&192)==192){
                if(pos>=end)return null;
                int next=start+((len&63)<<8)+(b[pos]&255);
                if(next<start+12 || next>=pos-1)return null;
                if(after<0)after=pos+1;
                pos=next;
                continue;
            }
            if(len>63 || pos+len>end || name.length()+len>253)return null;
            if(!name.isEmpty())name.append('.');
            name.append(new String(b,pos,len,StandardCharsets.ISO_8859_1));
            pos+=len;
        }
        return null;
    }

    private static int word(ByteBuffer b){return b.getShort()&65535;}
    private static ByteBuffer take(ByteBuffer b,int n){
        ByteBuffer part=b.slice(b.position(),n);
        b.position(b.position()+n);
        return part;
    }
    private static String version(int v){
        return switch(v){case 769->"TLS 1.0";case 770->"TLS 1.1";case 771->"TLS 1.2";
            case 772->"TLS 1.3";default->Integer.toHexString(v);};
    }
    private static void hello(ByteBuffer b, Map<String,String> fields){
        fields.put("tls.legacy_version",version(word(b)));
        take(b,32);
        take(b,b.get()&255);
        take(b,word(b));
        take(b,b.get()&255);
        if(!b.hasRemaining())return;
        ByteBuffer ext=take(b,word(b));
        while(ext.hasRemaining()){
            int type=word(ext);
            ByteBuffer value=take(ext,word(ext));
            if(type==0){
                ByteBuffer names=take(value,word(value));
                while(names.hasRemaining()){
                    int kind=names.get()&255;
                    ByteBuffer host=take(names,word(names));
                    if(kind==0 && host.remaining()<=253)
                        fields.put("tls.sni",StandardCharsets.US_ASCII.decode(host).toString());
                }
            } else if(type==43){
                ByteBuffer versions=take(value,value.get()&255);
                StringJoiner list=new StringJoiner(", ");
                while(versions.hasRemaining())list.add(version(word(versions)));
                fields.put("tls.offered",list.toString());
            }
        }
    }
    private static List<Message> tls(byte[] b){
        List<Message> out=new ArrayList<>();
        for(int i=0;i+5<=b.length && out.size()<64;){
            int kind=b[i]&255,n=u16(b,i+3),end=i+5+n;
            if(kind<20 || kind>23 || b[i+1]!=3 || (b[i+2]&255)>3 || end>b.length || n>18432)break;
            Map<String,String> fields=new LinkedHashMap<>();
            fields.put("tls.record",switch(kind){
                case 20->"Change cipher spec";case 21->"Alert";case 22->"Handshake";default->"Encrypted application data";
            });
            if(kind==22 && n>=4 && b[i+5]==1){
                int size=((b[i+6]&255)<<16)+u16(b,i+7);
                if(size<=n-4){
                    try{
                        hello(ByteBuffer.wrap(b,i+9,size).slice(),fields);
                        fields.put("tls.record","ClientHello");
                    }catch(java.nio.BufferUnderflowException | IndexOutOfBoundsException e){
                        fields.clear();fields.put("tls.record","Incomplete ClientHello");
                    }
                }
            }
            out.add(new Message("TLS",i,end,fields));
            i=end;
        }
        return out;
    }
}
