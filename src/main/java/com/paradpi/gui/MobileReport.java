package com.paradpi.gui;

import com.paradpi.model.Alert;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.List;
import java.util.stream.Collectors;

/** Immutable report data captured on the EDT. Rendered locally without a web service. */
record MobileReport(String source,String unit,long[] counts,String elapsed,String rate,
                    String origin,List<Comparison.Measurement> measurements,List<Alert> alerts) {
    static MobileReport capture(Workload work,Comparison comparison,AlertTableModel alerts){
        return new MobileReport(work.source.getText(),work.unit(),work.snapshot(),work.metrics[3].getText(),
                work.metrics[1].getText(),comparison.origin.getText(),comparison.snapshot(),List.copyOf(alerts.getAlerts()));
    }

    // Escape markup as well as JSON so untrusted rule text cannot close the script element.
    static String quote(String s){
        StringBuilder out=new StringBuilder("\"");
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(c=='"' || c=='\\') out.append('\\').append(c);
            else if(c<32 || c=='<' || c=='>' || c=='&' || c==0x2028 || c==0x2029)
                out.append(String.format("\\u%04x",(int)c));
            else out.append(c);
        }
        return out.append('"').toString();
    }
    static String array(String... fields){
        return Arrays.stream(fields).map(MobileReport::quote).collect(Collectors.joining(",","[","]"));
    }
    void save(Path file) throws IOException {
        String template;
        try(InputStream in=MobileReport.class.getResourceAsStream("/mobile.html")){
            if(in==null) throw new IOException("Report template missing");
            template=new String(in.readAllBytes(),StandardCharsets.UTF_8);
        }
        String[] parts=template.split("REPORT_DATA",2);
        try(BufferedWriter w=Files.newBufferedWriter(file,StandardCharsets.UTF_8)){
            w.write(parts[0]);
            w.write("["+array(source,unit,elapsed,rate,origin)+","+Arrays.toString(counts)+",[");
            for(int i=0;i<measurements.size();i++){
                var m=measurements.get(i);
                if(i>0) w.write(",");
                w.write(array(m.label(),Double.toString(m.ms()),Double.toString(m.rate()),Boolean.toString(m.correct())));
            }
            w.write("],[");
            for(int i=0;i<alerts.size();i++){
                Alert a=alerts.get(i);
                if(i>0) w.write(",");
                w.write(array(String.valueOf(a.getPacketIndex()+1),a.formattedTime(),a.getFlow().toString(),
                        String.valueOf(a.getRule().getId()),a.getRule().getSeverity().name(),a.getRule().getDescription()));
            }
            w.write("]]");
            w.write(parts[1]);
        }
    }
}
