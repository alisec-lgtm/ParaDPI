package com.paradpi.gui;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class MobileReportTest {
    @Test void reportEmbedsCountsAndEscapesInput(@TempDir Path dir) throws Exception {
        Path file=dir.resolve("test.html");
        new MobileReport("x</script>\n\"","Thread",new long[]{4,5},"1","9",
                "No benchmark",List.of(),List.of()).save(file);
        String html=Files.readString(file);
        assertFalse(html.contains("x</script>"));
        assertTrue(html.contains("x\\u003c/script\\u003e\\u000a\\\""));
        assertTrue(html.contains("[4, 5]"));
        assertFalse(html.contains("REPORT_DATA"));
    }
}
