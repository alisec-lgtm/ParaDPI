package com.paradpi.rules;

import com.paradpi.model.Rule;
import com.paradpi.model.RuleProtocol;
import com.paradpi.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleLoaderTest {

    private static final String VALID =
            "# comment line\n"
            + "\n"
            + "1001|TCP|80|/etc/passwd|true|HIGH|Path traversal attempt\n"
            + "1002|tcp|80|union select|false|high|SQL injection\n"
            + "1003|ANY|ANY|cmd.exe|false|MEDIUM|Windows shell string\n";

    @Test
    void loadsValidRules() {
        RuleSet set = RuleLoader.parse(VALID);
        assertEquals(3, set.loadedCount());
        assertEquals(0, set.rejectedCount());

        Rule r = set.byId(1002);
        assertEquals(RuleProtocol.TCP, r.getProtocol());
        assertEquals(80, r.getDstPort());
        assertEquals("union select", r.getPattern());
        assertFalse(r.isCaseSensitive());
        assertEquals(Severity.HIGH, r.getSeverity());

        Rule any = set.byId(1003);
        assertEquals(RuleProtocol.ANY, any.getProtocol());
        assertEquals(Rule.ANY_PORT, any.getDstPort());
    }

    @Test
    void windowsLineEndingsAreAccepted() {
        RuleSet set = RuleLoader.parse(VALID.replace("\n", "\r\n"));
        assertEquals(3, set.loadedCount());
        assertEquals("/etc/passwd", set.byId(1001).getPattern());
    }

    /** Parses a single line and expects it to be rejected with a message containing {@code expected}. */
    private static void assertRejected(String line, String expected) {
        RuleSet set = RuleLoader.parse(line);
        assertEquals(0, set.loadedCount(), "should be rejected: " + line);
        assertEquals(1, set.rejectedCount());
        String msg = set.getErrors().get(0);
        assertTrue(msg.contains(expected), "message '" + msg + "' should contain '" + expected + "'");
        assertTrue(msg.startsWith("line 1:"), "message should name the line: " + msg);
    }

    @Test
    void rejectsWrongFieldCount() {
        assertRejected("1|TCP|80|abc|true|HIGH", "expected 7 fields");
        assertRejected("1|TCP|80|a|b|true|HIGH|desc", "expected 7 fields");
    }

    @Test
    void rejectsBadId() {
        assertRejected("abc|TCP|80|x|true|HIGH|d", "rule id must be a number");
        assertRejected("0|TCP|80|x|true|HIGH|d", "positive");
        assertRejected("-5|TCP|80|x|true|HIGH|d", "positive");
    }

    @Test
    void rejectsBadProtocol() {
        assertRejected("1|ICMP|80|x|true|HIGH|d", "protocol must be TCP, UDP or ANY");
    }

    @Test
    void rejectsBadPort() {
        assertRejected("1|TCP|0|x|true|HIGH|d", "port must be 1-65535");
        assertRejected("1|TCP|65536|x|true|HIGH|d", "port must be 1-65535");
        assertRejected("1|TCP|http|x|true|HIGH|d", "port must be 1-65535");
    }

    @Test
    void rejectsBadPattern() {
        assertRejected("1|TCP|80||true|HIGH|d", "pattern must not be empty");
        assertRejected("1|TCP|80|" + "a".repeat(257) + "|true|HIGH|d", "longer than 256");
        assertRejected("1|TCP|80|الف|true|HIGH|d", "single-byte");
    }

    @Test
    void acceptsPatternOfMaximumLength() {
        RuleSet set = RuleLoader.parse("1|TCP|80|" + "a".repeat(256) + "|true|HIGH|d");
        assertEquals(1, set.loadedCount());
    }

    @Test
    void rejectsBadBooleanAndSeverity() {
        assertRejected("1|TCP|80|x|yes|HIGH|d", "caseSensitive must be true or false");
        assertRejected("1|TCP|80|x|true|CRITICAL|d", "severity must be LOW, MEDIUM or HIGH");
    }

    @Test
    void rejectsDuplicateIdButKeepsFirst() {
        RuleSet set = RuleLoader.parse("7|TCP|80|a|true|LOW|first\n7|TCP|80|b|true|LOW|second\n");
        assertEquals(1, set.loadedCount());
        assertEquals("a", set.byId(7).getPattern());
        assertEquals(1, set.rejectedCount());
        assertTrue(set.getErrors().get(0).contains("line 2: duplicate rule id 7"));
    }

    @Test
    void badLinesDoNotStopGoodLines() {
        RuleSet set = RuleLoader.parse("bad line\n1|TCP|80|x|true|HIGH|d\nanother bad\n");
        assertEquals(1, set.loadedCount());
        assertEquals(2, set.rejectedCount());
    }

    @Test
    void shippedRuleFilesLoadAsExpected() throws IOException {
        RuleSet def = RuleLoader.loadFile(Path.of("rules", "default.rules"));
        assertEquals(0, def.rejectedCount(), "default rules must all be valid: " + def.getErrors());
        assertTrue(def.loadedCount() >= 20);

        RuleSet bad = RuleLoader.loadFile(Path.of("rules", "invalid-examples.rules"));
        assertEquals(1, bad.loadedCount());
        assertEquals(8, bad.rejectedCount());
    }

    @Test
    void fileChecks(@TempDir Path dir) throws IOException {
        assertThrows(IOException.class, () -> RuleLoader.loadFile(dir.resolve("missing.rules")));
        Path empty = Files.createFile(dir.resolve("empty.rules"));
        assertThrows(IOException.class, () -> RuleLoader.loadFile(empty));
        assertThrows(IOException.class, () -> RuleLoader.loadFile(dir)); // a directory
    }
}
