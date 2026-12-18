package com.paradpi.match;

import com.paradpi.TestData;
import com.paradpi.model.Alert;
import com.paradpi.model.Packet;
import com.paradpi.rules.RuleLoader;
import com.paradpi.rules.RuleSet;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InspectorTest {

    /** Builds an inspector from rules text. */
    private static Inspector inspector(String rulesText) {
        RuleSet set = RuleLoader.parse(rulesText);
        assertEquals(0, set.rejectedCount(), set.getErrors().toString());
        return new Inspector(MatcherFactory.build(set.getRules()));
    }

    private static List<Integer> ruleIds(List<Alert> alerts) {
        return alerts.stream().map(a -> a.getRule().getId()).collect(Collectors.toList());
    }

    @Test
    void findsOverlappingPatterns() {
        // Classic Aho-Corasick example: "she" contains "he", "hers" contains "he".
        Inspector insp = inspector(
                "1|ANY|ANY|he|true|LOW|he\n"
                + "2|ANY|ANY|she|true|LOW|she\n"
                + "3|ANY|ANY|his|true|LOW|his\n"
                + "4|ANY|ANY|hers|true|LOW|hers\n");
        List<Alert> alerts = insp.inspect(TestData.packet(0, TestData.tcp(80), "ushers"));
        assertEquals(List.of(1, 2, 4), ruleIds(alerts)); // he, she, hers - but not his
    }

    @Test
    void caseSensitiveAndInsensitiveRules() {
        Inspector insp = inspector(
                "1|ANY|ANY|/etc/passwd|true|HIGH|sensitive\n"
                + "2|ANY|ANY|union select|false|HIGH|insensitive\n");

        assertEquals(List.of(2), ruleIds(insp.inspect(
                TestData.packet(0, TestData.tcp(80), "id=1 UnIoN SeLeCt password"))));
        // case-sensitive rule must NOT match a different case
        assertEquals(List.of(), ruleIds(insp.inspect(
                TestData.packet(1, TestData.tcp(80), "GET /ETC/PASSWD"))));
        assertEquals(List.of(1), ruleIds(insp.inspect(
                TestData.packet(2, TestData.tcp(80), "GET /../../etc/passwd HTTP/1.1"))));
    }

    @Test
    void insensitivePatternWrittenInUppercaseStillMatches() {
        Inspector insp = inspector("1|ANY|ANY|CMD.EXE|false|MEDIUM|shell\n");
        assertEquals(List.of(1), ruleIds(insp.inspect(TestData.packet(0, TestData.tcp(80), "run cmd.exe /c"))));
    }

    @Test
    void samePatternInBothModes() {
        Inspector insp = inspector(
                "1|ANY|ANY|Admin|true|LOW|exact\n"
                + "2|ANY|ANY|admin|false|LOW|any case\n");
        assertEquals(List.of(1, 2), ruleIds(insp.inspect(TestData.packet(0, TestData.tcp(80), "user=Admin"))));
        assertEquals(List.of(2), ruleIds(insp.inspect(TestData.packet(1, TestData.tcp(80), "user=ADMIN"))));
    }

    @Test
    void noMatchAndEmptyPayload() {
        Inspector insp = inspector("1|ANY|ANY|evil|true|HIGH|d\n");
        assertTrue(insp.inspect(TestData.packet(0, TestData.tcp(80), "hello world")).isEmpty());
        assertTrue(insp.inspect(TestData.packet(1, TestData.tcp(80), "")).isEmpty());
    }

    @Test
    void emptyRuleSetMatchesNothing() {
        Inspector insp = new Inspector(MatcherFactory.build(List.of()));
        assertTrue(insp.inspect(TestData.packet(0, TestData.tcp(80), "anything")).isEmpty());
    }

    @Test
    void oneAlertPerRuleEvenIfPatternRepeats() {
        Inspector insp = inspector("1|ANY|ANY|ab|true|LOW|d\n");
        assertEquals(1, insp.inspect(TestData.packet(0, TestData.tcp(80), "ab ab ab ab")).size());
    }

    @Test
    void protocolAndPortConstraintsAreChecked() {
        Inspector insp = inspector(
                "1|TCP|80|attack|true|HIGH|tcp 80 only\n"
                + "2|UDP|53|attack|true|HIGH|udp 53 only\n"
                + "3|ANY|ANY|attack|true|HIGH|anything\n");
        assertEquals(List.of(1, 3), ruleIds(insp.inspect(TestData.packet(0, TestData.tcp(80), "attack"))));
        assertEquals(List.of(3), ruleIds(insp.inspect(TestData.packet(1, TestData.tcp(8080), "attack"))));
        assertEquals(List.of(2, 3), ruleIds(insp.inspect(TestData.packet(2, TestData.udp(53), "attack"))));
        assertEquals(List.of(3), ruleIds(insp.inspect(TestData.packet(3, TestData.udp(80), "attack"))));
    }

    @Test
    void binaryPayloadBytesAreHandled() {
        Inspector insp = inspector("1|ANY|ANY|MZ|true|LOW|exe header\n");
        byte[] payload = {(byte) 0xFF, 0x00, 'M', 'Z', (byte) 0x90, (byte) 0xC3};
        Packet p = new Packet(0, 0, TestData.tcp(80), payload);
        assertEquals(List.of(1), ruleIds(insp.inspect(p)));
    }

    @Test
    void asciiLowerOnlyChangesLetters() {
        assertEquals("abc-xyz 123 Ä", MatcherFactory.asciiLower("ABC-xyz 123 Ä"));
    }
}
