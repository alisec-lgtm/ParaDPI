package com.paradpi.match;

import com.paradpi.model.Alert;
import com.paradpi.model.Packet;
import com.paradpi.model.Rule;
import org.ahocorasick.trie.Emit;
import org.ahocorasick.trie.Trie;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Inspects ONE packet: scans its payload with the Aho-Corasick automata and turns the
 * pattern hits into alerts.
 *
 * <p>Steps for one packet:
 * <ol>
 *   <li>Turn the payload bytes into a String with ISO-8859-1 (byte value = char value,
 *       nothing is lost, binary data is fine).</li>
 *   <li>Scan it with the case-sensitive automaton.</li>
 *   <li>Lowercase it once and scan it with the case-insensitive automaton.</li>
 *   <li>For every pattern found, check each rule's protocol and destination port.</li>
 *   <li>Raise at most ONE alert per rule per packet, even if the pattern appears
 *       several times.</li>
 * </ol>
 *
 * <p>Thread-safety: an Inspector only reads the shared {@link RuleMatcher}; it keeps no
 * state between calls. It is safe to use one Inspector from many threads.
 */
public final class Inspector {

    private final RuleMatcher matcher;

    /** @param matcher the compiled rules (shared, read-only) */
    public Inspector(RuleMatcher matcher) {
        this.matcher = matcher;
    }

    /** The compiled rules used by this inspector. */
    public RuleMatcher getMatcher() {
        return matcher;
    }

    /**
     * Inspects one packet.
     *
     * @param packet the packet to inspect
     * @return the alerts for this packet (empty list if nothing matched), sorted by rule id
     */
    public List<Alert> inspect(Packet packet) {
        byte[] payload = packet.getPayload();
        if (payload.length == 0) {
            return List.of(); // nothing to look at
        }
        String text = new String(payload, StandardCharsets.ISO_8859_1);

        // A Set removes duplicates: the same rule can be hit many times in one payload.
        Set<Rule> matchedRules = new HashSet<>();
        collect(matcher.caseSensitiveTrie, text, matcher.caseSensitiveRules, packet, matchedRules);
        if (matcher.caseInsensitiveTrie != null) {
            String lower = MatcherFactory.asciiLower(text);
            collect(matcher.caseInsensitiveTrie, lower, matcher.caseInsensitiveRules, packet, matchedRules);
        }

        if (matchedRules.isEmpty()) {
            return List.of();
        }
        List<Alert> alerts = new ArrayList<>(matchedRules.size());
        for (Rule rule : matchedRules) {
            alerts.add(new Alert(packet.getIndex(), packet.getTimestampMicros(), packet.getFlow(), rule));
        }
        alerts.sort(Alert.ORDER);
        return alerts;
    }

    /** Runs one automaton over the text and adds every rule whose header also matches. */
    private static void collect(Trie trie, String text, Map<String, List<Rule>> rulesByPattern,
                                Packet packet, Set<Rule> out) {
        if (trie == null) {
            return;
        }
        Collection<Emit> emits = trie.parseText(text);
        for (Emit emit : emits) {
            List<Rule> rules = rulesByPattern.get(emit.getKeyword());
            if (rules == null) {
                continue;
            }
            for (Rule rule : rules) {
                // Pattern found; now the cheap header checks (protocol, destination port).
                if (rule.headerMatches(packet.getFlow())) {
                    out.add(rule);
                }
            }
        }
    }
}
