package com.paradpi.match;

import com.paradpi.model.Rule;
import org.ahocorasick.trie.Trie;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds a {@link RuleMatcher} from a list of rules using the Aho-Corasick library
 * {@code org.ahocorasick:ahocorasick}.
 *
 * <p>We build TWO automata:
 * <ul>
 *   <li>one with the case-sensitive patterns, scanned over the payload as it is;</li>
 *   <li>one with the case-insensitive patterns in lowercase, scanned over a lowercased
 *       copy of the payload.</li>
 * </ul>
 * Lowercasing is done by our own {@link #asciiLower(String)} (only A-Z change), so the
 * result does not depend on the computer's language settings.
 */
public final class MatcherFactory {

    private MatcherFactory() {
    }

    /**
     * Compiles the rules into a read-only matcher.
     *
     * @param rules validated rules (may be empty)
     * @return a matcher that can be shared by all worker threads
     */
    public static RuleMatcher build(List<Rule> rules) {
        Map<String, List<Rule>> sensitive = new HashMap<>();
        Map<String, List<Rule>> insensitive = new HashMap<>();

        List<Rule> fields=new ArrayList<>();
        for (Rule rule : rules) {
            if(rule.getPattern().startsWith("@") && rule.getPattern().contains("=")){
                fields.add(rule);
                continue;
            }
            if (rule.isCaseSensitive()) {
                sensitive.computeIfAbsent(rule.getPattern(), k -> new ArrayList<>()).add(rule);
            } else {
                insensitive.computeIfAbsent(asciiLower(rule.getPattern()), k -> new ArrayList<>()).add(rule);
            }
        }

        // NOTE: we do NOT call ignoreOverlaps(): overlapping matches such as "he" inside
        // "she" must both be reported, otherwise a rule could be missed.
        Trie sensitiveTrie = sensitive.isEmpty() ? null
                : Trie.builder().addKeywords(sensitive.keySet()).build();
        Trie insensitiveTrie = insensitive.isEmpty() ? null
                : Trie.builder().addKeywords(insensitive.keySet()).build();

        return new RuleMatcher(sensitiveTrie, insensitiveTrie,
                freeze(sensitive), freeze(insensitive), rules.size(), List.copyOf(fields));
    }

    /** Makes the map and its lists unmodifiable, so nobody can change them by mistake. */
    private static Map<String, List<Rule>> freeze(Map<String, List<Rule>> map) {
        Map<String, List<Rule>> copy = new HashMap<>();
        for (Map.Entry<String, List<Rule>> e : map.entrySet()) {
            copy.put(e.getKey(), Collections.unmodifiableList(new ArrayList<>(e.getValue())));
        }
        return Collections.unmodifiableMap(copy);
    }

    /**
     * Lowercases ASCII letters A-Z only. Other characters (including bytes 128-255) are
     * kept as they are. This is fast and does not depend on the system locale.
     */
    public static String asciiLower(String s) {
        char[] chars = null; // only allocate if we actually change something
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                if (chars == null) {
                    chars = s.toCharArray();
                }
                chars[i] = (char) (c + ('a' - 'A'));
            }
        }
        return chars == null ? s : new String(chars);
    }
}
