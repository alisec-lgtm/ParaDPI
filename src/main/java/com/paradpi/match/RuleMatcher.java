package com.paradpi.match;

import com.paradpi.model.Rule;
import org.ahocorasick.trie.Trie;

import java.util.List;
import java.util.Map;

/**
 * The compiled, READ-ONLY form of a rule set: two Aho-Corasick automata plus maps from
 * each pattern back to the rules that use it.
 *
 * <p>Built once by {@link MatcherFactory} before any worker thread starts, and never
 * changed afterwards. That is why all worker threads can share one instance without
 * locks: they only read it.
 */
public final class RuleMatcher {

    /** Automaton for case-sensitive patterns, or null if there are none. */
    final Trie caseSensitiveTrie;
    /** Automaton for case-insensitive patterns (stored lowercased), or null if none. */
    final Trie caseInsensitiveTrie;
    /** pattern → rules that use it (case-sensitive rules). */
    final Map<String, List<Rule>> caseSensitiveRules;
    /** lowercased pattern → rules that use it (case-insensitive rules). */
    final Map<String, List<Rule>> caseInsensitiveRules;

    private final int ruleCount;
    final List<Rule> fields;

    RuleMatcher(Trie caseSensitiveTrie, Trie caseInsensitiveTrie,
                Map<String, List<Rule>> caseSensitiveRules,
                Map<String, List<Rule>> caseInsensitiveRules, int ruleCount,List<Rule> fields) {
        this.fields=fields;
        this.caseSensitiveTrie = caseSensitiveTrie;
        this.caseInsensitiveTrie = caseInsensitiveTrie;
        this.caseSensitiveRules = caseSensitiveRules;
        this.caseInsensitiveRules = caseInsensitiveRules;
        this.ruleCount = ruleCount;
    }

    /** Number of rules compiled into this matcher. */
    public int ruleCount() {
        return ruleCount;
    }
}
