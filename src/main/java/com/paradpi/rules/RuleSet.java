package com.paradpi.rules;

import com.paradpi.model.Rule;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The result of loading a rules file: the valid rules, the error message of every
 * rejected line, and the original text (rank 0 sends this text to the other ranks).
 */
public final class RuleSet {

    private final List<Rule> rules;
    private final List<String> errors;
    private final String sourceText;
    private final Map<Integer, Rule> byId = new HashMap<>();

    RuleSet(List<Rule> rules, List<String> errors, String sourceText) {
        this.rules = Collections.unmodifiableList(rules);
        this.errors = Collections.unmodifiableList(errors);
        this.sourceText = sourceText;
        for (Rule r : rules) {
            byId.put(r.getId(), r);
        }
    }

    /** The valid rules, in file order. */
    public List<Rule> getRules() { return rules; }

    /** One message per rejected line, e.g. "line 7: port must be 1-65535 or ANY". */
    public List<String> getErrors() { return errors; }

    /** Number of rules loaded successfully. */
    public int loadedCount() { return rules.size(); }

    /** Number of lines rejected. */
    public int rejectedCount() { return errors.size(); }

    /** The full original rules text. */
    public String getSourceText() { return sourceText; }

    /**
     * Finds a rule by its id.
     *
     * @return the rule, or null if no rule has this id
     */
    public Rule byId(int id) { return byId.get(id); }
}
