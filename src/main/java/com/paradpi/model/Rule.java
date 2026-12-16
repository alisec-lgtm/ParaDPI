package com.paradpi.model;

/**
 * One detection rule, loaded from a line of the rules file:
 * <pre>id|protocol|dstPort|pattern|caseSensitive|severity|description</pre>
 *
 * <p>Immutable, so safe to share between threads.
 */
public final class Rule {

    /** Value of {@link #getDstPort()} that means "any port". */
    public static final int ANY_PORT = -1;

    private final int id;
    private final RuleProtocol protocol;
    private final int dstPort;
    private final String pattern;
    private final boolean caseSensitive;
    private final Severity severity;
    private final String description;

    /**
     * Creates a rule. Validation is done by {@code RuleLoader}; this constructor trusts
     * its arguments.
     */
    public Rule(int id, RuleProtocol protocol, int dstPort, String pattern,
                boolean caseSensitive, Severity severity, String description) {
        this.id = id;
        this.protocol = protocol;
        this.dstPort = dstPort;
        this.pattern = pattern;
        this.caseSensitive = caseSensitive;
        this.severity = severity;
        this.description = description;
    }

    public int getId() { return id; }
    public RuleProtocol getProtocol() { return protocol; }
    public int getDstPort() { return dstPort; }
    public String getPattern() { return pattern; }
    public boolean isCaseSensitive() { return caseSensitive; }
    public Severity getSeverity() { return severity; }
    public String getDescription() { return description; }

    /**
     * Checks the header part of the rule: protocol and destination port.
     * Called only AFTER the pattern was found in the payload.
     *
     * @param flow the packet's 5-tuple
     * @return true if protocol and destination port constraints are satisfied
     */
    public boolean headerMatches(FlowKey flow) {
        if (!protocol.accepts(flow.getProtocol())) {
            return false;
        }
        return dstPort == ANY_PORT || dstPort == flow.getDstPort();
    }

    @Override
    public String toString() {
        return "Rule " + id + " [" + protocol + " port " + (dstPort == ANY_PORT ? "ANY" : dstPort)
                + "] '" + pattern + "' " + severity;
    }
}
