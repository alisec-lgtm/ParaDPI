package com.paradpi.rules;

/**
 * Thrown when one line of a rules file is invalid. The loader catches it, records the
 * message and continues with the next line, so one bad rule never stops the program.
 */
public class RuleValidationException extends Exception {

    private final int lineNumber;

    /**
     * @param lineNumber 1-based line number in the rules file
     * @param message    human readable reason, e.g. "severity must be LOW, MEDIUM or HIGH"
     */
    public RuleValidationException(int lineNumber, String message) {
        super("line " + lineNumber + ": " + message);
        this.lineNumber = lineNumber;
    }

    public int getLineNumber() {
        return lineNumber;
    }
}
