package com.paradpi.rules;

import com.paradpi.model.Rule;
import com.paradpi.model.RuleProtocol;
import com.paradpi.model.Severity;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Reads and validates a rules file. Format, one rule per line:
 * <pre>
 * id|protocol|dstPort|pattern|caseSensitive|severity|description
 * 1001|TCP|80|/etc/passwd|true|HIGH|Path traversal attempt
 * </pre>
 * Blank lines and lines starting with {@code #} are skipped. Every invalid line is
 * rejected with a clear message; the valid lines are still loaded.
 */
public final class RuleLoader {

    /** Maximum allowed pattern length in characters. */
    public static final int MAX_PATTERN_LENGTH = 256;

    private static final int FIELD_COUNT = 7;

    private RuleLoader() {
        // static helper class, no instances
    }

    /**
     * Loads rules from a file after checking that it exists, is readable and not empty.
     *
     * @param file the rules file
     * @return the loaded rules plus the list of rejected lines
     * @throws IOException if the file cannot be used at all (missing, unreadable, empty)
     */
    public static RuleSet loadFile(Path file) throws IOException {
        if (file == null || !Files.exists(file)) {
            throw new IOException("Rules file not found: " + file);
        }
        if (!Files.isRegularFile(file) || !Files.isReadable(file)) {
            throw new IOException("Rules file is not a readable file: " + file);
        }
        if (Files.size(file) == 0) {
            throw new IOException("Rules file is empty: " + file);
        }
        String text = Files.readString(file, StandardCharsets.UTF_8);
        return parse(text);
    }

    /**
     * Parses rules from text (the whole content of a rules file).
     * Never throws for bad rules: they are collected in {@link RuleSet#getErrors()}.
     *
     * @param text full rules text
     * @return loaded rules and errors
     */
    public static RuleSet parse(String text) {
        List<Rule> rules = new ArrayList<>();
        List<String> errors = new ArrayList<>();
        Set<Integer> usedIds = new HashSet<>();

        String[] lines = text.split("\\r?\\n", -1);
        for (int i = 0; i < lines.length; i++) {
            int lineNumber = i + 1;
            String line = lines[i].trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue; // blank line or comment
            }
            try {
                Rule rule = parseLine(line, lineNumber);
                if (!usedIds.add(rule.getId())) {
                    throw new RuleValidationException(lineNumber, "duplicate rule id " + rule.getId());
                }
                rules.add(rule);
            } catch (RuleValidationException e) {
                errors.add(e.getMessage());
            }
        }
        return new RuleSet(rules, errors, text);
    }

    /**
     * Parses and validates one non-comment line.
     *
     * @throws RuleValidationException with a clear message if any field is invalid
     */
    static Rule parseLine(String line, int lineNumber) throws RuleValidationException {
        // limit -1 keeps empty trailing fields, so "a|b|" gives 3 fields, not 2
        String[] f = line.split("\\|", -1);
        if (f.length != FIELD_COUNT) {
            throw new RuleValidationException(lineNumber,
                    "expected " + FIELD_COUNT + " fields separated by '|' but found " + f.length);
        }

        int id = parseId(f[0].trim(), lineNumber);
        RuleProtocol protocol = parseProtocol(f[1].trim(), lineNumber);
        int port = parsePort(f[2].trim(), lineNumber);
        String pattern = parsePattern(f[3].trim(), lineNumber);
        boolean caseSensitive = parseBoolean(f[4].trim(), lineNumber);
        Severity severity = parseSeverity(f[5].trim(), lineNumber);
        String description = f[6].trim();
        if (description.isEmpty()) {
            description = "(no description)";
        }
        return new Rule(id, protocol, port, pattern, caseSensitive, severity, description);
    }

    private static int parseId(String s, int line) throws RuleValidationException {
        try {
            int id = Integer.parseInt(s);
            if (id <= 0) {
                throw new RuleValidationException(line, "rule id must be a positive number, got '" + s + "'");
            }
            return id;
        } catch (NumberFormatException e) {
            throw new RuleValidationException(line, "rule id must be a number, got '" + s + "'");
        }
    }

    private static RuleProtocol parseProtocol(String s, int line) throws RuleValidationException {
        try {
            return RuleProtocol.valueOf(s.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new RuleValidationException(line, "protocol must be TCP, UDP or ANY, got '" + s + "'");
        }
    }

    private static int parsePort(String s, int line) throws RuleValidationException {
        if (s.equalsIgnoreCase("ANY")) {
            return Rule.ANY_PORT;
        }
        try {
            int port = Integer.parseInt(s);
            if (port < 1 || port > 65535) {
                throw new RuleValidationException(line, "port must be 1-65535 or ANY, got " + port);
            }
            return port;
        } catch (NumberFormatException e) {
            throw new RuleValidationException(line, "port must be 1-65535 or ANY, got '" + s + "'");
        }
    }

    private static String parsePattern(String s, int line) throws RuleValidationException {
        if (s.isEmpty()) {
            throw new RuleValidationException(line, "pattern must not be empty");
        }
        if(s.startsWith("@") && s.contains("=")){
            int split=s.indexOf('=');
            String field=s.substring(1,split);
            if(!java.util.Set.of("http.uri","http.raw_uri","http.host","http.headers","http.method",
                    "http.status","http.user_agent","dns.name","dns.type","dns.kind","tls.sni","tls.offered",
                    "tls.legacy_version","tls.record").contains(field) || split==s.length()-1)
                throw new RuleValidationException(line,"invalid application field or empty value");
        }
        if (s.length() > MAX_PATTERN_LENGTH) {
            throw new RuleValidationException(line,
                    "pattern is longer than " + MAX_PATTERN_LENGTH + " characters (" + s.length() + ")");
        }
        // Payload bytes are turned into chars 0..255 (ISO-8859-1). A pattern char above
        // 255 could never match anything, so we reject it instead of silently ignoring it.
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0xFF) {
                throw new RuleValidationException(line,
                        "pattern may only contain single-byte (Latin-1) characters");
            }
        }
        return s;
    }

    private static boolean parseBoolean(String s, int line) throws RuleValidationException {
        if (s.equalsIgnoreCase("true")) return true;
        if (s.equalsIgnoreCase("false")) return false;
        throw new RuleValidationException(line, "caseSensitive must be true or false, got '" + s + "'");
    }

    private static Severity parseSeverity(String s, int line) throws RuleValidationException {
        try {
            return Severity.valueOf(s.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new RuleValidationException(line, "severity must be LOW, MEDIUM or HIGH, got '" + s + "'");
        }
    }
}
