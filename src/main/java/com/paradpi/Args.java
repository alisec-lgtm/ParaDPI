package com.paradpi;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Tiny command-line parser for options of the form {@code --name value} and flags of
 * the form {@code --name}. Every getter validates its value and throws
 * {@link IllegalArgumentException} with a clear message, which {@link Main} prints
 * together with the usage text.
 */
public final class Args {

    private final Map<String, String> values = new HashMap<>();
    private final Set<String> flags = new HashSet<>();
    private final Set<String> used = new HashSet<>();

    /**
     * @param args      the arguments AFTER the command name
     * @param flagNames names (without "--") that take no value
     */
    public Args(String[] args, Set<String> flagNames) {
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (!a.startsWith("--") || a.length() < 3) {
                throw new IllegalArgumentException("Unexpected argument '" + a + "'");
            }
            String name = a.substring(2);
            if (flagNames.contains(name)) {
                flags.add(name);
            } else {
                if (i + 1 >= args.length) {
                    throw new IllegalArgumentException("Option --" + name + " needs a value");
                }
                values.put(name, args[++i]);
            }
        }
    }

    /** True if the flag was given. */
    public boolean flag(String name) {
        used.add(name);
        return flags.contains(name);
    }

    /** A required string option. */
    public String required(String name) {
        used.add(name);
        String v = values.get(name);
        if (v == null || v.isBlank()) {
            throw new IllegalArgumentException("Missing required option --" + name);
        }
        return v;
    }

    /** An optional string option. */
    public String string(String name, String defaultValue) {
        used.add(name);
        return values.getOrDefault(name, defaultValue);
    }

    /** A required path option. */
    public Path path(String name) {
        return Path.of(required(name));
    }

    /** An integer option that must be within [min, max]. */
    public int integer(String name, int defaultValue, int min, int max) {
        long v = longValue(name, defaultValue, min, max);
        return (int) v;
