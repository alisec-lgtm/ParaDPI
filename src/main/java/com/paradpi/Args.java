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
    }

    /** A long option that must be within [min, max]. */
    public long longValue(String name, long defaultValue, long min, long max) {
        used.add(name);
        String s = values.get(name);
        if (s == null) {
            return defaultValue;
        }
        long v;
        try {
            v = Long.parseLong(s.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("--" + name + " must be a whole number, got '" + s + "'");
        }
        if (v < min || v > max) {
            throw new IllegalArgumentException("--" + name + " must be between " + min + " and " + max + ", got " + v);
        }
        return v;
    }

    /** A decimal option that must be within [min, max]. */
    public double decimal(String name, double defaultValue, double min, double max) {
        used.add(name);
        String s = values.get(name);
        if (s == null) {
            return defaultValue;
        }
        double v;
        try {
            v = Double.parseDouble(s.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("--" + name + " must be a number, got '" + s + "'");
        }
        if (v < min || v > max) {
            throw new IllegalArgumentException("--" + name + " must be between " + min + " and " + max + ", got " + s);
        }
        return v;
    }

    /** A comma separated list of integers, e.g. "1,2,4,8", each within [min, max]. */
    public List<Integer> intList(String name, String defaultValue, int min, int max) {
        used.add(name);
        String s = values.getOrDefault(name, defaultValue);
        List<Integer> list = new ArrayList<>();
        for (String part : s.split(",")) {
            int v;
            try {
                v = Integer.parseInt(part.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("--" + name + " must be numbers separated by commas, got '" + s + "'");
            }
            if (v < min || v > max) {
                throw new IllegalArgumentException("--" + name + " values must be between " + min + " and " + max + ", got " + v);
            }
            list.add(v);
        }
        return list;
    }

    /** Fails if the user typed an option that the command never asked for (likely a typo). */
    public void rejectUnknown() {
        for (String name : values.keySet()) {
            if (!used.contains(name)) {
                throw new IllegalArgumentException("Unknown option --" + name);
            }
        }
        for (String name : flags) {
            if (!used.contains(name)) {
                throw new IllegalArgumentException("Unknown option --" + name);
            }
        }
    }
}
