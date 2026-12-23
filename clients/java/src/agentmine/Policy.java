package agentmine;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/** The shared settings file. The client and the server need the same copy. */
public final class Policy {
    static final Set<String> KINDS = Set.of("user", "agent");
    private static final int MAX_TEXT = 200;
    private static final Pattern HEADER_NAME = Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]+");
    /** The server uses these when the file has no "signed_headers". */
    private static final List<String> DEFAULT_SIGNED_HEADERS = List.of("content-encoding", "content-type");

    /** Who must send a field, and which values it accepts (null: any text). */
    private record Rule(List<String> required, List<String> allowed) { }

    /** The server uses these when the file has no "fields", so the client must do the same. */
    private static final Map<String, Rule> DEFAULT_FIELDS = defaultFields();

    final String audience;
    /** Lowercase, sorted, without duplicates. */
    final List<String> signedHeaders;
    private final Map<String, Rule> fields;

    private Policy(Map<String, Object> data) {
        // An unknown setting is an error, so that a typo is not silently ignored
        checkNames(data, Set.of("audience", "max_age", "signed_headers", "fields"), "setting");
        audience = checkText(data.get("audience"), "audience", false);
        checkInt(data.getOrDefault("max_age", 60L), "max_age", 1, 3600); // only the server uses the value
        Set<String> names = new TreeSet<>();
        for (Object name : list(data.getOrDefault("signed_headers", DEFAULT_SIGNED_HEADERS), "signed_headers")) {
            if (!(name instanceof String s) || !HEADER_NAME.matcher(s).matches()) {
                throw new IllegalArgumentException("signed_headers must be a list of valid HTTP header names");
            }
            names.add(s.toLowerCase(Locale.ROOT));
        }
        if (names.contains(Signer.HEADER)) {
            throw new IllegalArgumentException(Signer.HEADER + " cannot be a signed header");
        }
        signedHeaders = List.copyOf(names);
        fields = data.containsKey("fields") ? rules(Json.object(data.get("fields"), "fields")) : DEFAULT_FIELDS;
    }

    /** Read the settings file that the server uses. */
    public static Policy load(Path file) throws IOException {
        return parse(Files.readString(file));
    }

    public static Policy parse(String json) {
        return new Policy(Json.parseObject(json));
    }

    /** Throw IllegalArgumentException if the values do not follow the field rules. The server checks them again. */
    void checkFields(String kind, Map<String, String> values) {
        values.forEach((name, value) -> {
            Rule rule = fields.get(name);
            if (rule == null) {
                throw new IllegalArgumentException("unknown field '" + name + "'");
            }
            checkText(value, name, false);
            if (rule.allowed != null && !rule.allowed.contains(value)) {
                throw new IllegalArgumentException("field '" + name + "' must be one of " + rule.allowed);
            }
        });
        fields.forEach((name, rule) -> {
            if (rule.required.contains(kind) && !values.containsKey(name)) {
                throw new IllegalArgumentException("field '" + name + "' is required for " + kind + " requests");
            }
        });
    }

    static String checkText(Object value, String name, boolean emptyAllowed) {
        // The limit is in Unicode characters, as on the server, and not in Java chars
        if (!(value instanceof String s) || s.codePointCount(0, s.length()) > MAX_TEXT
                || s.isEmpty() && !emptyAllowed) {
            throw new IllegalArgumentException("invalid " + name);
        }
        Signer.utf8(s); // rejects text that is not valid Unicode
        return s;
    }

    static long checkInt(Object value, String name, long low, long high) {
        if (value instanceof Long n && low <= n && n <= high) {
            return n;
        }
        throw new IllegalArgumentException("invalid " + name);
    }

    private static List<?> list(Object value, String name) {
        if (value instanceof List<?> list) {
            return list;
        }
        throw new IllegalArgumentException(name + " must be a list");
    }

    private static List<String> texts(Object value, String name) {
        return list(value, name).stream().map(v -> checkText(v, name, false)).toList();
    }

    private static void checkNames(Map<String, Object> data, Set<String> known, String what) {
        for (String name : data.keySet()) {
            if (!known.contains(name)) {
                throw new IllegalArgumentException("unknown " + what + " '" + name + "'");
            }
        }
    }

    private static Map<String, Rule> rules(Map<String, Object> data) {
        Map<String, Rule> out = new LinkedHashMap<>();
        data.forEach((name, value) -> {
            checkText(name, "field name", false);
            Map<String, Object> rule = Json.object(value, "field '" + name + "'");
            checkNames(rule, Set.of("required", "allowed"), "field rule");
            List<String> required = texts(rule.getOrDefault("required", List.of()), "required");
            if (!KINDS.containsAll(required)) {
                throw new IllegalArgumentException("required can only contain 'user' and 'agent'");
            }
            Object allowed = rule.get("allowed");
            out.put(name, new Rule(required, allowed == null ? null : texts(allowed, "allowed")));
        });
        return out;
    }

    private static Map<String, Rule> defaultFields() {
        List<String> both = List.of("user", "agent");
        List<String> agent = List.of("agent");
        List<String> optional = List.of();
        return Map.of(
                "client", new Rule(both, List.of("web", "cli", "ide", "mobile", "desktop", "sdk")),
                "client_version", new Rule(both, null),
                "organization", new Rule(optional, null),
                "session_id", new Rule(optional, null),
                "run_id", new Rule(agent, null),
                "parent_run_id", new Rule(optional, null),
                "trigger", new Rule(agent, List.of("user", "schedule", "agent", "api")));
    }
}
