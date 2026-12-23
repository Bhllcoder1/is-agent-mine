package agentmine;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A strict JSON reader for the two small settings files, because the JDK has none. It accepts only standard JSON
 * and rejects repeated names. Error messages give a position and never the text, which can be a secret.
 *
 * <p>Values are Map, List, String, Long, Double, Boolean or null.
 */
final class Json {
    private static final int MAX_DEPTH = 32;

    private final String text;
    private int pos;

    private Json(String text) {
        this.text = text;
    }

    static Object parse(String text) {
        Json reader = new Json(text);
        Object value = reader.value(0);
        reader.space();
        if (reader.pos != text.length()) {
            throw reader.error();
        }
        return value;
    }

    /** Parse a text that must be an object. */
    static Map<String, Object> parseObject(String text) {
        return object(parse(text), "the document");
    }

    @SuppressWarnings("unchecked") // value() only creates maps with string keys
    static Map<String, Object> object(Object value, String name) {
        if (value instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        throw new IllegalArgumentException(name + " must be an object");
    }

    static void quote(StringBuilder out, String s) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < ' ') {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        out.append('"');
    }

    private IllegalArgumentException error() {
        return new IllegalArgumentException("invalid JSON at position " + pos);
    }

    private void space() {
        while (pos < text.length() && " \t\r\n".indexOf(text.charAt(pos)) >= 0) {
            pos++;
        }
    }

    /** Move past c if it is the next character after white space. */
    private boolean skip(char c) {
        space();
        if (pos < text.length() && text.charAt(pos) == c) {
            pos++;
            return true;
        }
        return false;
    }

    private void expect(char c) {
        if (!skip(c)) {
            throw error();
        }
    }

    private Object word(String word, Object value) {
        if (!text.startsWith(word, pos)) {
            throw error();
        }
        pos += word.length();
        return value;
    }

    private Object value(int depth) {
        space();
        if (pos == text.length() || depth > MAX_DEPTH) {
            throw error();
        }
        return switch (text.charAt(pos)) {
            case '{' -> map(depth);
            case '[' -> list(depth);
            case '"' -> string();
            case 't' -> word("true", true);
            case 'f' -> word("false", false);
            case 'n' -> word("null", null);
            default -> number();
        };
    }

    private Map<String, Object> map(int depth) {
        Map<String, Object> out = new LinkedHashMap<>();
        expect('{');
        if (skip('}')) {
            return out;
        }
        do {
            space();
            String name = string();
            if (out.containsKey(name)) {
                throw error();
            }
            expect(':');
            out.put(name, value(depth + 1));
        } while (skip(','));
        expect('}');
        return out;
    }

    private List<Object> list(int depth) {
        List<Object> out = new ArrayList<>();
        expect('[');
        if (skip(']')) {
            return out;
        }
        do {
            out.add(value(depth + 1));
        } while (skip(','));
        expect(']');
        return out;
    }

    private char next() {
        if (pos == text.length()) {
            throw error();
        }
        return text.charAt(pos++);
    }

    private String string() {
        if (next() != '"') {
            throw error();
        }
        StringBuilder out = new StringBuilder();
        while (true) {
            char c = next();
            if (c == '"') {
                return out.toString();
            } else if (c < ' ') {
                throw error();
            } else if (c != '\\') {
                out.append(c);
                continue;
            }
            char escape = next();
            switch (escape) {
                case '"', '\\', '/' -> out.append(escape);
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'u' -> out.append(unicode());
                default -> throw error();
            }
        }
    }

    private char unicode() {
        int code = 0;
        for (int i = 0; i < 4; i++) {
            int digit = "0123456789abcdef0123456789ABCDEF".indexOf(next());
            if (digit < 0) {
                throw error();
            }
            code = code * 16 + digit % 16;
        }
        return (char) code;
    }

    private boolean digits() {
        int start = pos;
        while (pos < text.length() && text.charAt(pos) >= '0' && text.charAt(pos) <= '9') {
            pos++;
        }
        return pos > start;
    }

    private boolean oneOf(String chars) {
        if (pos < text.length() && chars.indexOf(text.charAt(pos)) >= 0) {
            pos++;
            return true;
        }
        return false;
    }

    private Object number() {
        int start = pos;
        boolean whole = true;
        oneOf("-");
        if (!oneOf("0") && !digits()) {
            throw error();
        }
        if (oneOf(".")) {
            whole = false;
            if (!digits()) {
                throw error();
            }
        }
        if (oneOf("eE")) {
            whole = false;
            oneOf("+-");
            if (!digits()) {
                throw error();
            }
        }
        String number = text.substring(start, pos);
        if (!whole) {
            return Double.valueOf(number);
        }
        try {
            return Long.valueOf(number);
        } catch (NumberFormatException e) {
            throw error();
        }
    }
}
