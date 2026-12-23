package agentmine;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Map;

/** What one user client or agent holds. It contains a secret key: do not log the file or put it in source control. */
public final class Credential {
    private static final int KEY_BYTES = 32;

    final String kind;
    final String id;
    final String owner;
    final String keyId;
    final long generation;
    private final byte[] key;

    private Credential(Map<String, Object> data) {
        kind = Policy.checkText(data.get("kind"), "kind", false);
        if (!Policy.KINDS.contains(kind)) {
            throw new IllegalArgumentException("kind must be user or agent");
        }
        id = Policy.checkText(data.get("id"), "id", false);
        owner = Policy.checkText(data.getOrDefault("owner", ""), "owner", true);
        keyId = Policy.checkText(data.get("key_id"), "key_id", false);
        generation = Policy.checkInt(data.get("generation"), "generation", 1, 1L << 31);
        key = decodeKey(data.get("key"));
    }

    private static byte[] decodeKey(Object value) {
        try {
            if (value instanceof String s) {
                byte[] key = Base64.getUrlDecoder().decode(s);
                if (key.length == KEY_BYTES) {
                    return key;
                }
            }
        } catch (IllegalArgumentException e) {
            // Drop the cause: its message can show a character of the key
        }
        throw new IllegalArgumentException("invalid key");
    }

    /** Read a file that the issue command created. */
    public static Credential load(Path file) throws IOException {
        return parse(Files.readString(file));
    }

    /** Read the text of a credential file, for example from a secret manager. */
    public static Credential parse(String json) {
        return new Credential(Json.parseObject(json));
    }

    byte[] key() {
        return key;
    }

    /** Does not include the key. */
    @Override
    public String toString() {
        return "Credential[kind=" + kind + ", id=" + id + ", generation=" + generation + "]";
    }
}
