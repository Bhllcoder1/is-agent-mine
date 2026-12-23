package agentmine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Signs requests for one credential. Safe for use by many threads. */
public final class Signer {
    /** Name of the header that carries the signature. */
    public static final String HEADER = "is-agent-mine-auth";

    private static final String VERSION = "v1";
    private static final int MAX_TOKEN = 4096;
    private static final SecureRandom RANDOM = new SecureRandom();
    /** HttpClient writes these itself, after signing. */
    private static final Set<String> NOT_SIGNABLE = Set.of(
            "connection", "content-length", "expect", "http2-settings", "transfer-encoding", "upgrade");

    private final Credential credential;
    private final Policy policy;

    public Signer(Credential credential, Policy policy) {
        this.credential = credential;
        this.policy = policy;
    }

    /**
     * Build a signed request. Send it once and soon: the server accepts a signature one time, for a short time.
     *
     * @param origin scheme, host and optional port, for example https://api.example.com
     * @param target path and query exactly as they must be sent, already percent-encoded
     * @param headers all your headers, signed or not; a name may occur more than once
     * @param fields values for the fields in the settings file
     * @throws IllegalArgumentException if the server would refuse the request, or HttpClient would change it
     */
    public HttpRequest request(URI origin, String method, String target,
                               List<Map.Entry<String, String>> headers, byte[] body, Map<String, String> fields) {
        boolean https = "https".equalsIgnoreCase(origin.getScheme());
        if (!https && !"http".equalsIgnoreCase(origin.getScheme()) || origin.getHost() == null
                || origin.getRawUserInfo() != null || !Set.of("", "/").contains(origin.getRawPath())
                || origin.getRawQuery() != null || origin.getRawFragment() != null) {
            throw new IllegalArgumentException("origin must be only http(s)://host[:port]");
        }
        // HttpClient leaves out a default port in the Host header
        boolean defaultPort = origin.getPort() == -1 || origin.getPort() == (https ? 443 : 80);
        String host = origin.getHost() + (defaultPort ? "" : ":" + origin.getPort());
        List<Map.Entry<String, String>> sent = new ArrayList<>(headers);
        sent.add(Map.entry("host", host));
        checkHeaders(headers);

        byte[] content = body.clone(); // a later change of the array must not break the signature
        String verb = method.toUpperCase(Locale.ROOT);
        String token = sign(verb, target, sent, content, fields);
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(origin.getScheme() + "://" + host + target))
                .method(verb, content.length == 0 ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofByteArray(content));
        if (!https) {
            // Otherwise HttpClient adds "Upgrade: h2c", and uvicorn with httptools then loses the request body
            builder.version(HttpClient.Version.HTTP_1_1);
        }
        headers.forEach(h -> builder.header(h.getKey(), h.getValue()));
        return builder.setHeader(HEADER, token).build();
    }

    /** Reject headers for which the server would not see the values that were signed. */
    private void checkHeaders(List<Map.Entry<String, String>> headers) {
        boolean userAgent = false;
        for (Map.Entry<String, String> h : headers) {
            String name = h.getKey().toLowerCase(Locale.ROOT);
            if (name.equals(HEADER) || name.equals("host")) {
                throw new IllegalArgumentException("header " + name + " is set automatically");
            }
            if (!h.getValue().chars().allMatch(c -> c < 128)) {
                throw new IllegalArgumentException("header " + name + " is not ASCII, and HttpClient would change it");
            }
            userAgent |= name.equals("user-agent");
        }
        for (String name : policy.signedHeaders) {
            if (NOT_SIGNABLE.contains(name)) {
                throw new IllegalArgumentException("HttpClient controls the header " + name + ", so it cannot be signed");
            }
        }
        if (policy.signedHeaders.contains("user-agent") && !userAgent) {
            throw new IllegalArgumentException("user-agent is a signed header: add it to the headers");
        }
    }

    /**
     * Send a signed request. A redirect is returned to you as a 3xx response and is never followed, because
     * HttpClient would send the signature to the new address too.
     *
     * @throws IllegalArgumentException if the client follows redirects
     */
    public static <T> HttpResponse<T> send(HttpClient client, HttpRequest request,
            HttpResponse.BodyHandler<T> handler) throws IOException, InterruptedException {
        checkRedirects(client);
        return client.send(request, handler);
    }

    /** Like {@link #send}, without waiting. */
    public static <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpClient client, HttpRequest request,
            HttpResponse.BodyHandler<T> handler) {
        checkRedirects(client);
        return client.sendAsync(request, handler);
    }

    private static void checkRedirects(HttpClient client) {
        if (client.followRedirects() != HttpClient.Redirect.NEVER) {
            throw new IllegalArgumentException("use an HttpClient with Redirect.NEVER, which is the default");
        }
    }

    /**
     * Return only the value of the signature header, for other HTTP or WebSocket clients. You must send exactly
     * these values, and you must not let that client follow redirects to another host.
     *
     * @param headers every signed header that is sent, by default Content-Type and Content-Encoding, also if the other
     *                client adds it by itself; a header that you leave out is signed as absent
     */
    public String sign(String method, String target, List<Map.Entry<String, String>> headers, byte[] body,
                       Map<String, String> fields) {
        byte[] nonce = new byte[16];
        RANDOM.nextBytes(nonce);
        return sign(method, target, headers, body, fields, Instant.now().getEpochSecond(), base64(nonce));
    }

    String sign(String method, String target, List<Map.Entry<String, String>> headers, byte[] body,
                Map<String, String> fields, long time, String nonce) {
        if (!target.startsWith("/") || !target.chars().allMatch(c -> c > ' ' && c < 127 && c != '#')) {
            throw new IllegalArgumentException("target must start with / and be percent-encoded, without a fragment");
        }
        policy.checkFields(credential.kind, fields);
        String claims = base64(utf8(claims(fields, time, nonce)));
        String token = VERSION + "." + claims + "." + signature(claims, method, target, headers, body);
        if (token.length() > MAX_TOKEN) {
            throw new IllegalArgumentException("the field values are too long");
        }
        return token;
    }

    private String claims(Map<String, String> fields, long time, String nonce) {
        StringBuilder out = new StringBuilder("{\"kid\":");
        Json.quote(out, credential.keyId);
        out.append(",\"kind\":");
        Json.quote(out, credential.kind);
        out.append(",\"id\":");
        Json.quote(out, credential.id);
        out.append(",\"own\":");
        Json.quote(out, credential.owner);
        out.append(",\"gen\":").append(credential.generation).append(",\"ts\":").append(time).append(",\"n\":");
        Json.quote(out, nonce);
        out.append(",\"f\":{");
        String separator = "";
        for (Map.Entry<String, String> field : fields.entrySet()) {
            out.append(separator);
            Json.quote(out, field.getKey());
            out.append(':');
            Json.quote(out, field.getValue());
            separator = ",";
        }
        return out.append("}}").toString();
    }

    String signature(String claims, String method, String target, List<Map.Entry<String, String>> headers,
                     byte[] body) {
        int mark = target.indexOf('?');
        String path = mark < 0 ? target : target.substring(0, mark);
        String query = mark < 0 ? "" : target.substring(mark + 1);
        List<byte[]> signed = new ArrayList<>();
        for (String name : policy.signedHeaders) {
            List<String> values = headers.stream().filter(h -> h.getKey().toLowerCase(Locale.ROOT).equals(name))
                    .map(h -> strip(h.getValue())).toList();
            // The count separates an absent header from an empty one
            signed.add(utf8(name));
            signed.add(utf8(Integer.toString(values.size())));
            values.forEach(v -> signed.add(utf8(v)));
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(credential.key(), "HmacSHA256"));
            return base64(mac.doFinal(pack(List.of(
                    utf8("is-agent-mine/v1/request"), utf8(policy.audience), utf8(claims),
                    utf8(method.toUpperCase(Locale.ROOT)), utf8(path), utf8(query), pack(signed),
                    MessageDigest.getInstance("SHA-256").digest(body)))));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e); // every Java platform must have both algorithms
        }
    }

    /** Put the length before every part, so that two different inputs never give the same bytes. */
    private static byte[] pack(List<byte[]> parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(ByteBuffer.allocate(Long.BYTES).putLong(part.length).array());
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    /** Remove only what HTTP calls whitespace. String.strip() and trim() remove more. */
    private static String strip(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && isSpace(s.charAt(start))) {
            start++;
        }
        while (end > start && isSpace(s.charAt(end - 1))) {
            end--;
        }
        return s.substring(start, end);
    }

    private static boolean isSpace(char c) {
        return c == ' ' || c == '\t';
    }

    /** String.getBytes would silently replace invalid text with a question mark. */
    static byte[] utf8(String s) {
        try {
            ByteBuffer bytes = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(s));
            byte[] out = new byte[bytes.remaining()];
            bytes.get(out);
            return out;
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("text is not valid Unicode");
        }
    }

    private static String base64(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }
}
