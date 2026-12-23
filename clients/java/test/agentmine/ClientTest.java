package agentmine;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;

/** Started by run.py, which prepares the files and the servers. Arguments: vectors, folder, three servers. */
final class ClientTest {
    private static final List<Map.Entry<String, String>> NONE = List.of();
    private static final byte[] EMPTY = {};
    private static final Map<String, String> USER_FIELDS = Map.of("client", "cli", "client_version", "1");
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static int passed;
    private static int failed;

    private interface Check {
        void run() throws Exception;
    }

    private static void test(String name, Check check) {
        try {
            check.run();
            passed++;
            System.out.println("ok    " + name);
        } catch (Exception | AssertionError e) {
            failed++;
            System.out.println("FAIL  " + name + ": " + e);
        }
    }

    private static void equal(Object expected, Object actual) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError("expected " + expected + " but got " + actual);
        }
    }

    private static String rejected(Callable<?> action) throws Exception {
        try {
            action.call();
        } catch (IllegalArgumentException e) {
            return String.valueOf(e.getMessage());
        }
        throw new AssertionError("was accepted");
    }

    private static String json(Object value) {
        StringBuilder out = new StringBuilder();
        if (value instanceof Map<?, ?> map) {
            String separator = "{";
            for (Map.Entry<?, ?> e : map.entrySet()) {
                Json.quote(out.append(separator), (String) e.getKey());
                out.append(':').append(json(e.getValue()));
                separator = ",";
            }
            return out.append(map.isEmpty() ? "{}" : "}").toString();
        }
        if (value instanceof List<?> list) {
            return "[" + String.join(",", list.stream().map(ClientTest::json).toList()) + "]";
        }
        if (value instanceof String s) {
            Json.quote(out, s);
            return out.toString();
        }
        return String.valueOf(value);
    }

    private static List<Map<String, Object>> objects(Object value) {
        return ((List<?>) value).stream().map(v -> Json.object(v, "item")).toList();
    }

    private static Map<String, String> strings(Object value) {
        Map<String, String> out = new LinkedHashMap<>();
        Json.object(value, "item").forEach((k, v) -> out.put(k, (String) v));
        return out;
    }

    public static void main(String[] args) throws Exception {
        // In this locale "i".toUpperCase() is not "I", which breaks careless code
        Locale.setDefault(Locale.forLanguageTag("tr-TR"));
        vectors(Path.of(args[0]));
        sameAsPython(Path.of(args[1]));
        local();
        server(Path.of(args[1]), URI.create(args[2]));
        redirects(Path.of(args[1]), URI.create(args[2]), URI.create(args[3]));
        defaultHeaders(Path.of(args[1]), URI.create(args[4]));
        System.out.println(passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }

    private static void vectors(Path file) throws Exception {
        List<Map<String, Object>> vectors = objects(Json.parseObject(Files.readString(file)).get("vectors"));
        test("there are vectors", () -> equal(true, vectors.size() >= 17));
        for (Map<String, Object> v : vectors) {
            test("vector: " + v.get("name"), () -> {
                Signer signer = new Signer(
                        Credential.parse(json(v.get("credential"))), Policy.parse(json(v.get("policy"))));
                List<Map.Entry<String, String>> headers = new ArrayList<>();
                for (Object h : (List<?>) v.get("headers")) {
                    List<?> pair = (List<?>) h;
                    headers.add(Map.entry((String) pair.get(0), (String) pair.get(1)));
                }
                String method = (String) v.get("method");
                String target = (String) v.get("target");
                byte[] body = Base64.getUrlDecoder().decode((String) v.get("body_base64url"));
                equal(v.get("signature"),
                        signer.signature((String) v.get("claims"), method, target, headers, body));
                equal(v.get("token"), signer.sign(method, target, headers, body, strings(v.get("fields")),
                        (Long) v.get("ts"), (String) v.get("nonce")));
            });
        }
    }

    /** cases.json holds inputs and the answer of the Python package: accepted or not. */
    private static void sameAsPython(Path folder) throws Exception {
        for (Map<String, Object> c : objects(Json.parse(Files.readString(folder.resolve("cases.json"))))) {
            String type = (String) c.get("type");
            String text = (String) c.get("text");
            String shown = text.length() > 90 ? text.substring(0, 90) + "..." : text;
            test("same as Python: " + type + " " + shown, () -> {
                boolean accepted = true;
                try {
                    switch (type) {
                        case "policy" -> Policy.parse(text);
                        case "credential" -> Credential.parse(text);
                        default -> Policy.parse((String) c.get("policy")).checkFields(type, strings(Json.parse(text)));
                    }
                } catch (IllegalArgumentException e) {
                    accepted = false;
                }
                equal(c.get("accepted"), accepted);
            });
        }
    }

    private static Signer signer(String signedHeaders) {
        String key = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]);
        return new Signer(
                Credential.parse("{\"kind\":\"user\",\"id\":\"a\",\"key_id\":\"k1\",\"generation\":1,\"key\":\"" + key + "\"}"),
                Policy.parse("{\"audience\":\"t\",\"fields\":{\"f\":{}},\"signed_headers\":[" + signedHeaders + "]}"));
    }

    private static void local() {
        URI origin = URI.create("https://api.example.com");
        Signer plain = signer("");
        for (String bad : List.of("", "{", "{}x", "{\"a\":1,}", "{'a':1}", "[01]", "[1.]", "[+1]", "[NaN]", "[1e]", "[tru]",
                "{\"a\":1,\"a\":2}", "\"\\x\"", "\"\\u12g4\"", "\"\n\"", "\"a", "\uFEFF{}", "[".repeat(100000),
                "[99999999999999999999]")) {
            test("bad JSON " + bad.substring(0, Math.min(9, bad.length())).strip(), () -> rejected(() -> Json.parse(bad)));
        }
        test("good JSON", () -> equal("[{\"a\":[]},-1,1.5,true,null,\"\u00fc\ud83e\udd16/\"]",
                json(Json.parse(" [ {\"a\" : []} ,-1, 15e-1,true,null, \"\\u00FC\\ud83e\\udd16\\/\" ]\n"))));
        for (String bad : List.of("", "a", "/ü", "/a b", "/a#b", "/a\r\nx: y", "http://evil.example/", "/%zz")) {
            test("bad target " + bad.strip(), () -> rejected(() -> plain.request(origin, "GET", bad, NONE, EMPTY, Map.of())));
        }
        for (String bad : List.of("ftp://h", "h", "https://u:p@h", "https://h/base", "https://h?q", "https://h#f")) {
            test("bad origin " + bad,
                    () -> rejected(() -> plain.request(URI.create(bad), "GET", "/", NONE, EMPTY, Map.of())));
        }
        for (String bad : List.of("Is-Agent-Mine-Auth", "Host", "x\r\ny")) {
            test("bad header " + bad.strip(), () -> rejected(
                    () -> plain.request(origin, "GET", "/", List.of(Map.entry(bad, "v")), EMPTY, Map.of())));
        }
        test("header value is not ASCII", () -> rejected(
                () -> plain.request(origin, "GET", "/", List.of(Map.entry("x", "ü")), EMPTY, Map.of())));
        for (String name : List.of("Content-Length", "user-agent")) {
            test("cannot sign " + name, () -> rejected(
                    () -> signer("\"" + name + "\"").request(origin, "GET", "/", NONE, EMPTY, Map.of())));
        }
        test("only spaces and tabs are trimmed", () -> {
            Signer signer = signer("\"x\"");
            String expected = headerSignature(signer, "1");
            equal(expected, headerSignature(signer, "\t 1 \t"));
            for (char c : new char[] {0x0B, 0x0C, 0x1C, 0x1F, 0x85, 0xA0, 0x2003}) {
                equal(false, expected.equals(headerSignature(signer, c + "1")));
                equal(false, expected.equals(headerSignature(signer, "1" + c)));
            }
        });
        test("the address cannot change host", () -> {
            for (String target : List.of("//evil.example/x", "/@evil.example", "/\\evil".replace("\\", "%5C"))) {
                URI uri = plain.request(origin, "GET", target, NONE, EMPTY, Map.of()).uri();
                equal("api.example.com", uri.getHost());
                equal(target, uri.getRawPath());
            }
        });
        test("key is not shown", () -> {
            String secret = "c2VjcmV0!";
            String message = rejected(() -> Credential.parse(
                    "{\"kind\":\"user\",\"id\":\"a\",\"key_id\":\"k\",\"generation\":1,\"key\":\"" + secret + "\"}"));
            equal("invalid key", message);
        });
        test("too long", () -> rejected(() -> new Signer(
                Credential.parse(json(Map.of("kind", "user", "id", "a", "key_id", "k", "generation", 1L, "key",
                        "A".repeat(43)))),
                Policy.parse("{\"audience\":\"t\",\"fields\":{\"a\":{},\"b\":{},\"c\":{},\"d\":{}}}"))
                .sign("GET", "/", NONE, EMPTY, Map.of("a", "\ud83e\udd16".repeat(200), "b", "\ud83e\udd16".repeat(200),
                        "c", "\ud83e\udd16".repeat(200), "d", "\ud83e\udd16".repeat(200)))));
    }

    private static String headerSignature(Signer signer, String value) {
        return signer.signature("c", "GET", "/", List.of(Map.entry("x", value)), EMPTY);
    }

    private static Map<String, Object> send(HttpRequest request) throws Exception {
        HttpRequest limited = HttpRequest.newBuilder(request, (n, v) -> true).timeout(Duration.ofSeconds(10)).build();
        HttpResponse<String> r = Signer.send(HTTP, limited, BodyHandlers.ofString(StandardCharsets.UTF_8));
        Map<String, Object> out = Json.parseObject(r.body());
        out.put("status", (long) r.statusCode());
        return out;
    }

    private static void server(Path folder, URI origin) throws Exception {
        Policy policy = Policy.load(folder.resolve("is-agent-mine.json"));
        Signer user = new Signer(Credential.load(folder.resolve("user.json")), policy);
        Signer agent = new Signer(Credential.load(folder.resolve("agent.json")), policy);
        List<Map.Entry<String, String>> headers = List.of(
                Map.entry("X-Client-Version", " 1 "), Map.entry("x-tag", "b"), Map.entry("X-Tag", "a"), Map.entry("x-other", "z"));

        for (String target : List.of("/echo/a", "/echo/a?", "/echo/a?b=2&a=1&a=%20x&e=", "/echo/a?x=y?z",
                "/echo/%C3%BC%20b%2Fc?q=%C5%9F+%26", "/echo/a/../b/./c", "/echo//a;v=1/~x'(1)*!$,:@", "/echo/%c3%bc%7E")) {
            for (String method : List.of("GET", "POST", "PUT", "PATCH", "DELETE", "post")) {
                test("server: " + method + " " + target, () -> {
                    byte[] body = method.equals("GET") ? EMPTY : "{\"m\":\"ğ 🤖\"}".getBytes(StandardCharsets.UTF_8);
                    Map<String, Object> r = send(user.request(origin, method, target, headers, body, USER_FIELDS));
                    equal("user/ok", r.get("origin") + "/" + r.get("reason"));
                    equal("ayşe-🤖", r.get("id"));
                    equal(target.endsWith("?") ? target : target.contains("?") ? target : target + "?", r.get("target"));
                    equal(HexFormat.of().formatHex(body), r.get("body"));
                });
            }
        }
        test("server: agent, unicode fields and characters that need escapes", () -> {
            Map<String, String> fields = Map.of("client", "sdk", "client_version", "ü \"\\ / \n\t\u0001\u007f\u2028 🤖",
                    "run_id", "çalışma-1", "trigger", "api", "organization", "🤖".repeat(200));
            Map<String, Object> r = send(agent.request(origin, "POST", "/echo/a", NONE, "x".getBytes(), fields));
            equal("agent/ok", r.get("origin") + "/" + r.get("reason"));
            equal("bot-ğ", r.get("id"));
            equal("ayşe-🤖", r.get("owner"));
            equal(fields, r.get("fields"));
        });
        test("server: large binary body", () -> {
            byte[] body = new byte[1_000_000];
            new java.util.Random(1).nextBytes(body);
            Map<String, Object> r = send(user.request(origin, "POST", "/echo/a", headers, body, USER_FIELDS));
            equal("ok", r.get("reason"));
            equal(true, HexFormat.of().formatHex(body).equals(r.get("body")));
        });
        test("server: later change of the body array", () -> {
            byte[] body = {1};
            HttpRequest request = user.request(origin, "POST", "/echo/a", headers, body, USER_FIELDS);
            body[0] = 2;
            equal("ok", send(request).get("reason"));
        });
        test("server: async", () -> equal(200, Signer.sendAsync(HTTP,
                user.request(origin, "GET", "/echo/a", headers, EMPTY, USER_FIELDS),
                BodyHandlers.discarding()).get().statusCode()));
        test("server: the same request twice", () -> {
            HttpRequest request = user.request(origin, "GET", "/echo/a", headers, EMPTY, USER_FIELDS);
            equal("ok", send(request).get("reason"));
            equal("replayed", send(request).get("reason"));
        });
        test("server: changed header", () -> {
            HttpRequest request = user.request(origin, "GET", "/echo/a", headers, EMPTY, USER_FIELDS);
            equal("bad_signature", send(HttpRequest.newBuilder(request, (n, v) -> true)
                    .setHeader("x-client-version", "2").build()).get("reason"));
        });
        test("server: a missing required field is found before sending", () -> equal(
                "field 'run_id' is required for agent requests", rejected(() -> agent.request(origin, "GET", "/echo/a",
                        headers, EMPTY, Map.of("client", "sdk", "client_version", "1", "trigger", "api")))));
    }

    /** The settings file has no signed_headers, and the server refuses requests that are not verified. */
    private static void defaultHeaders(Path folder, URI origin) throws Exception {
        Policy policy = Policy.load(folder.resolve("default.json"));
        Signer user = new Signer(Credential.load(folder.resolve("user.json")), policy);
        List<Map.Entry<String, String>> json = List.of(Map.entry("Content-Type", "application/json"));
        byte[] body = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
        test("default headers: names", () -> equal(List.of("content-encoding", "content-type"), policy.signedHeaders));
        test("default headers: body and content type", () -> {
            Map<String, Object> r = send(user.request(origin, "POST", "/echo/a", json, body, USER_FIELDS));
            equal("200/ok/application/json", r.get("status") + "/" + r.get("reason") + "/" + r.get("type"));
            equal(HexFormat.of().formatHex(body), r.get("body"));
        });
        test("default headers: both headers", () -> equal(200L, send(user.request(origin, "POST", "/echo/a",
                List.of(json.get(0), Map.entry("content-encoding", "x-test")), body, USER_FIELDS)).get("status")));
        test("default headers: absent", () -> {
            Map<String, Object> r = send(user.request(origin, "POST", "/echo/a", NONE, body, USER_FIELDS));
            equal("200/ok/null", r.get("status") + "/" + r.get("reason") + "/" + r.get("type"));
        });
        for (String name : List.of("Content-Type", "Content-Encoding")) {
            test("default headers: changed " + name, () -> {
                HttpRequest request = user.request(origin, "POST", "/echo/a", json, body, USER_FIELDS);
                equal(401L, send(HttpRequest.newBuilder(request, (n, v) -> true).setHeader(name, "text/plain").build())
                        .get("status"));
            });
        }
        test("default headers: removed Content-Type", () -> {
            HttpRequest request = user.request(origin, "POST", "/echo/a", json, body, USER_FIELDS);
            equal(401L, send(HttpRequest.newBuilder(request, (n, v) -> !n.equalsIgnoreCase("content-type")).build())
                    .get("status"));
        });
        test("default headers: added Content-Type", () -> {
            HttpRequest request = user.request(origin, "POST", "/echo/a", NONE, body, USER_FIELDS);
            equal(401L, send(HttpRequest.newBuilder(request, (n, v) -> true).setHeader("Content-Type", "a/b").build())
                    .get("status"));
        });
    }

    private static void redirects(Path folder, URI origin, URI other) throws Exception {
        Signer user = new Signer(Credential.load(folder.resolve("user.json")),
                Policy.load(folder.resolve("is-agent-mine.json")));
        HttpClient following = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.ALWAYS).build();
        HttpClient normal = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();
        for (String status : List.of("301", "302", "303", "307", "308")) {
            Callable<HttpRequest> request = () -> user.request(
                    origin, "GET", "/redirect/" + status + "?to=" + other + "/seen", NONE, EMPTY, USER_FIELDS);
            test("redirect " + status + ": not followed", () -> {
                HttpResponse<String> r = Signer.send(HTTP, request.call(), BodyHandlers.ofString());
                equal(Integer.parseInt(status), r.statusCode());
                rejected(() -> Signer.send(following, request.call(), BodyHandlers.ofString()));
                rejected(() -> Signer.send(normal, request.call(), BodyHandlers.ofString()));
                rejected(() -> Signer.sendAsync(following, request.call(), BodyHandlers.ofString()));
                equal("[]", get(other.resolve("/log")));
            });
        }
        // Shows that the check above can fail, and why send() refuses such a client
        test("redirect: HttpClient alone does leak the header", () -> {
            HttpRequest request = user.request(origin, "GET", "/redirect/302?to=" + other + "/seen", NONE, EMPTY, USER_FIELDS);
            following.send(request, BodyHandlers.discarding());
            equal("[true]", get(other.resolve("/log")));
        });
    }

    private static String get(URI uri) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(uri).version(HttpClient.Version.HTTP_1_1).build();
        return HTTP.send(request, BodyHandlers.ofString()).body();
    }
}
