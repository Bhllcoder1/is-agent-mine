# Java client

Signs requests so that the server can tell a user client from an agent. It needs Java 17 or later and nothing else.
There is no published package yet: copy `src/agentmine/` into your project.

```java
Signer signer = new Signer(
        Credential.load(Path.of("alice.credential.json")), Policy.load(Path.of("is-agent-mine.json")));
HttpClient client = HttpClient.newHttpClient();

HttpRequest request = signer.request(
        URI.create("https://api.example.com"), "POST", "/v1/messages?lang=en",
        List.of(Map.entry("Content-Type", "application/json")),
        "{\"text\":\"Hello\"}".getBytes(StandardCharsets.UTF_8),
        Map.of("client", "cli", "client_version", "1.0"));
HttpResponse<String> response = Signer.send(client, request, HttpResponse.BodyHandlers.ofString());
```

Both files are the ones that the server's command line tool creates. The credential file is secret.

## Rules

- **Path and query** are sent and signed exactly as you give them, so percent-encode them first. Characters that
  `java.net.URI` does not accept are an error.
- **Fields** are checked against `is-agent-mine.json` before anything is sent. A mistake is an `IllegalArgumentException`.
- **Redirects are not followed.** `HttpClient` would send your signature to the new host. `Signer.send` and `sendAsync`
  refuse a client that follows redirects, and return the 3xx response to you. If you call `client.send` yourself, keep
  the default `Redirect.NEVER`.
- **Send each request once.** To try again, build a new one: the server refuses a repeated signature.
- **Give all signed headers to `request`.** They are `Content-Encoding` and `Content-Type` if the settings file has no
  `signed_headers`. A header that you leave out is signed as absent. `HttpClient` never adds a `Content-Type`, so the
  server then sees none. `Host` is added for you. Headers that `HttpClient` adds later, such as
  cookies, are not in the signature. Header values must be ASCII.
- To set a timeout: `HttpRequest.newBuilder(request, (name, value) -> true).timeout(...).build()`.
- For WebSocket or another HTTP library, use `signer.sign(...)` and send the result in the `Signer.HEADER` header.
  If that library adds a `Content-Type`, give the same value to `sign`.

## Why it has its own JSON reader

The JDK has none, and a library would be a dependency in every program that uses this client. Accepting parsed values
instead would make each user repeat the checks of both files. `Json.java` is internal, reads only standard JSON, and
rejects repeated names. It never reads data from the network.

## Tests

You need a JDK on the `PATH` and the Python package with its `dev` extras. From this directory:

```
python test/run.py
```

It compiles into a temporary folder, checks every vector in `spec/vectors.json`, compares the file and field rules with
the Python package, and sends requests to a real uvicorn server. It downloads nothing.
