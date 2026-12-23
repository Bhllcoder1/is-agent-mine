# Go client

Signs requests for the server in this repository. Standard library only, Go 1.21 or later.

```go
import agentmine "github.com/Bhllcoder1/is-agent-mine/clients/go"

credential, err := agentmine.LoadCredential("alice.credential.json") // from the issue command
policy, err := agentmine.LoadPolicy("is-agent-mine.json")            // the same copy as the server

client := &http.Client{Transport: &agentmine.Transport{
    Credential: credential,
    Policy:     policy,
    Fields:     map[string]string{"client": "cli", "client_version": "1.0"},
}}
resp, err := client.Post("https://api.example/v1/messages", "application/json", body)
```

Use `FieldsFunc` when values change between requests. Use `Base` to set your own `http.Transport`.
`agentmine.Sign` returns only the header value, if you do not use `net/http` to send.

No version of the module is published yet. Copy this folder, or use a `replace` line in your `go.mod`.

## Behaviour

- The transport signs the path and query exactly as `net/http` sends them. Characters in the query that are not
  percent-encoded, such as `ş` or a space, give an error. Use `url.Values.Encode`.
- The whole request body is read into memory. Trailers are not supported.
- Your request is not modified, and `resp.Request` does not hold the signature.
- A redirect to the same scheme, host and port is signed again. After a redirect to any other one, including from
  `http` to `https`, no request of that chain is signed, not even if it returns to the first host.
- Apart from that, every request is signed. Do not use the same `http.Client` for other services.
- `net/http` can repeat a GET request when a connection breaks. If the server already received the first one, it
  rejects the second as repeated. Send the request again to get a new signature.
- The signed headers are `Content-Encoding` and `Content-Type` if the settings have no `signed_headers`, or if
  `Policy.SignedHeaders` is nil. An empty list signs none. A header that is not sent is signed as absent. `net/http` does
  not add a `Content-Type` to requests.
- A repeated name in a settings or credential file is an error.
- Signed headers: `Connection`, `Content-Length`, `Trailer` and `Transfer-Encoding` give an error, because `net/http`
  writes them itself. If `Accept-Encoding` is signed and you do not set it, the client sends `identity`.

## Tests

`sh test.sh` needs only Docker. It runs `gofmt`, `go vet` and `go test` against `spec/vectors.json` and two real Python
servers (uvicorn with h11 and with httptools). Plain `go test ./...` skips the server tests.
