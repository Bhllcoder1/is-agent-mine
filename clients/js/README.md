# JavaScript client

Signs requests to an API that uses the server package in this repository. It has no dependencies: it uses Web Crypto and
`fetch`. It needs Node 20 or later. It is not published to npm.

> **Do not put a credential in browser code.** The user of the page can read it with the developer tools, and so can any
> script on the page. They can then sign any request as that client. Keep credentials on your server. The same is true
> for desktop and mobile apps: users can read what is stored on their own computer.

## Use

```js
import { readFile } from "node:fs/promises";
import { createFetch } from "./clients/js/index.js";

const signedFetch = createFetch(
  await readFile("alice.credential.json", "utf8"),
  await readFile("is-agent-mine.json", "utf8"), // the same file as on the server
  { fields: { client: "cli", client_version: "1.0" } },
);

const response = await signedFetch("https://api.example.com/v1/messages", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ text: "Hello" }),
});
```

`signedFetch` takes the same arguments as `fetch`. Use it only for your own API, because it signs every request that you
give it. Pass a function as `fields` when values change between requests.

For another HTTP or WebSocket library, calculate the header yourself:

```js
import { HEADER, sign } from "./clients/js/index.js";

const headers = { "Content-Type": "application/json" };
const value = await sign(credential, policy, { method: "POST", target: "/v1/items?q=%C3%BC", headers, body, fields });
// send it as the header named HEADER
```

`target`, `body` and the signed headers must be exactly what is sent. If your library adds a `Content-Type` by itself, set
it yourself and give the same value to `sign`. Each signature is valid for one request.

## Behavior

- **Fields** are checked with the rules in the settings file before anything is sent.
- **Bodies** can be a string, bytes, `Blob`, `URLSearchParams` or `FormData`. Streams are rejected, because the signature
  needs the full body. The body of a `Request` object is read into memory first.
- **Redirects** on the same origin are followed with a new signature. A redirect to another origin is an error, and
  nothing is sent there. `redirect: "manual"` and `"error"` work as in `fetch`. In a browser, every redirect is an error,
  because browsers hide the address.
- **Signed headers** are `Content-Encoding` and `Content-Type` if the settings file has no `signed_headers`. A header that
  is not sent is signed as absent. `fetch` chooses a `Content-Type` for strings, forms and typed `Blob`s, and that value is
  signed and sent.
- **Other headers** that `fetch` adds by itself, such as `User-Agent`, must be set on the request. `Host` is handled.
  Browsers also add `Cookie`, `Origin` and `Referer`, so do not sign those for browser clients.
- **Repeated names** in a settings or credential file are an error. Pass the text of the file, because `JSON.parse` hides
  them.
- Wrong input throws a `TypeError`. The text of a credential is never in the message.
- **Other runtimes:** only Node 20 and later is tested in this version. A runtime whose `fetch` ignores `redirect: "manual"` is
  not safe to use.

## Test

`npm test` starts a real Python server on 127.0.0.1. It uses the `.venv` of this repository, or the Python in the `PYTHON`
environment variable, with this package, FastAPI and uvicorn.
