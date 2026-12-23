# Test vectors

`vectors.json` holds signed example requests. The keys in it are public and only for tests.

A client must produce `signature` when it signs `claims` with the other values of the same vector. `claims` is the
base64url text exactly as sent. JSON key order can differ between languages, so a client does not have to produce the
same `claims`, only a valid one. The format is described in [SECURITY.md](../SECURITY.md).

Header values in the file are text: each character is one byte of the header (Latin-1). Remove spaces and tabs around a
value, and nothing else: for example, the byte A0 stays. Then sign the text as UTF-8. A header that is absent is signed
with the number 0. If a settings file has no `signed_headers`, the value is `["content-encoding", "content-type"]`.

`python spec/generate.py` writes the file again.
