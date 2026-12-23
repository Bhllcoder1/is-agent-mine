package agentmine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type baseFunc func(*http.Request) (*http.Response, error)

func (f baseFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func noContent(r *http.Request) *http.Response {
	return &http.Response{StatusCode: 204, Body: http.NoBody, Header: http.Header{}, Request: r}
}

func testTransport(t *testing.T, signed ...string) *Transport {
	return &Transport{Credential: credential(t),
		Policy: Policy{Audience: "a", MaxAge: 60, SignedHeaders: signed}}
}

type body struct {
	io.Reader
	closed bool
}

func (b *body) Close() error { b.closed = true; return nil }

func TestRequestIsNotModified(t *testing.T) {
	transport := testTransport(t, "x-a", "user-agent", "accept-encoding")
	var sent *http.Request
	transport.Base = baseFunc(func(r *http.Request) (*http.Response, error) {
		sent = r
		return noContent(r), nil
	})
	source := &body{Reader: strings.NewReader("hello")}
	req, _ := http.NewRequest("POST", "http://api.example/a%2Fb?x=1", source)
	req.Header = http.Header{"x-a": {"2"}, "X-A": {"1"}, "is-agent-mine-auth": {"old"}}
	before, header := *req, req.Header.Clone()

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(req.Header, header) || req.ContentLength != before.ContentLength ||
		req.Body != before.Body || req.GetBody != nil || req.URL != before.URL {
		t.Errorf("the request changed: %+v", req)
	}
	if !source.closed {
		t.Error("the body was not closed")
	}
	if resp.Request != req {
		t.Error("the response shows the signed copy")
	}
	if got := headerValues(sent.Header, Header); len(got) != 1 || !strings.HasPrefix(got[0], "v1.") {
		t.Errorf("signature header: %q", got)
	}
	if got := sent.Header["X-A"]; !reflect.DeepEqual(got, []string{"1", "2"}) {
		t.Errorf("X-A: %q", got)
	}
	for i := 0; i < 2; i++ { // the body as sent, and again for a retry
		if data, _ := io.ReadAll(sent.Body); string(data) != "hello" || sent.ContentLength != 5 {
			t.Errorf("body %q, length %d", data, sent.ContentLength)
		}
		sent.Body, _ = sent.GetBody()
	}
}

func TestErrors(t *testing.T) {
	failing := io.MultiReader(strings.NewReader("x"), readerFunc(func([]byte) (int, error) { return 0, errors.New("broken") }))
	for name, test := range map[string]struct {
		signed string
		change func(*http.Request)
	}{
		"raw query":      {"", func(r *http.Request) { r.URL.RawQuery = "q=ş" }},
		"space in query": {"", func(r *http.Request) { r.URL.RawQuery = "q=a b" }},
		"opaque host":    {"", func(r *http.Request) { r.URL.Opaque = "//other/x" }},
		"length":         {"", func(r *http.Request) { r.ContentLength = 7 }},
		"trailer":        {"", func(r *http.Request) { r.Trailer = http.Header{"X": nil} }},
		"broken body":    {"", func(r *http.Request) { r.Body.(*body).Reader = failing }},
		"content-length": {"Content-Length", func(*http.Request) {}},
		"unicode host":   {"host", func(r *http.Request) { r.Host = "ş.example" }},
	} {
		t.Run(name, func(t *testing.T) {
			transport := testTransport(t, test.signed)
			if test.signed == "" {
				transport.Policy.SignedHeaders = nil
			}
			transport.Base = baseFunc(func(*http.Request) (*http.Response, error) {
				t.Error("the request was sent")
				return nil, errors.New("sent")
			})
			source := &body{Reader: strings.NewReader("hello")}
			req, _ := http.NewRequest("POST", "http://api.example/", source)
			test.change(req)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Error("no error")
			}
			if !source.closed {
				t.Error("the body was not closed")
			}
		})
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// Real HTTP: home redirects to other, and other redirects back to home.
func TestRedirectToAnotherHost(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{} // path -> signature
	var home, other *httptest.Server
	handler := func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen[r.URL.Path] = r.Header.Get(Header)
		mu.Unlock()
		if string(data) != "hello" {
			t.Errorf("%s: body %q", r.URL.Path, data)
		}
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/same", http.StatusTemporaryRedirect)
		case "/same":
			http.Redirect(w, r, other.URL+"/other", http.StatusTemporaryRedirect)
		case "/other":
			http.Redirect(w, r, home.URL+"/back", http.StatusTemporaryRedirect)
		}
	}
	home, other = httptest.NewServer(http.HandlerFunc(handler)), httptest.NewServer(http.HandlerFunc(handler))
	defer home.Close()
	defer other.Close()

	client := &http.Client{Transport: testTransport(t)}
	resp, err := client.Post(home.URL+"/start", "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(seen) != 4 {
		t.Fatalf("requests: %v", seen)
	}
	if seen["/start"] == "" || seen["/same"] == "" || seen["/start"] == seen["/same"] {
		t.Error("a request to the first host has no new signature")
	}
	if seen["/other"] != "" {
		t.Error("the other host received a signature")
	}
	if seen["/back"] != "" {
		t.Error("the other host chose a request that was signed")
	}
}

func TestOrigin(t *testing.T) {
	for _, test := range []struct {
		a, b string
		same bool
	}{
		{"http://a.example/x", "http://A.example:80/y", true},
		{"https://a.example", "https://a.example:443", true},
		{"http://a.example", "https://a.example", false},
		{"https://a.example", "https://b.a.example", false},
		{"https://a.example", "https://a.example:8443", false},
		{"http://[::1]:80", "http://[::1]", true},
	} {
		a, _ := url.Parse(test.a)
		b, _ := url.Parse(test.b)
		if (origin(a) == origin(b)) != test.same {
			t.Errorf("%s and %s", test.a, test.b)
		}
	}
}

// The Python tests: one uvicorn server for each HTTP parser. test.sh starts them.

type answer struct {
	Origin, Reason, ID, Owner, Target, SHA256 string
	Fields                                    map[string]string
}

func eachServer(t *testing.T, run func(t *testing.T, base string, p Policy, user, agent Credential)) {
	directory := os.Getenv("IS_AGENT_MINE_TEST_SERVERS")
	if directory == "" {
		t.Skip("NOT RUN: needs the Python servers, use test.sh")
	}
	for _, name := range []string{"h11", "httptools"} {
		t.Run(name, func(t *testing.T) {
			load := func(file string) Credential {
				c, err := LoadCredential(filepath.Join(directory, name, file))
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			p, err := LoadPolicy(filepath.Join(directory, name, "is-agent-mine.json"))
			if err != nil {
				t.Fatal(err)
			}
			run(t, "http://"+name+":8000", p, load("user.json"), load("agent.json"))
		})
	}
}

var pythonFields = map[string]string{"client": "sdk", "client_version": "1 <&> \u2028 ş\n", "run_id": "r", "trigger": "api"}

func fetch(t *testing.T, client *http.Client, req *http.Request) (int, answer) {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var a answer
	if err := json.NewDecoder(resp.Body).Decode(&a); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, a
}

func TestPythonServer(t *testing.T) {
	eachServer(t, func(t *testing.T, base string, p Policy, user, agent Credential) {
		big := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
		for _, c := range []Credential{user, agent} {
			client := &http.Client{Transport: &Transport{Credential: c, Policy: p, Fields: pythonFields}}
			check := func(name string, req *http.Request, target string, body []byte) {
				t.Helper()
				status, a := fetch(t, client, req)
				hash := sha256.Sum256(body)
				if status != 200 || a.Origin != c.Kind || a.Reason != "ok" || a.ID != c.ID || a.Owner != c.Owner ||
					!reflect.DeepEqual(a.Fields, pythonFields) || a.SHA256 != hex.EncodeToString(hash[:]) || a.Target != target {
					t.Errorf("%s: %d %+v, want target %s", name, status, a, target)
				}
			}
			for path, target := range map[string]string{
				"": "/?", "/": "/?", "/a?": "/a?", "/a?b=2&a=1&a=%20x+y&e=": "/a?b=2&a=1&a=%20x+y&e=",
				"/a?b=c?d": "/a?b=c?d", "/a%2Fb/%C3%BC%20c": "/a%2Fb/%C3%BC%20c?", "/ü b": "/%C3%BC%20b?",
				"/a%2fb%41%3Fc": "/a%2fb%41%3Fc?", "//a//b/": "//a//b/?", "/a!$&'()*,;=:@[]": "/a!$&'()*,;=:@[]?",
				"/a/../b/.": "/a/../b/.?", "/a?x=1#part": "/a?x=1", "/a?q='\"<>|": "/a?q='\"<>|",
			} {
				for _, method := range []string{"GET", "POST", "DELETE"} {
					req, err := http.NewRequest(method, base+path, nil)
					if err != nil {
						t.Fatal(err)
					}
					check(method+" "+path, req, target, nil)
				}
			}

			opaque, _ := http.NewRequest("GET", base, nil)
			opaque.URL.Opaque = "/x%2fy"
			check("opaque", opaque, "/x%2fy?", nil)

			for name, reader := range map[string]io.Reader{
				"bytes": bytes.NewReader(big), "unknown length": io.MultiReader(bytes.NewReader(big)),
			} {
				req, _ := http.NewRequest("PUT", base+"/f", reader)
				check(name, req, "/f?", big)
			}
			empty, _ := http.NewRequest("POST", base+"/f", io.MultiReader())
			check("empty body of unknown length", empty, "/f?", nil)

			for name, header := range map[string]http.Header{
				"several values": {"X-Note": {" 1 ", "2"}, "x-note": {"3"}},
				"empty value":    {"X-Note": {""}},
				"UTF-8":          {"X-Note": {"ş ü"}},
				"Latin-1":        {"X-Note": {"\xfc"}},
				"no-break space": {"X-Note": {"voil\u00e0", "\u00a0x\u0085", "\xa0x\xa0 ", "\t\x85x\x85"}},
				"own agent":      {"User-Agent": {" \u00a0mine\u00a0 ", "second"}, "user-agent": {"third"}},
				"no agent":       {"User-Agent": {""}},
				"gzip":           {"Accept-Encoding": {"gzip"}},
			} {
				req, _ := http.NewRequest("GET", base+"/h", nil)
				req.Header = header
				check(name, req, "/h?", nil)
			}
			host, _ := http.NewRequest("GET", base+"/h", nil)
			host.Host = "Other.example:1234"
			check("own host", host, "/h?", nil)

			redirect, _ := http.NewRequest("POST", base+"/redirect/end", strings.NewReader("hello"))
			check("redirect", redirect, "/end?", []byte("hello"))
		}
	})
}

func TestPythonServerRejects(t *testing.T) {
	eachServer(t, func(t *testing.T, base string, p Policy, user, _ Credential) {
		signer := &Transport{Credential: user, Policy: p, Fields: pythonFields}
		// send signs POST /a?x=1 with "hello" and then changes the signed copy
		send := func(change func(*http.Request)) int {
			req, _ := http.NewRequest("POST", base+"/a?x=1", strings.NewReader("hello"))
			signed, err := signer.prepare(req)
			if err != nil {
				t.Fatal(err)
			}
			change(signed)
			status, _ := fetch(t, http.DefaultClient, signed)
			return status
		}
		for name, change := range map[string]func(*http.Request){
			"method": func(r *http.Request) { r.Method = "PUT" },
			"path":   func(r *http.Request) { r.URL.Path = "/b" },
			"query":  func(r *http.Request) { r.URL.RawQuery = "x=2" },
			"body":   func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("hallo")) },
			"header": func(r *http.Request) { r.Header.Set("X-Note", "new") },
			"none":   func(r *http.Request) { r.Header.Del(Header) },
		} {
			if status := send(change); status != 401 {
				t.Errorf("changed %s: %d", name, status)
			}
		}
		var token string
		if status := send(func(r *http.Request) { token = r.Header.Get(Header) }); status != 200 {
			t.Errorf("unchanged: %d", status)
		}
		if status := send(func(r *http.Request) { r.Header.Set(Header, token) }); status != 401 {
			t.Errorf("repeated: %d", status)
		}
	})
}

// The settings file has no signed_headers, so Content-Type and Content-Encoding are signed.
func TestPythonServerDefaultHeaders(t *testing.T) {
	eachServer(t, func(t *testing.T, base string, _ Policy, user, _ Credential) {
		p, err := LoadPolicy(filepath.Join(os.Getenv("IS_AGENT_MINE_TEST_SERVERS"), filepath.Base(t.Name()), "default.json"))
		if err != nil {
			t.Fatal(err)
		}
		signer := &Transport{Credential: user, Policy: p, Fields: pythonFields}
		for name, test := range map[string]struct {
			header http.Header
			change func(http.Header)
			status int
		}{
			"json":             {http.Header{"Content-Type": {"application/json"}}, nil, 200},
			"both":             {http.Header{"Content-Type": {"a/b"}, "Content-Encoding": {"x-test"}}, nil, 200},
			"absent":           {http.Header{}, nil, 200},
			"empty":            {http.Header{"Content-Type": {""}}, nil, 200},
			"other header":     {http.Header{}, func(h http.Header) { h.Set("X-Note", "1") }, 200},
			"changed type":     {http.Header{"Content-Type": {"application/json"}}, func(h http.Header) { h.Set("Content-Type", "text/plain") }, 401},
			"removed type":     {http.Header{"Content-Type": {"application/json"}}, func(h http.Header) { h.Del("Content-Type") }, 401},
			"added type":       {http.Header{}, func(h http.Header) { h.Set("Content-Type", "text/plain") }, 401},
			"added encoding":   {http.Header{}, func(h http.Header) { h.Set("Content-Encoding", "gzip") }, 401},
			"empty to missing": {http.Header{"Content-Type": {""}}, func(h http.Header) { h.Del("Content-Type") }, 401},
		} {
			client := &http.Client{Transport: &Transport{Credential: user, Policy: p, Fields: pythonFields}}
			req, _ := http.NewRequest("POST", base+"/default", strings.NewReader(`{"a":1}`))
			req.Header = test.header
			if test.change != nil {
				signed, err := signer.prepare(req)
				if err != nil {
					t.Fatal(err)
				}
				test.change(signed.Header)
				client, req = http.DefaultClient, signed
			}
			if status, a := fetch(t, client, req); status != test.status || status == 200 && a.Reason != "ok" {
				t.Errorf("%s: %d %+v, want %d", name, status, a, test.status)
			}
		}
	})
}

func TestPythonServerConcurrent(t *testing.T) {
	eachServer(t, func(t *testing.T, base string, p Policy, _, agent Credential) {
		client := &http.Client{Transport: &Transport{Credential: agent, Policy: p,
			FieldsFunc: func(*http.Request) map[string]string { return pythonFields }}}
		defer client.CloseIdleConnections()
		var group sync.WaitGroup
		for i := 0; i < 20; i++ {
			group.Add(1)
			go func() {
				defer group.Done()
				for j := 0; j < 10; j++ {
					resp, err := client.Post(base+"/c", "text/plain", strings.NewReader("hello"))
					if err != nil {
						t.Error(err)
						return
					}
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if resp.StatusCode != 200 {
						t.Error(resp.Status)
					}
				}
			}()
		}
		group.Wait()
	})
}
