package agentmine

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
)

type vector struct {
	Name       string            `json:"name"`
	Credential json.RawMessage   `json:"credential"`
	Policy     json.RawMessage   `json:"policy"`
	Method     string            `json:"method"`
	Target     string            `json:"target"`
	Headers    [][2]string       `json:"headers"`
	Body       string            `json:"body_base64url"`
	Fields     map[string]string `json:"fields"`
	Time       int64             `json:"ts"`
	Nonce      string            `json:"nonce"`
	Claims     string            `json:"claims"`
	Signature  string            `json:"signature"`
	Token      string            `json:"token"`
}

func TestVectors(t *testing.T) {
	data, err := os.ReadFile("../../spec/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Vectors []vector }
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 17 {
		t.Fatalf("only %d vectors", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			c, err := ParseCredential(v.Credential)
			if err != nil {
				t.Fatal(err)
			}
			p, err := ParsePolicy(v.Policy)
			if err != nil {
				t.Fatal(err)
			}
			body, err := base64.RawURLEncoding.DecodeString(v.Body)
			if err != nil {
				t.Fatal(err)
			}
			header := http.Header{}
			for _, h := range v.Headers {
				var value []byte // each character in the file is one byte of the header
				for _, char := range h[1] {
					if char > 0xff {
						t.Fatalf("header value %q is not Latin-1", h[1])
					}
					value = append(value, byte(char))
				}
				header.Add(h[0], string(value))
			}
			if got := signature(c.key, p, v.Claims, v.Method, v.Target, header, body); got != v.Signature {
				t.Errorf("signature %s, want %s", got, v.Signature)
			}
			got, err := sign(c, p, v.Method, v.Target, header, body, v.Fields, v.Time, v.Nonce)
			if err != nil || got != v.Token {
				t.Errorf("token %s (%v), want %s", got, err, v.Token)
			}
		})
	}
}

const testCredential = `{"kind":"agent","id":"bot","owner":"","key_id":"k1","generation":1,` +
	`"key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}`

func credential(t *testing.T) Credential {
	t.Helper()
	c, err := ParseCredential([]byte(testCredential))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCheckFields(t *testing.T) {
	p := Policy{Audience: "a", MaxAge: 60, Fields: map[string]FieldRule{
		"client": {Required: []string{"user", "agent"}, Allowed: []string{"cli", "sdk"}},
		"run_id": {Required: []string{"agent"}},
		"none":   {Allowed: []string{}},
	}}
	for _, test := range []struct {
		kind   string
		values map[string]string
		ok     bool
	}{
		{"user", map[string]string{"client": "cli"}, true},
		{"user", map[string]string{"client": "CLI"}, false},
		{"user", nil, false},
		{"agent", map[string]string{"client": "cli"}, false},
		{"agent", map[string]string{"client": "cli", "run_id": "1"}, true},
		{"agent", map[string]string{"client": "cli", "run_id": ""}, false},
		{"agent", map[string]string{"client": "cli", "run_id": strings.Repeat("ş", 200)}, true},
		{"agent", map[string]string{"client": "cli", "run_id": strings.Repeat("ş", 201)}, false},
		{"agent", map[string]string{"client": "cli", "run_id": "\xff"}, false},
		{"user", map[string]string{"client": "cli", "other": "1"}, false},
		{"user", map[string]string{"client": "cli", "none": "1"}, false},
	} {
		if err := p.CheckFields(test.kind, test.values); (err == nil) != test.ok {
			t.Errorf("%s %q: %v", test.kind, test.values, err)
		}
	}
	if _, err := Sign(credential(t), p, "GET", "/", nil, nil, nil); err == nil {
		t.Error("Sign accepted missing fields")
	}
}

func TestParsePolicy(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"audience":"a"}`))
	if err != nil || p.MaxAge != 60 || len(p.Fields) != 7 {
		t.Errorf("defaults: %+v %v", p, err)
	}
	p, err = ParsePolicy([]byte(`{"audience":"a","fields":{"x":{"allowed":null},"y":{"allowed":[]}}}`))
	if err != nil || p.Fields["x"].Allowed != nil || p.Fields["y"].Allowed == nil {
		t.Errorf("allowed: %+v %v", p, err)
	}
	for _, text := range []string{
		``, `null`, `[]`, `{}`, `{"audience":""}`, `{"audience":null}`, `{"Audience":"a"}`, `{"audience":"a"} x`,
		`{"audience":"a","max_agee":1}`, `{"audience":"a","max_age":0}`, `{"audience":"a","max_age":3601}`,
		`{"audience":"a","max_age":60.0}`, `{"audience":"a","max_age":null}`, `{"audience":"a","max_age":"60"}`,
		`{"audience":"a","signed_headers":"x"}`, `{"audience":"a","signed_headers":null}`,
		`{"audience":"a","signed_headers":[null]}`, `{"audience":"a","signed_headers":["IS-AGENT-MINE-auth"]}`,
		`{"audience":"a","fields":null}`, `{"audience":"a","fields":{"":{}}}`, `{"audience":"a","fields":{"x":null}}`,
		`{"audience":"a","fields":{"x":{"require":[]}}}`, `{"audience":"a","fields":{"x":{"required":["admin"]}}}`,
		`{"audience":"a","fields":{"x":{"required":null}}}`, `{"audience":"a","fields":{"x":{"allowed":"abc"}}}`,
		`{"audience":"a","fields":{"x":{"allowed":[""]}}}`,
	} {
		if _, err := ParsePolicy([]byte(text)); err == nil {
			t.Errorf("accepted %s", text)
		}
	}
}

func TestSignedHeaders(t *testing.T) {
	defaults := []string{"content-encoding", "content-type"}
	p, err := ParsePolicy([]byte(`{"audience":"a"}`))
	if err != nil || !reflect.DeepEqual(p.signedHeaders(), defaults) {
		t.Errorf("file without signed_headers: %q %v", p.SignedHeaders, err)
	}
	if got := (Policy{}).signedHeaders(); !reflect.DeepEqual(got, defaults) {
		t.Errorf("Policy without SignedHeaders: %q", got)
	}
	p, err = ParsePolicy([]byte(`{"audience":"a","signed_headers":[]}`))
	if err != nil || len(p.signedHeaders()) != 0 {
		t.Errorf("empty list: %q %v", p.SignedHeaders, err)
	}

	all := "!#$%&'*+-.^_`|~09azAZ"
	p = Policy{Audience: "a", MaxAge: 60, SignedHeaders: []string{all}}
	if _, err := Sign(credential(t), p, "GET", "/", nil, nil, nil); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"", " x", "x ", "x y", "x:", "x\n", "x\x00", "x,y", "ü", "\u212a", "\xff"} {
		p.SignedHeaders = []string{name}
		if _, err := Sign(credential(t), p, "GET", "/", nil, nil, nil); err == nil {
			t.Errorf("Sign accepted the header name %q", name)
		}
		text, _ := json.Marshal(map[string]any{"audience": "a", "signed_headers": p.SignedHeaders})
		if _, err := ParsePolicy(text); err == nil {
			t.Errorf("ParsePolicy accepted %s", text)
		}
	}
}

func TestServerText(t *testing.T) {
	for value, want := range map[string]string{
		"\t 1 \t2\t ": "1 \t2", " \t": "", "\xa01\xa0 ": "\u00a01\u00a0", "\x851\x85": "\u00851\u0085",
		"\v1\f": "\v1\f", "\x1c1\x1f": "\x1c1\x1f", "M\xfcnchen": "München",
	} {
		if got := serverText(value); got != want {
			t.Errorf("%q: %q, want %q", value, got, want)
		}
	}
}

func TestRepeatedNames(t *testing.T) {
	for _, text := range []string{
		`{"audience":"a","audience":"b"}`, `{"audience":"a","max_age":1,"\u0061udience":"a"}`,
		`{"audience":"a","fields":{"x":{},"y":{},"x":{}}}`,
		`{"audience":"a","fields":{"x":{"required":[],"required":[]}}}`,
	} {
		if _, err := ParsePolicy([]byte(text)); err == nil || !strings.Contains(err.Error(), "repeated name") {
			t.Errorf("%s: %v", text, err)
		}
	}
	if _, err := ParsePolicy([]byte(`{"audience":"a","fields":{"audience":{"allowed":["x","x"]},"fields":{}}}`)); err != nil {
		t.Error(err)
	}
	if _, err := ParseCredential([]byte(strings.Replace(testCredential, "{", `{"id":"a",`, 1))); err == nil {
		t.Error("accepted a credential with a repeated name")
	}
}

func TestKeyLength(t *testing.T) {
	for _, size := range []int{0, 16, 31, 32, 33, 64} {
		text := fmt.Sprintf(`{"kind":"user","id":"a","key_id":"k","generation":1,"key":%q}`, b64(make([]byte, size)))
		if _, err := ParseCredential([]byte(text)); (err == nil) != (size == 32) {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}

func TestParseCredential(t *testing.T) {
	c := credential(t)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} {
		for _, value := range []any{c, &c, Transport{Credential: c}} {
			if text := fmt.Sprintf(verb, value); !strings.Contains(text, `Credential(agent "bot")`) {
				t.Errorf("%s prints %s", verb, text)
			}
		}
	}
	for _, change := range [][2]string{
		{`"agent"`, `"unknown"`}, {`"bot"`, `""`}, {`"bot"`, `null`}, {`"k1"`, `""`}, {`:1,`, `:0,`}, {`:1,`, `:true,`},
		{`"AAEC`, `"`}, {`"AAEC`, `"!!!!`}, {`"key":`, `"kee":`}, {`"kind"`, `"Kind"`},
	} {
		if _, err := ParseCredential([]byte(strings.Replace(testCredential, change[0], change[1], 1))); err == nil {
			t.Errorf("accepted %s", change)
		}
	}
	if _, err := Sign(Credential{}, Policy{Audience: "a", MaxAge: 60}, "GET", "/", nil, nil, nil); err == nil {
		t.Error("Sign accepted an empty credential")
	}
}

func TestTokenTooLong(t *testing.T) {
	p := Policy{Audience: "a", MaxAge: 60, Fields: map[string]FieldRule{}}
	fields := map[string]string{}
	for i := 0; i < 20; i++ {
		name := fmt.Sprint("f", i)
		p.Fields[name], fields[name] = FieldRule{}, strings.Repeat("x", 200)
	}
	if _, err := Sign(credential(t), p, "GET", "/", nil, nil, fields); err == nil {
		t.Error("no error")
	}
}
