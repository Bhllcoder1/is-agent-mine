// Package agentmine signs HTTP requests in the version 1 format of SECURITY.md.
package agentmine

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Header is the name of the HTTP header that carries the signature.
const Header = "Is-Agent-Mine-Auth"

const (
	requestContext = "is-agent-mine/v1/request"
	version        = "v1"
	maxToken       = 4096
	maxID          = 200

	// The characters that HTTP allows in a header name
	tokenChars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// Credential is what one client or agent holds. Read it with LoadCredential
// or ParseCredential. Its key is never printed.
type Credential struct {
	Kind       string // "user" or "agent"
	ID         string
	Owner      string
	KeyID      string
	Generation int64
	key        []byte
}

// Format keeps the key out of logs, for every fmt verb.
func (c Credential) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "Credential(%s %q)", c.Kind, c.ID)
}

// LoadCredential reads a file that the issue command created.
func LoadCredential(path string) (Credential, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Credential{}, err
	}
	return ParseCredential(data)
}

// ParseCredential reads the JSON text of a credential.
func ParseCredential(data []byte) (Credential, error) {
	var c Credential
	fail := func(err error) (Credential, error) {
		return Credential{}, fmt.Errorf("invalid credential: %w", err)
	}
	object, err := parseObject(data)
	if err != nil {
		return fail(err)
	}
	var key string
	for name, target := range map[string]any{
		"kind": &c.Kind, "id": &c.ID, "owner": &c.Owner,
		"key_id": &c.KeyID, "generation": &c.Generation, "key": &key,
	} {
		raw, ok := object[name]
		if !ok && name == "owner" {
			continue
		}
		if err := parseValue(raw, target); err != nil {
			return fail(fmt.Errorf("%s: %w", name, err))
		}
	}
	if c.key, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(key, "=")); err != nil {
		return fail(errors.New("key is not valid base64url"))
	}
	if err := c.validate(); err != nil {
		return fail(err)
	}
	return c, nil
}

func (c Credential) validate() error {
	if c.Kind != "user" && c.Kind != "agent" {
		return errors.New("kind must be user or agent")
	}
	if len(c.key) != sha256.Size {
		return errors.New("key must have 32 bytes")
	}
	if c.Generation < 1 || c.Generation > 1<<31 {
		return errors.New("invalid generation")
	}
	if c.Owner != "" {
		if err := checkID(c.Owner, "owner"); err != nil {
			return err
		}
	}
	if err := checkID(c.KeyID, "key_id"); err != nil {
		return err
	}
	return checkID(c.ID, "id")
}

// FieldRule says who must send a field and which values it accepts.
type FieldRule struct {
	Required []string // "user", "agent" or both
	Allowed  []string // nil: any text
}

// Policy holds the settings that client and server must agree on.
type Policy struct {
	Audience      string
	SignedHeaders []string // nil: DefaultSignedHeaders; empty: none
	MaxAge        int64    // seconds; only the server uses it
	Fields        map[string]FieldRule
}

// DefaultSignedHeaders returns the names that apply when the settings have no
// "signed_headers".
func DefaultSignedHeaders() []string { return []string{"content-encoding", "content-type"} }

// DefaultFields returns the rules that apply when the settings have no "fields".
func DefaultFields() map[string]FieldRule {
	return map[string]FieldRule{
		"client": {[]string{"user", "agent"},
			[]string{"web", "cli", "ide", "mobile", "desktop", "sdk"}},
		"client_version": {Required: []string{"user", "agent"}},
		"organization":   {},
		"session_id":     {},
		"run_id":         {Required: []string{"agent"}},
		"parent_run_id":  {},
		"trigger":        {[]string{"agent"}, []string{"user", "schedule", "agent", "api"}},
	}
}

// LoadPolicy reads the same settings file that the server uses.
func LoadPolicy(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	return ParsePolicy(data)
}

// ParsePolicy reads the JSON text of the settings. Unknown settings are errors.
func ParsePolicy(data []byte) (Policy, error) {
	p := Policy{SignedHeaders: DefaultSignedHeaders(), MaxAge: 60, Fields: DefaultFields()}
	fail := func(err error) (Policy, error) {
		return Policy{}, fmt.Errorf("invalid policy: %w", err)
	}
	object, err := parseObject(data)
	if err != nil {
		return fail(err)
	}
	for name, raw := range object {
		switch name {
		case "audience":
			err = parseValue(raw, &p.Audience)
		case "max_age":
			err = parseValue(raw, &p.MaxAge)
		case "signed_headers":
			p.SignedHeaders, err = parseList(raw)
		case "fields":
			p.Fields, err = parseFields(raw)
		default:
			err = errors.New("unknown setting")
		}
		if err != nil {
			return fail(fmt.Errorf("%q: %w", name, err))
		}
	}
	if err := p.validate(); err != nil {
		return fail(err)
	}
	return p, nil
}

func parseFields(data []byte) (map[string]FieldRule, error) {
	object, err := parseObject(data)
	if err != nil {
		return nil, err
	}
	fields := make(map[string]FieldRule, len(object))
	for field, raw := range object {
		settings, err := parseObject(raw)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", field, err)
		}
		var rule FieldRule
		for name, value := range settings {
			switch {
			case name == "required":
				rule.Required, err = parseList(value)
			case name == "allowed" && string(value) == "null":
				rule.Allowed = nil
			case name == "allowed":
				rule.Allowed, err = parseList(value)
			default:
				err = errors.New("unknown setting")
			}
			if err != nil {
				return nil, fmt.Errorf("%q: %q: %w", field, name, err)
			}
		}
		fields[field] = rule
	}
	return fields, nil
}

func (p Policy) validate() error {
	if err := checkID(p.Audience, "audience"); err != nil {
		return err
	}
	if p.MaxAge < 1 || p.MaxAge > 3600 {
		return errors.New("invalid max_age")
	}
	for _, name := range p.SignedHeaders {
		if name == "" || strings.Trim(name, tokenChars) != "" {
			return fmt.Errorf("%q is not a valid HTTP header name", name)
		}
		if strings.EqualFold(name, Header) {
			return fmt.Errorf("%s cannot be a signed header", Header)
		}
	}
	for name, rule := range p.Fields {
		if err := checkID(name, "field name"); err != nil {
			return err
		}
		for _, kind := range rule.Required {
			if kind != "user" && kind != "agent" {
				return errors.New("required can only contain 'user' and 'agent'")
			}
		}
		for _, value := range rule.Allowed {
			if err := checkID(value, "allowed"); err != nil {
				return err
			}
		}
	}
	return nil
}

// CheckFields returns an error if the values do not follow the field rules.
func (p Policy) CheckFields(kind string, values map[string]string) error {
	for name, value := range values {
		rule, ok := p.Fields[name]
		if !ok {
			return fmt.Errorf("unknown field %q", name)
		}
		if err := checkID(value, name); err != nil {
			return err
		}
		if rule.Allowed != nil && !contains(rule.Allowed, value) {
			return fmt.Errorf("field %q must be one of %q", name, rule.Allowed)
		}
	}
	for name, rule := range p.Fields {
		if _, ok := values[name]; !ok && contains(rule.Required, kind) {
			return fmt.Errorf("field %q is required for %s requests", name, kind)
		}
	}
	return nil
}

// signedHeaders returns the lowercase names, sorted and without repeats.
func (p Policy) signedHeaders() []string {
	if p.SignedHeaders == nil {
		return DefaultSignedHeaders()
	}
	var names []string
	for _, name := range p.SignedHeaders {
		if name = strings.ToLower(name); !contains(names, name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// Sign returns the value of the Header header. target is the path plus query,
// exactly as sent. Each call gives a new value, which is valid for one request.
//
// Sign uses only the headers that it receives, and signs a missing one as
// absent. So header needs every signed header that is sent, by default
// Content-Type and Content-Encoding. Go sends some headers, such as Host, that
// are not in Request.Header. Transport handles those.
func Sign(c Credential, p Policy, method, target string, header http.Header, body []byte,
	fields map[string]string) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return sign(c, p, method, target, header, body, fields, time.Now().Unix(), b64(nonce))
}

func sign(c Credential, p Policy, method, target string, header http.Header, body []byte,
	fields map[string]string, now int64, nonce string) (string, error) {
	if err := c.validate(); err != nil {
		return "", fmt.Errorf("invalid credential: %w", err)
	}
	if err := p.validate(); err != nil {
		return "", fmt.Errorf("invalid policy: %w", err)
	}
	if err := p.CheckFields(c.Kind, fields); err != nil {
		return "", err
	}
	if fields == nil {
		fields = map[string]string{} // the server rejects null
	}
	var claims bytes.Buffer
	encoder := json.NewEncoder(&claims)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(struct {
		KeyID      string            `json:"kid"`
		Kind       string            `json:"kind"`
		ID         string            `json:"id"`
		Owner      string            `json:"own"`
		Generation int64             `json:"gen"`
		Time       int64             `json:"ts"`
		Nonce      string            `json:"n"`
		Fields     map[string]string `json:"f"`
	}{c.KeyID, c.Kind, c.ID, c.Owner, c.Generation, now, nonce, fields}); err != nil {
		return "", err
	}
	meta := b64(bytes.TrimSuffix(claims.Bytes(), []byte("\n")))
	token := version + "." + meta + "." + signature(c.key, p, meta, method, target, header, body)
	if len(token) > maxToken {
		return "", errors.New("the field values are too long")
	}
	return token, nil
}

func signature(key []byte, p Policy, meta, method, target string, header http.Header, body []byte) string {
	path, query, _ := strings.Cut(target, "?")
	var signed []string
	for _, name := range p.signedHeaders() {
		values := headerValues(header, name)
		// The count separates an absent header from an empty one
		signed = append(signed, name, strconv.Itoa(len(values)))
		for _, value := range values {
			signed = append(signed, serverText(value))
		}
	}
	hash := sha256.Sum256(body)
	mac := hmac.New(sha256.New, key)
	mac.Write(pack(requestContext, p.Audience, meta, strings.ToUpper(method), path, query,
		string(pack(signed...)), string(hash[:])))
	return b64(mac.Sum(nil))
}

// headerValues ignores case, because a Header map can also hold names that are
// not canonical. The order is the one in which net/http writes them.
func headerValues(header http.Header, name string) []string {
	var keys, values []string
	for key := range header {
		if strings.EqualFold(key, name) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		values = append(values, header[key]...)
	}
	return values
}

// serverText returns the text that the server signs for a header value: it
// decodes the bytes as Latin-1, removes spaces and tabs around the value and
// nothing else, and encodes the result as UTF-8.
func serverText(value string) string {
	value = strings.Trim(value, " \t")
	runes := make([]rune, len(value))
	for i := 0; i < len(value); i++ {
		runes[i] = rune(value[i])
	}
	return string(runes)
}

// pack puts the length before every part, so that two different inputs never
// give the same bytes.
func pack(parts ...string) []byte {
	var out []byte
	for _, part := range parts {
		out = binary.BigEndian.AppendUint64(out, uint64(len(part)))
		out = append(out, part...)
	}
	return out
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func checkID(value, name string) error {
	if value == "" || !utf8.ValidString(value) || utf8.RuneCountInString(value) > maxID {
		return fmt.Errorf("invalid %s", name)
	}
	return nil
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// The parse functions are stricter than encoding/json, which ignores the case
// of names, accepts null everywhere and keeps the last of two equal names.

func parseObject(data []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("not UTF-8")
	}
	var object map[string]json.RawMessage
	if err := parseValue(data, &object); err != nil {
		return nil, err
	}
	// The text is a valid object here, so count its names again
	decoder := json.NewDecoder(bytes.NewReader(data))
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	for names := 1; decoder.More(); names++ {
		var value json.RawMessage
		if _, err := decoder.Token(); err != nil {
			return nil, err
		}
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		if names > len(object) {
			return nil, errors.New("repeated name")
		}
	}
	return object, nil
}

func parseList(data []byte) ([]string, error) {
	var items []json.RawMessage
	if err := parseValue(data, &items); err != nil {
		return nil, err
	}
	list := make([]string, len(items))
	for i, item := range items {
		if err := parseValue(item, &list[i]); err != nil {
			return nil, err
		}
	}
	return list, nil
}

func parseValue(data []byte, target any) error {
	if len(data) == 0 {
		return errors.New("missing")
	}
	if string(bytes.TrimSpace(data)) == "null" {
		return errors.New("must not be null")
	}
	return json.Unmarshal(data, target)
}
