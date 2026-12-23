package agentmine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Transport is an http.RoundTripper that signs every request:
//
//	client := &http.Client{Transport: &agentmine.Transport{Credential: c, Policy: p, Fields: f}}
//
// It reads the whole request body into memory. After a redirect to another
// scheme, host or port it sends requests without a signature. Do not change the
// Transport while requests are running.
type Transport struct {
	Credential Credential
	Policy     Policy
	Fields     map[string]string

	// FieldsFunc replaces Fields when values change between requests. It must
	// be safe for concurrent use and must not modify the request.
	FieldsFunc func(*http.Request) map[string]string

	// Base sends the signed requests. nil means http.DefaultTransport. It must
	// not change the address, body or signed headers.
	Base http.RoundTripper
}

// RoundTrip implements http.RoundTripper. It does not modify req, but it reads
// and closes req.Body, as every RoundTripper does.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	out, err := t.prepare(req)
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, fmt.Errorf("cannot sign the request: %w", err)
	}
	resp, err := t.base().RoundTrip(out)
	if resp != nil {
		resp.Request = req // the copy holds the signature
	}
	return resp, err
}

// CloseIdleConnections lets http.Client.CloseIdleConnections reach Base.
func (t *Transport) CloseIdleConnections() {
	if base, ok := t.base().(interface{ CloseIdleConnections() }); ok {
		base.CloseIdleConnections()
	}
}

func (t *Transport) base() http.RoundTripper {
	if t.Base != nil {
		return t.Base
	}
	return http.DefaultTransport
}

func (t *Transport) prepare(req *http.Request) (*http.Request, error) {
	if req.URL == nil {
		return nil, errors.New("the request has no URL")
	}
	out := req.Clone(req.Context())
	if out.Header == nil {
		out.Header = http.Header{}
	}
	deleteHeader(out.Header, Header)
	if leftOrigin(req) {
		return out, nil
	}

	// RequestURI is what net/http sends. URL.Path is decoded, and EscapedPath
	// is empty for "http://host".
	target := req.URL.RequestURI()
	if req.URL.Opaque != "" && (target[0] != '/' || strings.HasPrefix(req.URL.Opaque, "//")) {
		return nil, errors.New("URL.Opaque must be a path")
	}
	for i := 0; i < len(target); i++ {
		if target[i] <= ' ' || target[i] > '~' {
			return nil, errors.New("the path or query has characters that are not percent-encoded")
		}
	}
	header, err := t.pinHeaders(out)
	if err != nil {
		return nil, err
	}
	body, err := readBody(req)
	if err != nil {
		return nil, err
	}
	fields := t.Fields
	if t.FieldsFunc != nil {
		fields = t.FieldsFunc(req)
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	token, err := Sign(t.Credential, t.Policy, method, target, header, body, fields)
	if err != nil {
		return nil, err
	}
	out.Header.Set(Header, token)
	if req.Body != nil {
		out.ContentLength = int64(len(body))
		out.GetBody = func() (io.ReadCloser, error) {
			if len(body) == 0 {
				return http.NoBody, nil
			}
			return io.NopCloser(bytes.NewReader(body)), nil
		}
		out.Body, _ = out.GetBody()
	}
	return out, nil
}

// pinHeaders makes sure that net/http sends the signed headers of out as they
// are signed, and returns the headers to sign.
func (t *Transport) pinHeaders(out *http.Request) (http.Header, error) {
	signed := http.Header{}
	for _, name := range t.Policy.signedHeaders() {
		key := http.CanonicalHeaderKey(name)
		values := headerValues(out.Header, name)
		switch name {
		case "connection", "content-length", "trailer", "transfer-encoding":
			// net/http writes these itself
			return nil, fmt.Errorf("signed header %q is not supported in Go", name)
		case "host":
			host := out.Host
			if host == "" {
				host = out.URL.Host
			}
			for i := 0; i < len(host); i++ {
				if host[i] > '~' || host[i] == '%' {
					return nil, errors.New("a signed host must be ASCII and have no IPv6 zone")
				}
			}
			signed[key] = []string{host}
			continue // net/http ignores Host in the header map
		case "user-agent":
			// net/http sends only the first value, or its own if there is none
			if len(values) == 0 {
				values = []string{"Go-http-client/1.1"}
			}
			values = []string{strings.Trim(values[0], " \t")}
			deleteHeader(out.Header, name)
			out.Header[key] = values
			if values[0] != "" { // net/http does not send an empty one
				signed[key] = values
			}
			continue
		case "accept-encoding":
			// Otherwise net/http can add its own value after signing
			if len(values) == 0 {
				values = []string{"identity"}
			}
		}
		deleteHeader(out.Header, name)
		if len(values) > 0 {
			out.Header[key] = values
			signed[key] = values
		}
	}
	return signed, nil
}

func readBody(req *http.Request) ([]byte, error) {
	if len(req.Trailer) > 0 {
		return nil, errors.New("trailers are not supported")
	}
	if req.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(req.Body)
	if closeErr := req.Body.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	if req.ContentLength > 0 && req.ContentLength != int64(len(body)) {
		return nil, fmt.Errorf("ContentLength is %d but the body has %d bytes", req.ContentLength, len(body))
	}
	return body, nil
}

func deleteHeader(header http.Header, name string) {
	for key := range header {
		if strings.EqualFold(key, name) {
			delete(header, key)
		}
	}
}

// leftOrigin reports whether any earlier request of a redirect chain went to
// another origin. A foreign host can thus not choose a request that is signed,
// not even by a redirect back.
func leftOrigin(req *http.Request) bool {
	for r := req; r.Response != nil; r = r.Response.Request {
		previous := r.Response.Request
		if previous == nil || previous.URL == nil || origin(previous.URL) != origin(req.URL) {
			return true
		}
	}
	return false
}

func origin(u *url.URL) string {
	scheme, port := strings.ToLower(u.Scheme), u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	return scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}
