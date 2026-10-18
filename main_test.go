package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// Unit tests must be hermetic: ignore any proxy configured in the outer
// environment. This must run before the first probe, because
// http.ProxyFromEnvironment memoizes the environment on first use.
func TestMain(m *testing.M) {
	for _, k := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "no_proxy",
	} {
		os.Unsetenv(k)
	}
	os.Exit(m.Run())
}

func TestParseTargetURL(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "https://example.com/path", want: "https://example.com/path"},
		{in: "http://example.com", want: "http://example.com"},
		{in: "example.com", want: "https://example.com"}, // scheme defaults to https
		{in: "example.com/x", want: "https://example.com/x"},
		{in: "  https://example.com  ", want: "https://example.com"},
		{in: "", wantErr: true},
		{in: "ftp://example.com", wantErr: true},
		{in: "https://", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			u, err := parseTargetURL(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseTargetURL(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			}
			if err == nil && u.String() != tt.want {
				t.Errorf("parseTargetURL(%q) = %q, want %q", tt.in, u.String(), tt.want)
			}
		})
	}
}

func TestProbeHTTPOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ev := probe(mustURL(t, srv.URL))
	if ev.Status != "ok" {
		t.Fatalf("expected ok, got %+v", ev)
	}
	if ev.HTTPStatus != 200 {
		t.Errorf("http_status = %d, want 200", ev.HTTPStatus)
	}
	if ev.FailedStage != "" {
		t.Errorf("failed_stage should be empty, got %q", ev.FailedStage)
	}
	if ev.TLSVersion != "" {
		t.Errorf("plain http should have no tls_version, got %q", ev.TLSVersion)
	}
	if ev.TCPConnectMS < 0 || ev.HTTPMS < 0 {
		t.Errorf("negative timing: %+v", ev)
	}
}

func TestProbeHTTPStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	ev := probe(mustURL(t, srv.URL))
	if ev.Status != "fail" || ev.FailedStage != stageHTTP {
		t.Fatalf("expected http failure, got %+v", ev)
	}
	if ev.HTTPStatus != 500 {
		t.Errorf("http_status = %d, want 500", ev.HTTPStatus)
	}
}

// The httptest TLS server uses a self-signed cert, and we verify (no skip),
// so the handshake must be reported as a TLS-stage failure.
func TestProbeHTTPSBadCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // silence the aborted-handshake log

	ev := probe(mustURL(t, srv.URL))
	if ev.Status != "fail" || ev.FailedStage != stageTLS {
		t.Fatalf("expected tls failure, got %+v", ev)
	}
	if ev.Error == "" {
		t.Error("expected a non-empty error message")
	}
}

func TestProbeTCPRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close() // closed port -> connection refused

	ev := probe(mustURL(t, fmt.Sprintf("http://127.0.0.1:%d/", port)))
	if ev.Status != "fail" || ev.FailedStage != stageTCP {
		t.Fatalf("expected tcp failure, got %+v", ev)
	}
}

func TestProbeDNSFailure(t *testing.T) {
	ev := probe(mustURL(t, "http://no-such-host.invalid/"))
	if ev.Status != "fail" || ev.FailedStage != stageDNS {
		t.Fatalf("expected dns failure, got %+v", ev)
	}
}

func TestClassifyStage(t *testing.T) {
	if s := classifyStage(fmt.Errorf("x509: certificate signed by unknown authority")); s != stageTLS {
		t.Errorf("x509 -> %s, want %s", s, stageTLS)
	}
	if s := classifyStage(&net.DNSError{Err: "no such host"}); s != stageDNS {
		t.Errorf("dns error -> %s, want %s", s, stageDNS)
	}
	if s := classifyStage(&net.OpError{Op: "dial", Err: fmt.Errorf("refused")}); s != stageTCP {
		t.Errorf("dial op error -> %s, want %s", s, stageTCP)
	}
	if s := classifyStage(fmt.Errorf("unexpected response")); s != stageHTTP {
		t.Errorf("other -> %s, want %s", s, stageHTTP)
	}
}

func TestFailBuildsFailureResult(t *testing.T) {
	start := time.Now()
	ev := fail(probeResult{Status: "ok"}, stageTCP, "connection refused", start)
	if ev.Status != "fail" || ev.FailedStage != stageTCP || ev.Error != "connection refused" {
		t.Fatalf("unexpected failure result: %+v", ev)
	}
}

func TestProbeResultIsValidJSONLine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	raw := probe(mustURL(t, srv.URL))
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	if err := enc.Encode(raw); err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !strings.HasSuffix(buf.String(), "\n") {
		t.Error("JSON line must end with a newline")
	}

	var decoded probeResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decoded.URL != raw.URL || decoded.Status != raw.Status {
		t.Errorf("round-trip mismatch: %+v vs %+v", decoded, raw)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := parseTargetURL(raw)
	if err != nil {
		t.Fatalf("parseTargetURL(%q): %v", raw, err)
	}
	return u
}
