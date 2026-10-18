package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// Fixed, common-sense timing. Not configurable.
const (
	probeTimeout  = 10 * time.Second // whole-probe deadline
	probeInterval = 10 * time.Second // repeat delay between probes
)

// Failure stages, in the order they are attempted.
const (
	stageDNS  = "dns"
	stageTCP  = "tcp"
	stageTLS  = "tls"
	stageHTTP = "http"
)

type probeResult struct {
	Timestamp      string `json:"timestamp"`
	URL            string `json:"url"`
	Status         string `json:"status"`
	FailedStage    string `json:"failed_stage,omitempty"`
	Error          string `json:"error,omitempty"`
	DNSMS          int64  `json:"dns_ms,omitempty"`
	TCPConnectMS   int64  `json:"tcp_connect_ms,omitempty"`
	TLSHandshakeMS int64  `json:"tls_handshake_ms,omitempty"`
	HTTPMS         int64  `json:"http_ms,omitempty"`
	TotalMS        int64  `json:"total_ms"`
	HTTPStatus     int    `json:"http_status,omitempty"`
	TLSVersion     string `json:"tls_version,omitempty"`
}

func main() {
	if len(os.Args) != 2 || os.Args[1] == "-h" || os.Args[1] == "--help" {
		usage()
	}

	u, err := parseTargetURL(os.Args[1])
	if err != nil {
		exitf("%v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		cancel()
	}()

	// Single writer, so JSON lines never interleave.
	enc := json.NewEncoder(os.Stdout)
	ticker := time.NewTicker(probeInterval)
	defer ticker.Stop()

	for {
		if err := enc.Encode(probe(u)); err != nil {
			fmt.Fprintf(os.Stderr, "output error: %v\n", err)
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `usage: netyosa <http(s) URL>

Probes the URL and reports which stage is failing: %s, %s, %s, %s.
One JSON line per probe, every %s, until interrupted.

example:
  netyosa https://example.com/
`, stageDNS, stageTCP, stageTLS, stageHTTP, probeInterval)
	os.Exit(2)
}

func parseTargetURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("no URL given")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return nil, fmt.Errorf("unsupported scheme %q (only http and https)", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("URL has no host")
	}
	return u, nil
}

// probe performs exactly one request and reports the stage that failed.
func probe(u *url.URL) probeResult {
	start := time.Now()
	res := probeResult{
		Timestamp: start.UTC().Format(time.RFC3339Nano),
		URL:       u.String(),
		Status:    "ok",
	}

	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()

	var (
		dnsStart, dnsDone         time.Time
		connectStart, connectDone time.Time
		tlsStart, tlsDone         time.Time
		firstByte                 time.Time
		stage                     string
		tlsState                  tls.ConnectionState
	)

	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone: func(info httptrace.DNSDoneInfo) {
			dnsDone = time.Now()
			if info.Err != nil {
				stage = stageDNS
			}
		},
		ConnectStart: func(string, string) { connectStart = time.Now() },
		ConnectDone: func(_, _ string, err error) {
			connectDone = time.Now()
			if err != nil {
				stage = stageTCP
			}
		},
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			tlsDone = time.Now()
			tlsState = cs
			if err != nil {
				stage = stageTLS
			}
		},
		GotFirstResponseByte: func() { firstByte = time.Now() },
	}

	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment, // honor HTTP(S)_PROXY / NO_PROXY
		DisableKeepAlives:   true,
		DialContext:         (&net.Dialer{Timeout: probeTimeout}).DialContext,
		TLSHandshakeTimeout: probeTimeout,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: probeTimeout}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fail(res, stageHTTP, err.Error(), start)
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	req.Header.Set("User-Agent", "netyosa/1.0")

	resp, err := client.Do(req)

	res.DNSMS = msBetween(dnsStart, dnsDone)
	res.TCPConnectMS = msBetween(connectStart, connectDone)
	res.TLSHandshakeMS = msBetween(tlsStart, tlsDone)
	connReady := connectDone
	if !tlsDone.IsZero() {
		connReady = tlsDone
	}
	res.HTTPMS = msBetween(connReady, firstByte)

	if err != nil {
		if stage == "" {
			stage = classifyStage(err)
		}
		return fail(res, stage, cleanErr(err), start)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))

	res.HTTPStatus = resp.StatusCode
	if tlsState.Version != 0 {
		res.TLSVersion = tlsVersionString(tlsState.Version)
	}
	if resp.StatusCode >= 400 {
		return fail(res, stageHTTP, fmt.Sprintf("http status %d", resp.StatusCode), start)
	}
	res.TotalMS = time.Since(start).Milliseconds()
	return res
}

// classifyStage is a fallback for errors that did not trip a trace callback.
func classifyStage(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return stageDNS
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return stageTLS
	}
	var recordErr *tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return stageTLS
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return stageTCP
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "x509") || strings.Contains(msg, "tls:") || strings.Contains(msg, "certificate") {
		return stageTLS
	}
	return stageHTTP
}

func fail(res probeResult, stage, msg string, start time.Time) probeResult {
	res.Status = "fail"
	res.FailedStage = stage
	res.Error = msg
	res.TotalMS = time.Since(start).Milliseconds()
	return res
}

// cleanErr drops the "Get \"url\": " wrapper so the error names the real cause.
func cleanErr(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err.Error()
	}
	return err.Error()
}

func msBetween(from, to time.Time) int64 {
	if from.IsZero() || to.IsZero() || to.Before(from) {
		return 0
	}
	return to.Sub(from).Milliseconds()
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%x", v)
	}
}

func exitf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
