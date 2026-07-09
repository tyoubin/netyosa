package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// ---------- config types ----------

type targetFileConfig struct {
	Name           string `json:"name"`
	Host           string `json:"host"`
	Port           int    `json:"port,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
	Interval       string `json:"interval,omitempty"`
	ResolveTimeout string `json:"resolve_timeout,omitempty"`
	TCPTimeout     string `json:"tcp_timeout,omitempty"`
	TLSTimeout     string `json:"tls_timeout,omitempty"`
	HTTPTimeout    string `json:"http_timeout,omitempty"`
	HTTPMethod     string `json:"http_method,omitempty"`
	HTTPPath       string `json:"http_path,omitempty"`
	ExpectedStatus int    `json:"expected_status,omitempty"`
}

type fileConfig struct {
	Targets            []targetFileConfig `json:"targets"`
	Interval           string             `json:"interval"`
	ResolveTimeout     string             `json:"resolve_timeout"`
	TCPTimeout         string             `json:"tcp_timeout"`
	TLSTimeout         string             `json:"tls_timeout"`
	HTTPTimeout        string             `json:"http_timeout"`
	ReportSuccess      bool               `json:"report_success"`
	InsecureSkipVerify bool               `json:"insecure_skip_verify"`
	LogFile            string             `json:"log_file"`
}

type runtimeTarget struct {
	Name           string
	Host           string
	Port           int
	Protocol       string
	Interval       time.Duration
	ResolveTimeout time.Duration
	TCPTimeout     time.Duration
	TLSTimeout     time.Duration
	HTTPTimeout    time.Duration
	HTTPMethod     string
	HTTPPath       string
	ExpectedStatus int
}

type runtimeConfig struct {
	Targets            []runtimeTarget
	ReportSuccess      bool
	InsecureSkipVerify bool
	LogFile            string
}

// ---------- probe event ----------

type probeEvent struct {
	Timestamp       string   `json:"timestamp"`
	TargetName      string   `json:"target_name"`
	Status          string   `json:"status"`
	FailureLayer    string   `json:"failure_layer,omitempty"`
	Error           string   `json:"error,omitempty"`
	TargetHost      string   `json:"target_host"`
	TargetPort      int      `json:"target_port"`
	Protocol        string   `json:"protocol"`
	ResolvedIPs     []string `json:"resolved_ips,omitempty"`
	SelectedIP      string   `json:"selected_ip,omitempty"`
	ResolveMS       int64    `json:"resolve_ms,omitempty"`
	TCPConnectMS    int64    `json:"tcp_connect_ms,omitempty"`
	TLSHandshakeMS  int64    `json:"tls_handshake_ms,omitempty"`
	HTTPMS          int64    `json:"http_ms,omitempty"`
	TotalMS         int64    `json:"total_ms,omitempty"`
	TLSVersion      string   `json:"tls_version,omitempty"`
	TLSCipher       string   `json:"tls_cipher,omitempty"`
	TLSALPN         string   `json:"tls_alpn,omitempty"`
	TLSCertNotAfter string   `json:"tls_cert_not_after,omitempty"`
	HTTPStatus      int      `json:"http_status,omitempty"`
	HTTPMethod      string   `json:"http_method,omitempty"`
	HTTPPath        string   `json:"http_path,omitempty"`
	Notes           string   `json:"notes,omitempty"`
}

// ---------- CLI ----------

type cliOptions struct {
	ConfigPath string
	Once       bool
}

func main() {
	opts, cliTarget, cliGlobal, seen := parseFlags()

	cfg, err := buildConfig(opts, cliTarget, cliGlobal, seen)
	if err != nil {
		exitf("%v", err)
	}

	runCfg, err := buildRuntimeConfig(cfg)
	if err != nil {
		exitf("config error: %v", err)
	}

	if len(runCfg.Targets) == 0 {
		exitf("no targets configured (use --host or add targets to config)")
	}

	logW, err := openLogWriter(runCfg.LogFile)
	if err != nil {
		exitf("log file: %v", err)
	}
	defer func() {
		if logW != nil {
			logW.Close()
		}
	}()

	out := newEventWriter(logW)

	if opts.Once {
		for i := range runCfg.Targets {
			event := runProbe(&runCfg.Targets[i], runCfg.InsecureSkipVerify)
			if event.Status == "fail" || runCfg.ReportSuccess {
				out.write(event)
			}
		}
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	for i := range runCfg.Targets {
		wg.Add(1)
		go func(t *runtimeTarget) {
			defer wg.Done()
			runLoop(ctx, t, runCfg.InsecureSkipVerify, runCfg.ReportSuccess, out)
		}(&runCfg.Targets[i])
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	cancel()
	wg.Wait()
}

func parseFlags() (cliOptions, targetFileConfig, fileConfig, map[string]bool) {
	var opts cliOptions
	var t targetFileConfig
	var g fileConfig

	flag.StringVar(&opts.ConfigPath, "config", "", "Path to JSON config file")
	flag.BoolVar(&opts.Once, "once", false, "Run probes once and exit")

	flag.StringVar(&t.Host, "host", "", "Target hostname (creates an implicit target)")
	flag.IntVar(&t.Port, "port", 0, "Target port")
	flag.StringVar(&t.Protocol, "protocol", "", "Protocol: tcp, tls, https, h3")
	flag.StringVar(&t.Name, "name", "", "Target name for output")
	flag.StringVar(&t.HTTPMethod, "http-method", "", "HTTP request method")
	flag.StringVar(&t.HTTPPath, "http-path", "", "HTTP request path")
	flag.IntVar(&t.ExpectedStatus, "expected-status", 0, "Expected HTTP status code")

	flag.StringVar(&g.Interval, "interval", "", "Probe interval (global default)")
	flag.StringVar(&g.ResolveTimeout, "resolve-timeout", "", "DNS resolve timeout")
	flag.StringVar(&g.TCPTimeout, "tcp-timeout", "", "TCP connect timeout")
	flag.StringVar(&g.TLSTimeout, "tls-timeout", "", "TLS handshake timeout")
	flag.StringVar(&g.HTTPTimeout, "http-timeout", "", "HTTP transaction timeout")
	flag.BoolVar(&g.ReportSuccess, "report-success", false, "Log successful probes too")
	flag.BoolVar(&g.InsecureSkipVerify, "insecure-skip-verify", false, "Skip TLS verification (debug only)")
	flag.StringVar(&g.LogFile, "log-file", "", "Write JSON lines to this file")

	flag.Parse()

	seen := map[string]bool{}
	flag.CommandLine.Visit(func(f *flag.Flag) {
		seen[f.Name] = true
	})

	return opts, t, g, seen
}

// ---------- config loading ----------

func buildConfig(opts cliOptions, cliTarget targetFileConfig, cliGlobal fileConfig, seen map[string]bool) (fileConfig, error) {
	var cfg fileConfig

	if opts.ConfigPath != "" {
		raw, err := os.ReadFile(opts.ConfigPath)
		if err != nil {
			return cfg, fmt.Errorf("read config %s: %w", opts.ConfigPath, err)
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, fmt.Errorf("parse config %s: %w", opts.ConfigPath, err)
		}
	}

	if seen["interval"] {
		cfg.Interval = cliGlobal.Interval
	}
	if seen["resolve-timeout"] {
		cfg.ResolveTimeout = cliGlobal.ResolveTimeout
	}
	if seen["tcp-timeout"] {
		cfg.TCPTimeout = cliGlobal.TCPTimeout
	}
	if seen["tls-timeout"] {
		cfg.TLSTimeout = cliGlobal.TLSTimeout
	}
	if seen["http-timeout"] {
		cfg.HTTPTimeout = cliGlobal.HTTPTimeout
	}
	if seen["report-success"] {
		cfg.ReportSuccess = cliGlobal.ReportSuccess
	}
	if seen["insecure-skip-verify"] {
		cfg.InsecureSkipVerify = cliGlobal.InsecureSkipVerify
	}
	if seen["log-file"] {
		cfg.LogFile = cliGlobal.LogFile
	}

	if seen["host"] {
		cfg.Targets = append(cfg.Targets, cliTarget)
	}

	return cfg, nil
}

func buildRuntimeConfig(cfg fileConfig) (runtimeConfig, error) {
	globalInterval := durOrDefault(cfg.Interval, "10s")
	globalResolve := durOrDefault(cfg.ResolveTimeout, "3s")
	globalTCP := durOrDefault(cfg.TCPTimeout, "3s")
	globalTLS := durOrDefault(cfg.TLSTimeout, "4s")
	globalHTTP := durOrDefault(cfg.HTTPTimeout, "6s")

	var targets []runtimeTarget
	for _, t := range cfg.Targets {
		host := strings.TrimSpace(t.Host)
		if host == "" {
			return runtimeConfig{}, errors.New("target host is required")
		}

		protocol := strings.ToLower(strings.TrimSpace(t.Protocol))
		if protocol == "" {
			protocol = "https"
		}
		switch protocol {
		case "tcp", "tls", "https", "h3":
		default:
			return runtimeConfig{}, fmt.Errorf("unsupported protocol %q for target %q", protocol, t.Name)
		}

		port := t.Port
		if port == 0 {
			switch protocol {
			case "tcp":
				port = 80
			default:
				port = 443
			}
		}
		if port < 1 || port > 65535 {
			return runtimeConfig{}, fmt.Errorf("invalid port %d for target %q", port, t.Name)
		}

		var interval, resolve, tcpTO, tlsTO, httpTO time.Duration

		if t.Interval != "" {
			var e error
			interval, e = parseDur(t.Interval, "interval")
			if e != nil {
				return runtimeConfig{}, fmt.Errorf("target %q: %v", t.Name, e)
			}
		} else {
			interval = globalInterval
		}
		if t.ResolveTimeout != "" {
			var e error
			resolve, e = parseDur(t.ResolveTimeout, "resolve_timeout")
			if e != nil {
				return runtimeConfig{}, fmt.Errorf("target %q: %v", t.Name, e)
			}
		} else {
			resolve = globalResolve
		}
		if t.TCPTimeout != "" {
			var e error
			tcpTO, e = parseDur(t.TCPTimeout, "tcp_timeout")
			if e != nil {
				return runtimeConfig{}, fmt.Errorf("target %q: %v", t.Name, e)
			}
		} else {
			tcpTO = globalTCP
		}
		if t.TLSTimeout != "" {
			var e error
			tlsTO, e = parseDur(t.TLSTimeout, "tls_timeout")
			if e != nil {
				return runtimeConfig{}, fmt.Errorf("target %q: %v", t.Name, e)
			}
		} else {
			tlsTO = globalTLS
		}
		if t.HTTPTimeout != "" {
			var e error
			httpTO, e = parseDur(t.HTTPTimeout, "http_timeout")
			if e != nil {
				return runtimeConfig{}, fmt.Errorf("target %q: %v", t.Name, e)
			}
		} else {
			httpTO = globalHTTP
		}

		name := strings.TrimSpace(t.Name)
		if name == "" {
			name = host
		}

		httpMethod := strings.ToUpper(strings.TrimSpace(t.HTTPMethod))
		if httpMethod == "" {
			httpMethod = "GET"
		}

		httpPath := strings.TrimSpace(t.HTTPPath)
		if httpPath == "" {
			httpPath = "/"
		}

		expectedStatus := t.ExpectedStatus
		if expectedStatus == 0 {
			expectedStatus = 200
		}

		targets = append(targets, runtimeTarget{
			Name:           name,
			Host:           host,
			Port:           port,
			Protocol:       protocol,
			Interval:       interval,
			ResolveTimeout: resolve,
			TCPTimeout:     tcpTO,
			TLSTimeout:     tlsTO,
			HTTPTimeout:    httpTO,
			HTTPMethod:     httpMethod,
			HTTPPath:       httpPath,
			ExpectedStatus: expectedStatus,
		})
	}

	return runtimeConfig{
		Targets:            targets,
		ReportSuccess:      cfg.ReportSuccess,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		LogFile:            cfg.LogFile,
	}, nil
}

func parseDur(s, field string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("%s is required", field)
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid %s %q", field, s)
	}
	return d, nil
}

func durOrDefault(s, fallback string) time.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		d, _ := time.ParseDuration(fallback)
		return d
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		d, _ = time.ParseDuration(fallback)
		return d
	}
	return d
}

// ---------- logging / output ----------

// eventWriter serializes JSONL writes so concurrent probes do not interleave lines.
type eventWriter struct {
	mu   sync.Mutex
	out  io.Writer // usually os.Stdout
	logW io.Writer // optional append-only file; may be nil
}

func newEventWriter(logW io.Writer) *eventWriter {
	return &eventWriter{out: os.Stdout, logW: logW}
}

func openLogWriter(path string) (*os.File, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
}

func (w *eventWriter) write(event probeEvent) {
	line, err := json.Marshal(event)
	if err != nil {
		fmt.Fprintf(os.Stderr, "json marshal failed: %v\n", err)
		return
	}
	line = append(line, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	_, _ = w.out.Write(line)
	if w.logW != nil {
		_, _ = w.logW.Write(line)
	}
}

func exitf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

// ---------- probe loop ----------

func runLoop(ctx context.Context, t *runtimeTarget, insecureSkip, reportSuccess bool, out *eventWriter) {
	probe := func() {
		event := runProbe(t, insecureSkip)
		if event.Status == "fail" || reportSuccess {
			out.write(event)
		}
	}

	probe()

	ticker := time.NewTicker(t.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			probe()
		case <-ctx.Done():
			return
		}
	}
}

// ---------- probe pipeline ----------

func runProbe(t *runtimeTarget, insecureSkip bool) probeEvent {
	start := time.Now()

	event := probeEvent{
		Timestamp:  start.UTC().Format(time.RFC3339Nano),
		Status:     "ok",
		TargetName: t.Name,
		TargetHost: t.Host,
		TargetPort: t.Port,
		Protocol:   t.Protocol,
		HTTPMethod: t.HTTPMethod,
		HTTPPath:   t.HTTPPath,
	}

	_, resolvedIPs, resolveMS, resolveErr := resolveTarget(t)
	event.ResolveMS = resolveMS
	if len(resolvedIPs) > 0 {
		event.ResolvedIPs = resolvedIPs
	}
	if resolveErr != nil {
		return fail(event, "layer3", fmt.Sprintf("dns resolution failed: %v", resolveErr), start)
	}

	var selectedIP string
	var tcpErr error
	var tcpMS int64

	// TCP-based protocols: try resolved IPs in order until one connects.
	// (Sequential fallback, not Happy Eyeballs racing.)
	if t.Protocol == "tcp" || t.Protocol == "tls" || t.Protocol == "https" {
		for _, ip := range resolvedIPs {
			selectedIP = ip
			tcpMS, tcpErr = checkTCP(ip, t.Port, t.TCPTimeout)
			if tcpErr == nil {
				break
			}
		}
		event.SelectedIP = selectedIP
		event.TCPConnectMS = tcpMS
		if tcpErr != nil {
			layer := classifyDialFailure(tcpErr)
			return fail(event, layer, fmt.Sprintf("tcp connect failed: %v", tcpErr), start)
		}
	} else {
		// h3 (QUIC/UDP): no TCP check; remember first resolved IP for reporting.
		selectedIP = resolvedIPs[0]
		event.SelectedIP = selectedIP
	}

	// Separate TLS probe so layer5 failures are isolated from HTTP.
	// https probes will dial/handshake again in doHTTP — intentional.
	if t.Protocol == "tls" || t.Protocol == "https" {
		tlsInfo, tlsMS, tlsErr := checkTLS(selectedIP, t.Host, t.Port, t.TLSTimeout, insecureSkip)
		event.TLSHandshakeMS = tlsMS
		if tlsErr != nil {
			return fail(event, "layer5", fmt.Sprintf("tls handshake failed: %v", tlsErr), start)
		}
		event.TLSVersion = tlsVersionString(tlsInfo.Version)
		event.TLSCipher = tls.CipherSuiteName(tlsInfo.CipherSuite)
		event.TLSALPN = tlsInfo.NegotiatedProtocol
		if len(tlsInfo.PeerCertificates) > 0 {
			event.TLSCertNotAfter = tlsInfo.PeerCertificates[0].NotAfter.UTC().Format(time.RFC3339)
		}
	}

	if t.Protocol == "https" || t.Protocol == "h3" {
		var httpStatus int
		var httpMS int64
		var httpErr error

		targetURL := &url.URL{
			Scheme: "https",
			Host:   fmt.Sprintf("%s:%d", t.Host, t.Port),
			Path:   t.HTTPPath,
		}

		if t.Protocol == "https" {
			_, httpStatus, httpMS, httpErr = doHTTP(targetURL, selectedIP, t.Host, t.Port, t.HTTPMethod, t.HTTPTimeout, t.TCPTimeout, t.TLSTimeout, insecureSkip)
		} else {
			_, httpStatus, httpMS, httpErr = doHTTP3(targetURL, t.Host, t.HTTPMethod, t.HTTPTimeout, insecureSkip)
		}

		event.HTTPMS = httpMS
		event.HTTPStatus = httpStatus
		if httpErr != nil {
			layer := classifyHTTPFailure(httpErr)
			return fail(event, layer, fmt.Sprintf("http request failed: %v", httpErr), start)
		}
		if httpStatus != t.ExpectedStatus {
			return fail(event, "layer7", fmt.Sprintf("unexpected http status %d, expected %d", httpStatus, t.ExpectedStatus), start)
		}
	}

	event.TotalMS = time.Since(start).Milliseconds()
	return event
}

// ---------- layer checks ----------

func resolveTarget(t *runtimeTarget) (string, []string, int64, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), t.ResolveTimeout)
	defer cancel()

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, t.Host)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return "", nil, elapsed, err
	}
	if len(addrs) == 0 {
		return "", nil, elapsed, errors.New("no IP addresses returned")
	}

	ips := make([]string, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP.String())
	}
	return ips[0], ips, elapsed, nil
}

func checkTCP(ip string, port int, timeout time.Duration) (int64, error) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)), timeout)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return dur, err
	}
	conn.Close()
	return dur, nil
}

func checkTLS(ip, host string, port int, timeout time.Duration, skipVerify bool) (tls.ConnectionState, int64, error) {
	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}

	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)), &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: skipVerify,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return tls.ConnectionState{}, dur, err
	}
	defer conn.Close()

	return conn.ConnectionState(), dur, nil
}

func doHTTP(targetURL *url.URL, ip, host string, port int, method string, httpTimeout, tcpTimeout, tlsTimeout time.Duration, skipVerify bool) ([]byte, int, int64, error) {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: tcpTimeout}
			return d.DialContext(ctx, network, net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
		},
		TLSClientConfig: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: skipVerify,
			MinVersion:         tls.VersionTLS12,
		},
		TLSHandshakeTimeout: tlsTimeout,
		DisableKeepAlives:   true,
	}

	client := &http.Client{
		Timeout:   httpTimeout,
		Transport: transport,
	}

	req, err := http.NewRequest(method, targetURL.String(), nil)
	if err != nil {
		return nil, 0, 0, err
	}
	req.Header.Set("User-Agent", "netyosa/1.0")

	start := time.Now()
	resp, err := client.Do(req)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return nil, 0, dur, err
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if readErr != nil {
		return nil, resp.StatusCode, dur, readErr
	}
	return body, resp.StatusCode, dur, nil
}

func doHTTP3(targetURL *url.URL, host string, method string, timeout time.Duration, skipVerify bool) ([]byte, int, int64, error) {
	roundTripper := &http3.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: skipVerify,
		},
	}
	defer roundTripper.Close()

	client := &http.Client{
		Transport: roundTripper,
		Timeout:   timeout,
	}

	req, err := http.NewRequest(method, targetURL.String(), nil)
	if err != nil {
		return nil, 0, 0, err
	}
	req.Header.Set("User-Agent", "netyosa/1.0")

	start := time.Now()
	resp, err := client.Do(req)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return nil, 0, dur, err
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if readErr != nil {
		return nil, resp.StatusCode, dur, readErr
	}
	return body, resp.StatusCode, dur, nil
}

// ---------- classification ----------

func classifyDialFailure(err error) string {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if errors.Is(opErr.Err, syscall.ENETUNREACH) ||
			errors.Is(opErr.Err, syscall.EHOSTUNREACH) {
			return "layer3"
		}
		if errors.Is(opErr.Err, syscall.ECONNREFUSED) {
			return "layer4"
		}
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "layer4"
	}

	return "layer4"
}

func classifyHTTPFailure(err error) string {
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return "layer5"
	}
	// Wrapped TLS/x509 errors often lose typed identity; message match is the fallback.
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "x509") || strings.Contains(msg, "tls:") || strings.Contains(msg, "certificate") {
		return "layer5"
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if errors.Is(opErr.Err, syscall.ENETUNREACH) ||
			errors.Is(opErr.Err, syscall.EHOSTUNREACH) {
			return "layer3"
		}
		if errors.Is(opErr.Err, syscall.ECONNREFUSED) {
			return "layer4"
		}
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "layer4"
	}

	return "layer7"
}

// ---------- helpers ----------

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

func fail(event probeEvent, layer, errMsg string, start time.Time) probeEvent {
	event.Status = "fail"
	event.FailureLayer = layer
	event.Error = errMsg
	event.TotalMS = time.Since(start).Milliseconds()
	return event
}
