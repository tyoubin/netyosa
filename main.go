package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/quic-go/quic-go/http3"
)

type fileConfig struct {
	EndpointURL        string `json:"endpoint_url"`
	Protocol           string `json:"protocol"`
	Interval           string `json:"interval"`
	ResolveTimeout     string `json:"resolve_timeout"`
	TCPTimeout         string `json:"tcp_timeout"`
	TLSTimeout         string `json:"tls_timeout"`
	HTTPTimeout        string `json:"http_timeout"`
	QueryName          string `json:"query_name"`
	QueryType          string `json:"query_type"`
	ExpectedRCode      int    `json:"expected_rcode"`
	ExpectedHTTPStatus int    `json:"expected_http_status"`
	ReportSuccess      bool   `json:"report_success"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	LogFile            string `json:"log_file"`
}

type runtimeConfig struct {
	EndpointURL        string
	Protocol           string
	Interval           time.Duration
	ResolveTimeout     time.Duration
	TCPTimeout         time.Duration
	TLSTimeout         time.Duration
	HTTPTimeout        time.Duration
	QueryName          string
	QueryType          string
	ExpectedRCode      int
	ExpectedHTTPStatus int
	ReportSuccess      bool
	InsecureSkipVerify bool
	LogFile            string
}

type probeEvent struct {
	Timestamp           string   `json:"timestamp"`
	Status              string   `json:"status"`
	FailureLayer        string   `json:"failure_layer,omitempty"`
	Error               string   `json:"error,omitempty"`
	EndpointURL         string   `json:"endpoint_url"`
	TargetHost          string   `json:"target_host"`
	TargetPort          string   `json:"target_port"`
	ResolvedIPs         []string `json:"resolved_ips,omitempty"`
	SelectedIP          string   `json:"selected_ip,omitempty"`
	QueryName           string   `json:"query_name"`
	QueryType           string   `json:"query_type"`
	ExpectedRCode       int      `json:"expected_rcode"`
	ObservedRCode       int      `json:"observed_rcode,omitempty"`
	AnswerCount         int      `json:"answer_count,omitempty"`
	AuthenticatedData   bool     `json:"authenticated_data,omitempty"`
	HTTPStatus          int      `json:"http_status,omitempty"`
	HTTPContentType     string   `json:"http_content_type,omitempty"`
	ResolveMS           int64    `json:"resolve_ms,omitempty"`
	TCPConnectMS        int64    `json:"tcp_connect_ms,omitempty"`
	TLSHandshakeMS      int64    `json:"tls_handshake_ms,omitempty"`
	HTTPMS              int64    `json:"http_ms,omitempty"`
	TotalMS             int64    `json:"total_ms,omitempty"`
	TLSVersion          string   `json:"tls_version,omitempty"`
	TLSCipher           string   `json:"tls_cipher,omitempty"`
	TLSALPN            string   `json:"tls_alpn,omitempty"`
	TLSCertNotAfter     string   `json:"tls_cert_not_after,omitempty"`
	Notes               string   `json:"notes,omitempty"`
	UnexpectedDNSID     bool     `json:"unexpected_dns_id,omitempty"`
	ObservedDNSID       uint16   `json:"observed_dns_id,omitempty"`
	ExpectedDNSID       uint16   `json:"expected_dns_id,omitempty"`
}

type cliOptions struct {
	ConfigPath string
	Once       bool
}

func main() {
	opts, overrides, overriddenFlags := parseFlags()

	cfg, err := loadConfig(opts.ConfigPath)
	if err != nil {
		exitf("config error: %v", err)
	}
	applyOverrides(&cfg, overrides, overriddenFlags)

	runCfg, err := buildRuntimeConfig(cfg)
	if err != nil {
		exitf("config validation error: %v", err)
	}

	logWriter, err := openLogWriter(runCfg.LogFile)
	if err != nil {
		exitf("log file error: %v", err)
	}
	defer func() {
		if logWriter != nil {
			_ = logWriter.Close()
		}
	}()

	probeAndReport := func() {
		event := runProbe(runCfg)
		shouldPrint := event.Status == "fail" || runCfg.ReportSuccess
		if shouldPrint {
			writeEvent(event, logWriter)
		}
	}

	probeAndReport()
	if opts.Once {
		return
	}

	ticker := time.NewTicker(runCfg.Interval)
	defer ticker.Stop()
	for range ticker.C {
		probeAndReport()
	}
}

func parseFlags() (cliOptions, fileConfig, map[string]bool) {
	var (
		opts      cliOptions
		overrides fileConfig
	)

	flag.StringVar(&opts.ConfigPath, "config", "", "Path to JSON config file")
	flag.BoolVar(&opts.Once, "once", false, "Run a single probe and exit")
	flag.StringVar(&overrides.EndpointURL, "endpoint-url", "", "DoH endpoint URL, e.g. https://dns.example.com/dns-query")
	flag.StringVar(&overrides.Protocol, "protocol", "https", "Protocol to use: https or h3")
	flag.StringVar(&overrides.Interval, "interval", "", "Probe interval, e.g. 10s")
	flag.StringVar(&overrides.ResolveTimeout, "resolve-timeout", "", "Resolver timeout, e.g. 2s")
	flag.StringVar(&overrides.TCPTimeout, "tcp-timeout", "", "TCP connect timeout, e.g. 3s")
	flag.StringVar(&overrides.TLSTimeout, "tls-timeout", "", "TLS handshake timeout, e.g. 4s")
	flag.StringVar(&overrides.HTTPTimeout, "http-timeout", "", "HTTP transaction timeout, e.g. 6s")
	flag.StringVar(&overrides.QueryName, "query-name", "", "DNS question name, e.g. example.com")
	flag.StringVar(&overrides.QueryType, "query-type", "", "DNS type: A or AAAA")
	flag.IntVar(&overrides.ExpectedRCode, "expected-rcode", 0, "Expected DNS RCODE (0 = NOERROR)")
	flag.IntVar(&overrides.ExpectedHTTPStatus, "expected-http-status", 200, "Expected HTTP response status code")
	flag.BoolVar(&overrides.ReportSuccess, "report-success", false, "Output successful probes too")
	flag.BoolVar(&overrides.InsecureSkipVerify, "insecure-skip-verify", false, "Skip TLS cert verification (debug only)")
	flag.StringVar(&overrides.LogFile, "log-file", "", "Append JSON lines to this file")
	flag.Parse()

	overriddenFlags := map[string]bool{}
	flag.CommandLine.Visit(func(f *flag.Flag) {
		overriddenFlags[f.Name] = true
	})

	return opts, overrides, overriddenFlags
}

func loadConfig(path string) (fileConfig, error) {
	cfg := defaultConfig()
	if path == "" {
		return cfg, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read %s: %w", path, err)
	}

	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	return cfg, nil
}

func defaultConfig() fileConfig {
	return fileConfig{
		EndpointURL:        "",
		Protocol:           "https",
		Interval:           "10s",
		ResolveTimeout:     "3s",
		TCPTimeout:         "3s",
		TLSTimeout:         "4s",
		HTTPTimeout:        "6s",
		QueryName:          "example.com",
		QueryType:          "A",
		ExpectedRCode:      0,
		ExpectedHTTPStatus: 200,
		ReportSuccess:      false,
		InsecureSkipVerify: false,
		LogFile:            "",
	}
}

func applyOverrides(cfg *fileConfig, overrides fileConfig, seen map[string]bool) {
	if seen["endpoint-url"] {
		cfg.EndpointURL = overrides.EndpointURL
	}
	if seen["protocol"] {
		cfg.Protocol = overrides.Protocol
	}
	if seen["interval"] {
		cfg.Interval = overrides.Interval
	}
	if seen["resolve-timeout"] {
		cfg.ResolveTimeout = overrides.ResolveTimeout
	}
	if seen["tcp-timeout"] {
		cfg.TCPTimeout = overrides.TCPTimeout
	}
	if seen["tls-timeout"] {
		cfg.TLSTimeout = overrides.TLSTimeout
	}
	if seen["http-timeout"] {
		cfg.HTTPTimeout = overrides.HTTPTimeout
	}
	if seen["query-name"] {
		cfg.QueryName = overrides.QueryName
	}
	if seen["query-type"] {
		cfg.QueryType = overrides.QueryType
	}
	if seen["expected-rcode"] {
		cfg.ExpectedRCode = overrides.ExpectedRCode
	}
	if seen["expected-http-status"] {
		cfg.ExpectedHTTPStatus = overrides.ExpectedHTTPStatus
	}
	if seen["report-success"] {
		cfg.ReportSuccess = overrides.ReportSuccess
	}
	if seen["insecure-skip-verify"] {
		cfg.InsecureSkipVerify = overrides.InsecureSkipVerify
	}
	if seen["log-file"] {
		cfg.LogFile = overrides.LogFile
	}
}

func buildRuntimeConfig(cfg fileConfig) (runtimeConfig, error) {
	if strings.TrimSpace(cfg.EndpointURL) == "" {
		return runtimeConfig{}, errors.New("endpoint_url (or --endpoint-url) is required")
	}

	parsedURL, err := url.Parse(cfg.EndpointURL)
	if err != nil {
		return runtimeConfig{}, fmt.Errorf("invalid endpoint_url: %w", err)
	}
	if parsedURL.Scheme != "https" {
		return runtimeConfig{}, errors.New("endpoint_url must use https")
	}
	if parsedURL.Hostname() == "" {
		return runtimeConfig{}, errors.New("endpoint_url must include hostname")
	}

	interval, err := time.ParseDuration(cfg.Interval)
	if err != nil || interval <= 0 {
		return runtimeConfig{}, fmt.Errorf("invalid interval %q", cfg.Interval)
	}
	resolveTimeout, err := time.ParseDuration(cfg.ResolveTimeout)
	if err != nil || resolveTimeout <= 0 {
		return runtimeConfig{}, fmt.Errorf("invalid resolve_timeout %q", cfg.ResolveTimeout)
	}
	tcpTimeout, err := time.ParseDuration(cfg.TCPTimeout)
	if err != nil || tcpTimeout <= 0 {
		return runtimeConfig{}, fmt.Errorf("invalid tcp_timeout %q", cfg.TCPTimeout)
	}
	tlsTimeout, err := time.ParseDuration(cfg.TLSTimeout)
	if err != nil || tlsTimeout <= 0 {
		return runtimeConfig{}, fmt.Errorf("invalid tls_timeout %q", cfg.TLSTimeout)
	}
	httpTimeout, err := time.ParseDuration(cfg.HTTPTimeout)
	if err != nil || httpTimeout <= 0 {
		return runtimeConfig{}, fmt.Errorf("invalid http_timeout %q", cfg.HTTPTimeout)
	}

	queryType := strings.ToUpper(strings.TrimSpace(cfg.QueryType))
	if queryType != "A" && queryType != "AAAA" {
		return runtimeConfig{}, errors.New(`query_type must be "A" or "AAAA"`)
	}
	queryName := strings.TrimSuffix(strings.TrimSpace(cfg.QueryName), ".")
	if queryName == "" {
		return runtimeConfig{}, errors.New("query_name cannot be empty")
	}

	if cfg.ExpectedRCode < 0 || cfg.ExpectedRCode > 15 {
		return runtimeConfig{}, errors.New("expected_rcode must be in range 0..15")
	}

	protocol := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if protocol != "https" && protocol != "h3" {
		return runtimeConfig{}, errors.New(`protocol must be "https" or "h3"`)
	}

	return runtimeConfig{
		EndpointURL:        cfg.EndpointURL,
		Protocol:           protocol,
		Interval:           interval,
		ResolveTimeout:     resolveTimeout,
		TCPTimeout:         tcpTimeout,
		TLSTimeout:         tlsTimeout,
		HTTPTimeout:        httpTimeout,
		QueryName:          queryName,
		QueryType:          queryType,
		ExpectedRCode:      cfg.ExpectedRCode,
		ExpectedHTTPStatus: cfg.ExpectedHTTPStatus,
		ReportSuccess:      cfg.ReportSuccess,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		LogFile:            cfg.LogFile,
	}, nil
}

func openLogWriter(path string) (*os.File, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
}

func runProbe(cfg runtimeConfig) probeEvent {
	start := time.Now()

	parsedURL, _ := url.Parse(cfg.EndpointURL)
	host := parsedURL.Hostname()
	port := parsedURL.Port()
	if port == "" {
		port = "443"
	}

	event := probeEvent{
		Timestamp:     start.UTC().Format(time.RFC3339Nano),
		Status:        "ok",
		EndpointURL:   cfg.EndpointURL,
		TargetHost:    host,
		TargetPort:    port,
		QueryName:     cfg.QueryName,
		QueryType:     cfg.QueryType,
		ExpectedRCode: cfg.ExpectedRCode,
	}

	targetIP, resolvedIPs, resolveMS, _, resolveErr := resolveTargetIP(cfg, host)
	event.ResolveMS = resolveMS
	if len(resolvedIPs) > 0 {
		event.ResolvedIPs = resolvedIPs
	}
	if resolveErr != nil {
		return fail(event, "layer3", fmt.Sprintf("host resolution failed: %v", resolveErr), start)
	}
	event.SelectedIP = targetIP

	if cfg.Protocol == "https" {
		tcpMS, tcpErr := checkTCP(targetIP, port, cfg.TCPTimeout)
		event.TCPConnectMS = tcpMS
		if tcpErr != nil {
			layer := classifyDialFailure(tcpErr)
			return fail(event, layer, fmt.Sprintf("tcp connect failed: %v", tcpErr), start)
		}

		tlsInfo, tlsMS, tlsErr := checkTLS(targetIP, host, port, cfg.TLSTimeout, cfg.InsecureSkipVerify)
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

	rawQuery, expectedID, buildErr := buildDNSQuery(cfg.QueryName, cfg.QueryType)
	if buildErr != nil {
		return fail(event, "dns", fmt.Sprintf("build dns query failed: %v", buildErr), start)
	}

	var dnsResp []byte
	var httpStatus int
	var contentType string
	var httpMS int64
	var httpErr error

	if cfg.Protocol == "https" {
		dnsResp, httpStatus, contentType, httpMS, httpErr = sendDoHQuery(cfg, parsedURL, targetIP, port, host, rawQuery)
	} else {
		dnsResp, httpStatus, contentType, httpMS, httpErr = sendDoHQueryH3(cfg, parsedURL, targetIP, port, host, rawQuery)
	}

	event.HTTPMS = httpMS
	event.HTTPStatus = httpStatus
	event.HTTPContentType = contentType
	if httpErr != nil {
		layer := classifyHTTPFailure(httpErr)
		return fail(event, layer, fmt.Sprintf("network request failed: %v", httpErr), start)
	}
	if httpStatus != cfg.ExpectedHTTPStatus {
		return fail(event, "layer7", fmt.Sprintf("unexpected HTTP status %d, expected %d", httpStatus, cfg.ExpectedHTTPStatus), start)
	}

	obsID, obsRCode, answers, ad, parseErr := parseDNSResponse(dnsResp)
	if parseErr != nil {
		return fail(event, "dns", fmt.Sprintf("dns response invalid: %v", parseErr), start)
	}

	event.ObservedDNSID = obsID
	event.ExpectedDNSID = expectedID
	event.ObservedRCode = obsRCode
	event.AnswerCount = answers
	event.AuthenticatedData = ad
	if obsID != expectedID {
		event.UnexpectedDNSID = true
		event.Notes = "response DNS ID differs from query ID"
	}
	if obsRCode != cfg.ExpectedRCode {
		return fail(event, "dns", fmt.Sprintf("unexpected DNS rcode %d, expected %d", obsRCode, cfg.ExpectedRCode), start)
	}
	if answers == 0 {
		return fail(event, "dns", "DNS response has zero answers", start)
	}

	event.TotalMS = time.Since(start).Milliseconds()
	return event
}

func resolveTargetIP(cfg runtimeConfig, host string) (string, []string, int64, int64, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), cfg.ResolveTimeout)
	defer cancel()

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	resolveMS := time.Since(start).Milliseconds()
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return "", nil, resolveMS, 0, fmt.Errorf("resolver timeout: %w", err)
		}
		return "", nil, resolveMS, 0, fmt.Errorf("resolver error: %w", err)
	}
	if len(addrs) == 0 {
		return "", nil, resolveMS, 0, errors.New("no IP addresses returned")
	}

	ips := make([]string, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP.String())
	}
	return ips[0], ips, resolveMS, 0, nil
}

func parsePort(port string) (int, error) {
	if port == "" {
		return 0, errors.New("missing port")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("port must be 1..65535")
	}
	return p, nil
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func checkTCP(ip, port string, timeout time.Duration) (int64, error) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, port), timeout)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return dur, err
	}
	_ = conn.Close()
	return dur, nil
}

func checkTLS(ip, host, port string, timeout time.Duration, skipVerify bool) (tls.ConnectionState, int64, error) {
	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}

	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(ip, port), &tls.Config{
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

	state := conn.ConnectionState()
	return state, dur, nil
}

func sendDoHQueryH3(cfg runtimeConfig, endpoint *url.URL, ip, port, host string, rawQuery []byte) ([]byte, int, string, int64, error) {
	queryValue := base64.RawURLEncoding.EncodeToString(rawQuery)
	targetURL := *endpoint
	q := targetURL.Query()
	q.Set("dns", queryValue)
	targetURL.RawQuery = q.Encode()

	roundTripper := &http3.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: cfg.InsecureSkipVerify,
		},
	}
	defer roundTripper.Close()

	client := &http.Client{
		Transport: roundTripper,
		Timeout:   cfg.HTTPTimeout,
	}

	req, err := http.NewRequest(http.MethodGet, targetURL.String(), nil)
	if err != nil {
		return nil, 0, "", 0, err
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "netyosa/1.0")

	start := time.Now()
	resp, err := client.Do(req)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return nil, 0, "", dur, err
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if readErr != nil {
		return nil, resp.StatusCode, resp.Header.Get("Content-Type"), dur, readErr
	}

	return body, resp.StatusCode, resp.Header.Get("Content-Type"), dur, nil
}

func sendDoHQuery(cfg runtimeConfig, endpoint *url.URL, ip, port, host string, rawQuery []byte) ([]byte, int, string, int64, error) {
	queryValue := base64.RawURLEncoding.EncodeToString(rawQuery)
	targetURL := *endpoint
	q := targetURL.Query()
	q.Set("dns", queryValue)
	targetURL.RawQuery = q.Encode()

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: cfg.TCPTimeout}
			return d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		},
		TLSClientConfig: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: cfg.InsecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		},
		TLSHandshakeTimeout: cfg.TLSTimeout,
		DisableKeepAlives:   true,
	}

	client := &http.Client{
		Timeout:   cfg.HTTPTimeout,
		Transport: transport,
	}

	req, err := http.NewRequest(http.MethodGet, targetURL.String(), nil)
	if err != nil {
		return nil, 0, "", 0, err
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "netyosa/1.0")

	start := time.Now()
	resp, err := client.Do(req)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return nil, 0, "", dur, err
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if readErr != nil {
		return nil, resp.StatusCode, resp.Header.Get("Content-Type"), dur, readErr
	}

	return body, resp.StatusCode, resp.Header.Get("Content-Type"), dur, nil
}

func parseDNSResponse(msg []byte) (uint16, int, int, bool, error) {
	if len(msg) < 12 {
		return 0, 0, 0, false, errors.New("message too short")
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	flagsHi := msg[2]
	flagsLo := msg[3]
	if flagsHi&0x80 == 0 {
		return 0, 0, 0, false, errors.New("not a response message (QR bit not set)")
	}
	rcode := int(flagsLo & 0x0F)
	ad := (flagsLo & 0x20) != 0
	answers := int(binary.BigEndian.Uint16(msg[6:8]))
	return id, rcode, answers, ad, nil
}

func buildDNSQuery(name, qtype string) ([]byte, uint16, error) {
	id, err := randomUint16()
	if err != nil {
		return nil, 0, err
	}

	encodedName, err := encodeDNSName(name)
	if err != nil {
		return nil, 0, err
	}

	queryType, err := dnsTypeToCode(qtype)
	if err != nil {
		return nil, 0, err
	}

	msg := make([]byte, 0, 12+len(encodedName)+4)
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], id)
	binary.BigEndian.PutUint16(header[2:4], 0x0100) // RD flag
	binary.BigEndian.PutUint16(header[4:6], 1)      // QDCOUNT
	msg = append(msg, header...)
	msg = append(msg, encodedName...)

	questionFooter := make([]byte, 4)
	binary.BigEndian.PutUint16(questionFooter[0:2], queryType)
	binary.BigEndian.PutUint16(questionFooter[2:4], 1) // IN class
	msg = append(msg, questionFooter...)

	return msg, id, nil
}

func randomUint16() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

func encodeDNSName(name string) ([]byte, error) {
	name = strings.TrimSpace(strings.TrimSuffix(name, "."))
	if name == "" {
		return nil, errors.New("empty name")
	}
	labels := strings.Split(name, ".")
	buf := make([]byte, 0, len(name)+2)
	for _, label := range labels {
		if label == "" {
			return nil, errors.New("name contains empty label")
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("label %q exceeds 63 bytes", label)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	return buf, nil
}

func dnsTypeToCode(qtype string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(qtype)) {
	case "A":
		return 1, nil
	case "AAAA":
		return 28, nil
	default:
		return 0, fmt.Errorf("unsupported query type %q", qtype)
	}
}

func classifyDialFailure(err error) string {
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "host is down") {
		return "layer3"
	}
	return "layer4"
}

func classifyHTTPFailure(err error) string {
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "x509") || strings.Contains(msg, "tls") {
		return "layer5"
	}
	if strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "host is down") {
		return "layer3"
	}
	if strings.Contains(msg, "dial tcp") || strings.Contains(msg, "connect:") {
		return "layer4"
	}
	return "layer7"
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

func fail(event probeEvent, layer, errMsg string, start time.Time) probeEvent {
	event.Status = "fail"
	event.FailureLayer = layer
	event.Error = errMsg
	event.TotalMS = time.Since(start).Milliseconds()
	return event
}

func writeEvent(event probeEvent, logWriter io.Writer) {
	line, err := json.Marshal(event)
	if err != nil {
		fmt.Fprintf(os.Stderr, "json marshal failed: %v\n", err)
		return
	}

	fmt.Println(string(line))
	if logWriter != nil {
		_, _ = logWriter.Write(append(line, '\n'))
	}
}

func exitf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
