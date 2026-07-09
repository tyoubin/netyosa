package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestBuildRuntimeConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     fileConfig
		wantErr bool
		wantLen int
	}{
		{
			name: "valid single target",
			cfg: fileConfig{
				Targets: []targetFileConfig{
					{Host: "example.com", Protocol: "https", Port: 443},
				},
				Interval:       "10s",
				ResolveTimeout: "3s",
				TCPTimeout:     "3s",
				TLSTimeout:     "4s",
				HTTPTimeout:    "6s",
			},
			wantErr: false,
			wantLen: 1,
		},
		{
			name: "missing host",
			cfg: fileConfig{
				Targets: []targetFileConfig{
					{Host: "", Protocol: "https"},
				},
				Interval:       "10s",
				ResolveTimeout: "3s",
				TCPTimeout:     "3s",
				TLSTimeout:     "4s",
				HTTPTimeout:    "6s",
			},
			wantErr: true,
		},
		{
			name: "invalid protocol",
			cfg: fileConfig{
				Targets: []targetFileConfig{
					{Host: "example.com", Protocol: "quic"},
				},
				Interval:       "10s",
				ResolveTimeout: "3s",
				TCPTimeout:     "3s",
				TLSTimeout:     "4s",
				HTTPTimeout:    "6s",
			},
			wantErr: true,
		},
		{
			name: "defaults applied",
			cfg: fileConfig{
				Targets: []targetFileConfig{
					{Host: "example.com"},
				},
				Interval:       "10s",
				ResolveTimeout: "3s",
				TCPTimeout:     "3s",
				TLSTimeout:     "4s",
				HTTPTimeout:    "6s",
			},
			wantErr: false,
			wantLen: 1,
		},
		{
			name: "default port by protocol",
			cfg: fileConfig{
				Targets: []targetFileConfig{
					{Host: "example.com", Protocol: "tcp"},
					{Host: "example.com", Protocol: "tls"},
					{Host: "example.com", Protocol: "https"},
					{Host: "example.com", Protocol: "h3"},
				},
				Interval:       "10s",
				ResolveTimeout: "3s",
				TCPTimeout:     "3s",
				TLSTimeout:     "4s",
				HTTPTimeout:    "6s",
			},
			wantErr: false,
			wantLen: 4,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc, err := buildRuntimeConfig(tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("buildRuntimeConfig() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err == nil && len(rc.Targets) != tt.wantLen {
				t.Errorf("expected %d targets, got %d", tt.wantLen, len(rc.Targets))
			}
			if err == nil && tt.name == "defaults applied" {
				tr := rc.Targets[0]
				if tr.Protocol != "https" || tr.Port != 443 || tr.HTTPMethod != "GET" || tr.HTTPPath != "/" || tr.ExpectedStatus != 200 {
					t.Errorf("unexpected defaults: %+v", tr)
				}
			}
			if err == nil && tt.name == "default port by protocol" {
				wantPorts := []int{80, 443, 443, 443}
				for i, want := range wantPorts {
					if rc.Targets[i].Port != want {
						t.Errorf("target %d port = %d, want %d", i, rc.Targets[i].Port, want)
					}
				}
			}
		})
	}
}

func TestBuildConfig(t *testing.T) {
	t.Run("creates implicit target from CLI host", func(t *testing.T) {
		cliTarget := targetFileConfig{
			Host:     "test.example.com",
			Port:     443,
			Protocol: "https",
		}
		seen := map[string]bool{"host": true, "port": true, "protocol": true}

		cfg, err := buildConfig(cliOptions{}, cliTarget, fileConfig{}, seen)
		if err != nil {
			t.Fatalf("buildConfig() error = %v", err)
		}
		if len(cfg.Targets) != 1 {
			t.Fatalf("expected 1 target, got %d", len(cfg.Targets))
		}
		if cfg.Targets[0].Host != "test.example.com" {
			t.Errorf("expected host test.example.com, got %s", cfg.Targets[0].Host)
		}
	})

	t.Run("applies global CLI overrides", func(t *testing.T) {
		cliGlobal := fileConfig{
			Interval:      "5s",
			ReportSuccess: true,
		}
		seen := map[string]bool{"interval": true, "report-success": true}

		cfg, err := buildConfig(cliOptions{}, targetFileConfig{}, cliGlobal, seen)
		if err != nil {
			t.Fatalf("buildConfig() error = %v", err)
		}
		if cfg.Interval != "5s" {
			t.Errorf("expected interval 5s, got %s", cfg.Interval)
		}
		if !cfg.ReportSuccess {
			t.Error("expected report_success true")
		}
	})

	t.Run("appends CLI host to config targets", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")
		raw := `{"targets":[{"host":"a.example.com","protocol":"tcp"}]}`
		if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cliTarget := targetFileConfig{Host: "b.example.com", Protocol: "https"}
		seen := map[string]bool{"host": true, "protocol": true}

		cfg, err := buildConfig(cliOptions{ConfigPath: path}, cliTarget, fileConfig{}, seen)
		if err != nil {
			t.Fatalf("buildConfig() error = %v", err)
		}
		if len(cfg.Targets) != 2 {
			t.Fatalf("expected 2 targets, got %d", len(cfg.Targets))
		}
		if cfg.Targets[0].Host != "a.example.com" || cfg.Targets[1].Host != "b.example.com" {
			t.Errorf("unexpected targets: %+v", cfg.Targets)
		}
	})
}

func TestClassificationDialFailure(t *testing.T) {
	if layer := classifyDialFailure(&net.OpError{Op: "dial", Err: syscall.ENETUNREACH}); layer != "layer3" {
		t.Errorf("expected layer3, got %s", layer)
	}
	if layer := classifyDialFailure(&net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}); layer != "layer3" {
		t.Errorf("expected layer3, got %s", layer)
	}
	if layer := classifyDialFailure(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}); layer != "layer4" {
		t.Errorf("expected layer4, got %s", layer)
	}
}

func TestClassificationHTTPFailure(t *testing.T) {
	if layer := classifyHTTPFailure(fmt.Errorf("x509: certificate signed by unknown authority")); layer != "layer5" {
		t.Errorf("expected layer5, got %s", layer)
	}
	if layer := classifyHTTPFailure(&net.OpError{Op: "dial", Err: syscall.ENETUNREACH}); layer != "layer3" {
		t.Errorf("expected layer3, got %s", layer)
	}
	if layer := classifyHTTPFailure(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}); layer != "layer4" {
		t.Errorf("expected layer4, got %s", layer)
	}
	if layer := classifyHTTPFailure(fmt.Errorf("unexpected response")); layer != "layer7" {
		t.Errorf("expected layer7, got %s", layer)
	}
}

func TestFail(t *testing.T) {
	start := time.Now()
	event := probeEvent{Status: "ok"}
	event = fail(event, "layer4", "connection refused", start)
	if event.Status != "fail" {
		t.Errorf("expected status fail, got %s", event.Status)
	}
	if event.FailureLayer != "layer4" {
		t.Errorf("expected failure_layer layer4, got %s", event.FailureLayer)
	}
	if event.Error != "connection refused" {
		t.Errorf("expected error msg, got %s", event.Error)
	}
}

func TestEventWriterConcurrent(t *testing.T) {
	var out, logBuf bytes.Buffer
	w := &eventWriter{out: &out, logW: &logBuf}

	const n = 50
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			w.write(probeEvent{
				Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
				TargetName: fmt.Sprintf("t-%d", i),
				Status:     "ok",
				TargetHost: "example.com",
				TargetPort: 443,
				Protocol:   "https",
			})
		}(i)
	}
	wg.Wait()

	for name, raw := range map[string]string{"stdout": out.String(), "logfile": logBuf.String()} {
		lines := strings.Split(strings.TrimSpace(raw), "\n")
		if len(lines) != n {
			t.Fatalf("%s: expected %d lines, got %d", name, n, len(lines))
		}
		for i, line := range lines {
			var ev probeEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("%s line %d is not valid JSON: %v\n%s", name, i, err, line)
			}
		}
	}
}

func TestParseDur(t *testing.T) {
	d, err := parseDur("5s", "interval")
	if err != nil || d != 5*time.Second {
		t.Errorf("parseDur(5s) = %v, %v", d, err)
	}
	if _, err := parseDur("", "interval"); err == nil {
		t.Error("expected error for empty duration")
	}
	if _, err := parseDur("0s", "interval"); err == nil {
		t.Error("expected error for non-positive duration")
	}
	if _, err := parseDur("nope", "interval"); err == nil {
		t.Error("expected error for invalid duration")
	}
}

func TestCheckTCPRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	_ = ln.Close() // closed port → connection refused

	_, err = checkTCP("127.0.0.1", addr.Port, time.Second)
	if err == nil {
		t.Fatal("expected connect error on closed port")
	}
	if layer := classifyDialFailure(err); layer != "layer4" {
		t.Errorf("expected layer4 for refused, got %s (%v)", layer, err)
	}
}

func TestRunProbeTCPAndHTTPS(t *testing.T) {
	// Plain TCP success
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	tcpPort := ln.Addr().(*net.TCPAddr).Port
	ev := runProbe(&runtimeTarget{
		Name:           "tcp-local",
		Host:           "127.0.0.1",
		Port:           tcpPort,
		Protocol:       "tcp",
		ResolveTimeout: time.Second,
		TCPTimeout:     time.Second,
	}, false)
	if ev.Status != "ok" {
		t.Fatalf("tcp probe failed: %+v", ev)
	}
	if ev.SelectedIP != "127.0.0.1" {
		t.Errorf("selected_ip = %s", ev.SelectedIP)
	}

	// HTTPS with self-signed cert, skip verify, status check
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	// httptest uses 127.0.0.1; SNI will be 127.0.0.1
	httpsEv := runProbe(&runtimeTarget{
		Name:           "https-local",
		Host:           host,
		Port:           port,
		Protocol:       "https",
		ResolveTimeout: time.Second,
		TCPTimeout:     time.Second,
		TLSTimeout:     2 * time.Second,
		HTTPTimeout:    3 * time.Second,
		HTTPMethod:     "GET",
		HTTPPath:       "/",
		ExpectedStatus: 200,
	}, true)
	if httpsEv.Status != "ok" {
		t.Fatalf("https probe failed: %+v", httpsEv)
	}
	if httpsEv.HTTPStatus != 200 {
		t.Errorf("http_status = %d", httpsEv.HTTPStatus)
	}

	// Wrong expected status → layer7
	badStatus := runProbe(&runtimeTarget{
		Name:           "https-status",
		Host:           host,
		Port:           port,
		Protocol:       "https",
		ResolveTimeout: time.Second,
		TCPTimeout:     time.Second,
		TLSTimeout:     2 * time.Second,
		HTTPTimeout:    3 * time.Second,
		HTTPMethod:     "GET",
		HTTPPath:       "/",
		ExpectedStatus: 204,
	}, true)
	if badStatus.Status != "fail" || badStatus.FailureLayer != "layer7" {
		t.Fatalf("expected layer7 status mismatch, got %+v", badStatus)
	}
}

func TestRunProbeTCPRefusedLayer4(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	ev := runProbe(&runtimeTarget{
		Name:           "refused",
		Host:           "127.0.0.1",
		Port:           port,
		Protocol:       "tcp",
		ResolveTimeout: time.Second,
		TCPTimeout:     time.Second,
	}, false)
	if ev.Status != "fail" || ev.FailureLayer != "layer4" {
		t.Fatalf("expected layer4 fail, got %+v", ev)
	}
}

func TestCheckTLSSelfSigned(t *testing.T) {
	cert, err := selfSignedCert("127.0.0.1")
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	_, _, err = checkTLS("127.0.0.1", "127.0.0.1", port, 2*time.Second, false)
	if err == nil {
		t.Fatal("expected TLS verify failure without skip")
	}
	state, _, err := checkTLS("127.0.0.1", "127.0.0.1", port, 2*time.Second, true)
	if err != nil {
		t.Fatalf("skip verify should succeed: %v", err)
	}
	if state.Version == 0 {
		t.Error("expected non-zero TLS version")
	}
}

func selfSignedCert(cn string) (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, nil
}
