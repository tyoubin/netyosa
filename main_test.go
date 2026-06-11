package main

import (
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	cfg := defaultConfig()
	if cfg.Interval != "10s" {
		t.Errorf("expected interval 10s, got %s", cfg.Interval)
	}
	if cfg.ResolveTimeout != "3s" {
		t.Errorf("expected resolve_timeout 3s, got %s", cfg.ResolveTimeout)
	}
	if cfg.ReportSuccess {
		t.Error("expected report_success false")
	}
}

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
				Interval: "10s",
				ResolveTimeout: "3s",
				TCPTimeout: "3s",
				TLSTimeout: "4s",
				HTTPTimeout: "6s",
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
				Interval: "10s",
				ResolveTimeout: "3s",
				TCPTimeout: "3s",
				TLSTimeout: "4s",
				HTTPTimeout: "6s",
			},
			wantErr: true,
		},
		{
			name: "invalid protocol",
			cfg: fileConfig{
				Targets: []targetFileConfig{
					{Host: "example.com", Protocol: "quic"},
				},
				Interval: "10s",
				ResolveTimeout: "3s",
				TCPTimeout: "3s",
				TLSTimeout: "4s",
				HTTPTimeout: "6s",
			},
			wantErr: true,
		},
		{
			name: "defaults applied",
			cfg: fileConfig{
				Targets: []targetFileConfig{
					{Host: "example.com"},
				},
				Interval: "10s",
				ResolveTimeout: "3s",
				TCPTimeout: "3s",
				TLSTimeout: "4s",
				HTTPTimeout: "6s",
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
				Interval: "10s",
				ResolveTimeout: "3s",
				TCPTimeout: "3s",
				TLSTimeout: "4s",
				HTTPTimeout: "6s",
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
		})
	}
}

func TestPickDur(t *testing.T) {
	a := pickDur(5*time.Second, 10*time.Second, 1*time.Second)
	if a != 5*time.Second {
		t.Errorf("expected target priority: got %v", a)
	}
	b := pickDur(0, 10*time.Second, 1*time.Second)
	if b != 10*time.Second {
		t.Errorf("expected global fallback: got %v", b)
	}
	c := pickDur(0, 0, 1*time.Second)
	if c != 1*time.Second {
		t.Errorf("expected default fallback: got %v", c)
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
}

func TestClassificationDialFailure(t *testing.T) {
	if layer := classifyDialFailure(&net.OpError{Op: "dial", Err: syscall.ENETUNREACH}); layer != "layer3" {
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
