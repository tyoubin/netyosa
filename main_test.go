package main

import (
	"fmt"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := defaultConfig()
	if cfg.Interval != "10s" {
		t.Errorf("expected interval 10s, got %s", cfg.Interval)
	}
	if cfg.QueryName != "example.com" {
		t.Errorf("expected query name example.com, got %s", cfg.QueryName)
	}
}

func TestApplyOverrides(t *testing.T) {
	cfg := defaultConfig()
	overrides := fileConfig{
		EndpointURL: "https://dns.test/dns-query",
		Interval:    "5s",
	}
	seen := map[string]bool{
		"endpoint-url": true,
		"interval":     true,
	}
	applyOverrides(&cfg, overrides, seen)

	if cfg.EndpointURL != "https://dns.test/dns-query" {
		t.Errorf("expected endpoint-url override, got %s", cfg.EndpointURL)
	}
	if cfg.Interval != "5s" {
		t.Errorf("expected interval override, got %s", cfg.Interval)
	}
}

func TestBuildRuntimeConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     fileConfig
		wantErr bool
	}{
		{
			name: "valid config",
			cfg: fileConfig{
				EndpointURL: "https://dns.google/dns-query",
				Protocol:    "https",
				Interval:    "10s",
				ResolveTimeout: "3s",
				TCPTimeout: "3s",
				TLSTimeout: "4s",
				HTTPTimeout: "6s",
				QueryName: "example.com",
				QueryType: "A",
			},
			wantErr: false,
		},
		{
			name: "missing endpoint",
			cfg: fileConfig{
				Interval: "10s",
			},
			wantErr: true,
		},
		{
			name: "invalid protocol",
			cfg: fileConfig{
				EndpointURL: "http://dns.google/dns-query",
				Interval: "10s",
			},
			wantErr: true,
		},
		{
			name: "invalid interval",
			cfg: fileConfig{
				EndpointURL: "https://dns.google/dns-query",
				Interval: "invalid",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := buildRuntimeConfig(tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("buildRuntimeConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestDNSUtils(t *testing.T) {
	t.Run("encodeDNSName", func(t *testing.T) {
		name := "google.com"
		encoded, err := encodeDNSName(name)
		if err != nil {
			t.Fatalf("encodeDNSName failed: %v", err)
		}
		// "google" (6) + "com" (3) + 0 = 6+1 + 3+1 + 1 = 12 bytes
		if len(encoded) != 12 {
			t.Errorf("expected length 12, got %d", len(encoded))
		}
	})

	t.Run("dnsTypeToCode", func(t *testing.T) {
		if code, _ := dnsTypeToCode("A"); code != 1 {
			t.Errorf("expected A=1, got %d", code)
		}
		if code, _ := dnsTypeToCode("AAAA"); code != 28 {
			t.Errorf("expected AAAA=28, got %d", code)
		}
	})
}

func TestClassification(t *testing.T) {
	t.Run("classifyDialFailure", func(t *testing.T) {
		if layer := classifyDialFailure(fmt.Errorf("no route to host")); layer != "layer3" {
			t.Errorf("expected layer3, got %s", layer)
		}
		if layer := classifyDialFailure(fmt.Errorf("connection refused")); layer != "layer4" {
			t.Errorf("expected layer4, got %s", layer)
		}
	})

	t.Run("classifyHTTPFailure", func(t *testing.T) {
		if layer := classifyHTTPFailure(fmt.Errorf("x509: certificate signed by unknown authority")); layer != "layer5" {
			t.Errorf("expected layer5, got %s", layer)
		}
		if layer := classifyHTTPFailure(fmt.Errorf("network is unreachable")); layer != "layer3" {
			t.Errorf("expected layer3, got %s", layer)
		}
		if layer := classifyHTTPFailure(fmt.Errorf("connect: connection timed out")); layer != "layer4" {
			t.Errorf("expected layer4, got %s", layer)
		}
		if layer := classifyHTTPFailure(fmt.Errorf("unexpected response")); layer != "layer7" {
			t.Errorf("expected layer7, got %s", layer)
		}
	})
}

func TestUtils(t *testing.T) {
	t.Run("dedupeStrings", func(t *testing.T) {
		in := []string{"a", "b", "a", "c", "b"}
		out := dedupeStrings(in)
		if len(out) != 3 {
			t.Errorf("expected length 3, got %d", len(out))
		}
	})

	t.Run("minDuration", func(t *testing.T) {
		// Since minDuration was removed from main.go during the bootstrap removal,
		// we should either add it back or remove this test.
		// Looking at the code, it's no longer used.
	})
}
