# Netyosa

Multi-target network layer debugger. Probes one or more endpoints and reports which layer is failing:

- `layer3` — DNS resolution / routing / reachability
- `layer4` — TCP connect fails
- `layer5` — TLS handshake / certificate validation fails
- `layer7` — HTTP response status mismatch or request failure

## Build

```bash
go build -o netyosa .
```

## Quick Start

```bash
# Single probe via CLI
./netyosa --host example.com --port 443 --protocol https --once

# Multi-target from config (continuous)
./netyosa --config config.json

# Run all targets once
./netyosa --config config.json --once
```

## Config

```json
{
  "targets": [
    {
      "name": "my-service",
      "host": "api.example.com",
      "port": 443,
      "protocol": "https",
      "http_path": "/health",
      "expected_status": 200
    },
    {
      "name": "db-check",
      "host": "db.example.com",
      "port": 5432,
      "protocol": "tcp"
    }
  ],
  "interval": "10s",
  "resolve_timeout": "3s",
  "tcp_timeout": "3s",
  "tls_timeout": "4s",
  "http_timeout": "6s",
  "report_success": false,
  "insecure_skip_verify": false,
  "log_file": "./netyosa.jsonl"
}
```

## Protocols

| Protocol | Checks                     | Default port |
|----------|----------------------------|--------------|
| `tcp`    | DNS resolve + TCP connect  | 80           |
| `tls`    | DNS + TCP + TLS handshake  | 443          |
| `https`  | DNS + TCP + TLS + HTTP GET | 443          |
| `h3`     | DNS + HTTP/3 (QUIC) GET    | 443          |

## CLI

Global defaults (overridable per-target in config via CLI):

```
--interval, --resolve-timeout, --tcp-timeout, --tls-timeout, --http-timeout
--report-success, --insecure-skip-verify, --log-file
```

Create an implicit target from CLI (adds to any config targets):

```
--host, --port, --protocol, --name, --http-method, --http-path, --expected-status
```

## Output

Each probe emits one JSON line (failures only by default; set `report_success=true` for all):

```json
{
  "timestamp": "2026-02-28T03:10:11.123456Z",
  "target_name": "my-service",
  "status": "fail",
  "failure_layer": "layer4",
  "error": "tcp connect failed: dial tcp 203.0.113.10:443: connect: connection refused",
  "target_host": "api.example.com",
  "target_port": 443,
  "protocol": "https",
  "selected_ip": "203.0.113.10",
  "tcp_connect_ms": 3002,
  "total_ms": 3003
}
```

Successful probes include TLS details (version, cipher, ALPN, cert expiry) and HTTP timing/status.

## Service Setup

### systemd

```
[Unit]
Description=netyosa
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/netyosa --config /etc/netyosa/config.json
Restart=always
RestartSec=2
User=nobody
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

### macOS (launchd)

Create a plist in `~/Library/LaunchAgents/` pointing to the binary and config, then:

```bash
launchctl load ~/Library/LaunchAgents/net.example.netyosa.plist
```

### OpenWrt

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -o netyosa-openwrt .
```
