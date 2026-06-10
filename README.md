# Netyosa

Network debugger that reports which layer is failing:

- `layer3`: routing / reachability / local resolver path issues
- `layer4`: TCP connect to DoH host:port fails
- `layer5`: TLS handshake or certificate validation fails
- `layer7`: HTTP/DoH endpoint behavior fails
- `dns`: DNS payload is malformed, wrong RCODE, or no answers

Each probe emits one JSON line. By default only failures are printed; set `report_success=true` for full stream.

## Build

```bash
go build -o netyosa .
```

## Quick Start

1. Copy and edit config:

```bash
cp config.example.json config.json
```

2. Run once:

```bash
./netyosa --config config.json --once
```

3. Run continuously:

```bash
./netyosa --config config.json
```

## CLI Overrides

Any config key can be overridden by flags:

```bash
./netyosa \
  --config config.json \
  --endpoint-url https://doh.example.net/dns-query \
  --protocol h3 \
  --interval 5s \
  --query-name cloudflare.com \
  --query-type A \
  --expected-http-status 200
```

## Features

- **Layered Diagnostics**: Reports failure at `layer3` (DNS resolution), `layer4` (TCP), `layer5` (TLS/ALPN), `layer7` (HTTP), or `dns` (payload).
- **DoH3 Support**: Use `--protocol h3` to probe via HTTP/3 (QUIC).
- **DNSSEC Insight**: Reports the `authenticated_data` flag from DNS responses.
- **ALPN Verification**: Reports negotiated TLS protocols (e.g., `h2`).
- **Custom Expectations**: Set expected DNS RCODE and HTTP status code.

## Example Failure Output

```json
{
  "timestamp":"2026-02-28T03:10:11.123456Z",
  "status":"fail",
  "failure_layer":"layer4",
  "error":"tcp connect failed: dial tcp 203.0.113.10:443: connect: connection refused",
  "endpoint_url":"https://doh.example.net/dns-query",
  "target_host":"doh.example.net",
  "target_port":"443",
  "selected_ip":"203.0.113.10",
  "tcp_connect_ms":3002,
  "total_ms":3003
}
```

## Service Setup

### Debian (systemd)

Create `/etc/systemd/system/netyosa.service`:

```ini
[Unit]
Description=DoH monitor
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

Enable:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now netyosa
```

### macOS (launchd)

Create `~/Library/LaunchAgents/net.example.netyosa.plist` with `ProgramArguments` pointing to your binary and config.

Load:

```bash
launchctl load ~/Library/LaunchAgents/net.example.netyosa.plist
```

### OpenWrt

Build static binary on another machine:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -o netyosa-openwrt .
```

Adjust `GOARCH`/`GOMIPS` to your router CPU, then copy binary + config to router and run under `procd` or from init script.
