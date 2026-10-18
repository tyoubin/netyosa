# Netyosa

Given an `http(s)` URL, tell which stage of the request is failing.

Stages are reported in the order they are attempted:

| Stage  | Meaning                                             |
|--------|-----------------------------------------------------|
| `dns`  | hostname could not be resolved                      |
| `tcp`  | TCP connection to the host:port could not be opened |
| `tls`  | TLS handshake / certificate validation failed       |
| `http` | request failed or the server returned a 4xx/5xx     |

That's the whole tool. No config file, no flags, no log file.

## Build

```bash
go build -o netyosa .
```

## Usage

```bash
netyosa https://example.com/
```

The scheme is optional and defaults to `https`:

```bash
netyosa example.com        # same as https://example.com
netyosa http://example.com/
```

It probes immediately, then repeats every 10 seconds until you press Ctrl-C.
Redirect stdout if you want to keep a record:

```bash
netyosa https://example.com/ > probe.jsonl
```

## Output

One JSON line per probe.

Success:

```json
{
  "timestamp": "2026-10-18T03:10:11.123456Z",
  "url": "https://example.com/",
  "status": "ok",
  "dns_ms": 3,
  "tcp_connect_ms": 12,
  "tls_handshake_ms": 40,
  "http_ms": 55,
  "total_ms": 58,
  "http_status": 200,
  "tls_version": "TLS1.3"
}
```

Failure — `failed_stage` names the broken link in the chain:

```json
{
  "timestamp": "2026-10-18T03:10:21.456789Z",
  "url": "https://example.com/",
  "status": "fail",
  "failed_stage": "tls",
  "error": "tls: failed to verify certificate: x509: certificate has expired or is not yet valid",
  "dns_ms": 3,
  "tcp_connect_ms": 12,
  "total_ms": 21
}
```

## Timing

Both are fixed constants in `main.go` and use common-sense values:

- probe deadline: `10s`
- repeat interval: `10s`

TLS certificates are always verified (no skip option).

Proxies are honored from the environment (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`),
just like `curl` or Go's default HTTP client. When a proxy is used, name
resolution for the target happens at the proxy, so the `dns` stage measures the
proxy connection instead.
