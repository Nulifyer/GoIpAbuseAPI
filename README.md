# AbuseIPDB ForwardAuth Checker

A small Go service that acts as a **Traefik ForwardAuth** middleware.  
It checks the client IP against **AbuseIPDB**, caches results in **Valkey/Redis**, and blocks requests if the abuse score meets or exceeds a configured threshold.

## Features
- ForwardAuth endpoint (`/check`)
- AbuseIPDB lookup with configurable max age
- Cache results in Valkey/Redis
- CIDR allowlist bypass (skip checks)
- Hostname bypass for public sites that should never block anyone
- Text or structured JSON logs
- Optional Prometheus metrics on a separate listener
- Coalesced concurrent lookups for the same IP
- Adds response headers:
  - `X-Abuse-Decision`
  - `X-Abuse-Source`
  - `X-Abuse-Score`
  - `X-Abuse-Reports`

---

## Environment Variables

Every setting has a default. An invalid value, such as `FAIL_OPEN=yes please` or a threshold of `75%`, stops the service at startup with a message naming the variable, rather than quietly using the default. Times are in seconds and may have a fraction (`2.5`). The service logs the settings it runs with in its `service_start` line.

| Variable | Required | Default | Description |
|---------|----------|---------|-------------|
| `ABUSEIPDB_API_KEY` | ✅ | — | AbuseIPDB API key |
| `ABUSE_SCORE_THRESHOLD` | ❌ | `25` | Block if score >= threshold (`0`–`101`; `101` never blocks) |
| `ABUSEIPDB_MAX_AGE_DAYS` | ❌ | `90` | Max age for AbuseIPDB reports (`1`–`365`) |
| `CACHE_TTL_SECONDS` | ❌ | `3600` | How long a decision is cached. Each fresh IP costs one AbuseIPDB check per TTL |
| `ABUSEIPDB_TIMEOUT_SECONDS` | ❌ | `5` | Time limit for one AbuseIPDB request, including DNS, connect and TLS. A visitor's first request waits at most this long. A healthy lookup takes 150–250 ms; the default leaves room for the 3 s retry stalls that DNS and lost connection attempts add on some networks |
| `ABUSEIPDB_SLOW_LOOKUP_SECONDS` | ❌ | `1` | Lookups slower than this are logged as `provider_lookup_slow` with the time each step took. Failed lookups always are |
| `ABUSEIPDB_QUEUE_WAIT_SECONDS` | ❌ | timeout | How long a fresh lookup waits for a free slot when `ABUSEIPDB_MAX_CONCURRENT` lookups are already running |
| `ABUSEIPDB_MAX_CONCURRENT` | ❌ | `4` | Most AbuseIPDB requests in flight at once (`1`–`64`). Fewer run while the remaining quota is unknown or low |
| `ABUSEIPDB_ERROR_COOLDOWN_SECONDS` | ❌ | `5` | Pause on fresh lookups after a timeout, network error, 5xx, or malformed response |
| `FAIL_OPEN` | ❌ | `false` | Allow requests that have no cached decision when AbuseIPDB or the cache fails |
| `VALKEY_URL` | ❌ | `redis://valkey:6379/0` | Valkey/Redis connection URL |
| `PORT` | ❌ | `8080` | Service port |
| `DO_NOT_FORWARD_CIDRS` | ❌ | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128,fc00::/7` | CIDRs to skip checks |
| `SKIP_HOSTS` | ❌ | — | Comma-separated exact hostnames, such as `example.com,www.example.com`, whose requests are allowed without a lookup. See [Skipping hosts](#skipping-hosts) |
| `LOG_LEVEL` | ❌ | `INFO` | `TRACE`, `DEBUG`, `INFO`, `WARN`, `ERROR` |
| `LOG_FORMAT` | ❌ | `text` | Log format: `text` or `json` |
| `METRICS_ENABLED` | ❌ | `false` | Enable the separate Prometheus metrics listener |
| `METRICS_ADDR` | ❌ | `:9090` | Metrics listener address |

---

## Run Locally

```bash
go run .
```

---

## Docker / Podman Build

```bash
podman build -t ghcr.io/<user>/<repo>:latest .
```

---

## ForwardAuth Usage (Traefik)

**Dynamic config example (file provider):**
```yaml
http:
  middlewares:
    abuseipdb-check:
      forwardAuth:
        address: "http://abuseipdb-auth:8080/check"
        authResponseHeaders:
          - "X-Abuse-Decision"
          - "X-Abuse-Source"
          - "X-Abuse-Score"
          - "X-Abuse-Reports"
```

Attach middleware to routers:
```yaml
http:
  routers:
    app:
      rule: "Host(`example.com`)"
      service: app
      middlewares:
        - abuseipdb-check
```

---

### Per-middleware policy

A middleware can override `ABUSE_SCORE_THRESHOLD` and `FAIL_OPEN` in the query string of its address. One service can then protect a login page strictly and leave a public site open to crawlers and verification checks:

```yaml
http:
  middlewares:
    abuseipdb-strict:
      forwardAuth:
        address: "http://abuseipdb-auth:8080/check"
    abuseipdb-public:
      forwardAuth:
        address: "http://abuseipdb-auth:8080/check?threshold=75&fail_open=true"
```

| Parameter | Values | Effect |
|---|---|---|
| `threshold` | `0`–`101` | Block if score >= this value. `101` never blocks. |
| `fail_open` | `true` / `false` | Overrides `FAIL_OPEN` for this middleware. |

An invalid value is logged as `invalid_policy_override` and the service default applies.

---

### Skipping hosts

When the middleware is attached to a Traefik entrypoint, every router on that entrypoint runs it and no router can opt out. `SKIP_HOSTS` exempts chosen sites instead: a request whose `X-Forwarded-Host` is listed is allowed with source `host`, costs no AbuseIPDB check, and is still logged.

Matching ignores case, a port and a trailing dot. Wildcards are refused at startup, so list `www.` names separately.

A client cannot use this to reach another site. Keep `trustForwardHeader=false` on the middleware: Traefik then sets `X-Forwarded-Host` from the request's own `Host` header, which is the header it routes on, so a request that claims a listed host is routed to that host's router.

---

## Behavior
- Requests are checked against AbuseIPDB.
- If the score is **>= threshold**, the request is blocked with `403`.
- Otherwise the request is allowed.
- Cache is used to reduce API calls.
- Concurrent cache misses for the same IP share one AbuseIPDB request.
- If no decision is available because AbuseIPDB or the cache failed, the request gets `503` or `502`. With fail-open enabled it is allowed instead, logged at `WARN` with source `fail_open`, and not cached.

## Decision Logs

Decision logs include the original host, method, sanitized path, result source, score, and report count. Query parameters and fragments are removed from logged paths.

```json
{"client_ip":"203.0.113.10","decision":"blocked","duration_ms":1.42,"event":"auth_decision","host":"example.com","level":"WARN","method":"GET","path":"/login","reports":42,"score":100,"source":"cache","status":403,"threshold":25,"timestamp":"2026-08-03T12:00:00Z"}
```

Sources are `api`, `cache`, `cidr`, `host`, or `fail_open`. Request, cache, API, and internal failures use the `request`, `cache`, `api`, or `service` source respectively.

## Prometheus Metrics

When `METRICS_ENABLED=true`, the service exposes `/metrics` and `/-/healthy` on `METRICS_ADDR`. Keep this listener on an internal container network and do not publish it directly.

```yaml
scrape_configs:
  - job_name: goipabuseapi
    static_configs:
      - targets: ["abuseipdb-auth:9090"]
```

Metrics include:

- `goipabuse_decisions_total{decision,source}`
- `goipabuse_cache_operations_total{operation,result}`
- `goipabuse_api_requests_total{result}`
- `goipabuse_api_request_duration_seconds`
- `goipabuse_request_duration_seconds{decision,source}`
- `goipabuse_singleflight_shared_results_total`
- `goipabuse_requests_in_flight`
- `goipabuse_score`

IP addresses, hosts, paths, and user agents are deliberately excluded from metric labels to prevent unbounded cardinality. Use structured logs for per-IP and per-request analysis.

GeoIP and crawler classification are intentionally left to the downstream log pipeline. Keeping those lookups out of the ForwardAuth request path avoids DNS, feed-refresh, and geolocation failures affecting request authorization.

## Provider outage and quota handling

The provider client runs up to `ABUSEIPDB_MAX_CONCURRENT` fresh lookups at once
and reads the documented X-RateLimit-Remaining, X-RateLimit-Reset and Retry-After
headers. While the remaining quota is unknown, one lookup runs to learn it; when
fewer checks remain than the limit, only that many run. A successful final
quota slot is cached normally. Later fresh lookups are suppressed until reset.
A 429 without usable timing waits one hour. Timeouts, network errors, 5xx
responses and malformed responses pause fresh lookups for
`ABUSEIPDB_ERROR_COOLDOWN_SECONDS` (default 5); authentication failures pause five
minutes. Valid Retry-After timing can extend these pauses. The log line names
the cause of a transport failure, for example
`provider unavailable: transport: dial tcp: lookup api.abuseipdb.com: i/o timeout`
or `... (Client.Timeout exceeded while awaiting headers)`.

Slow and failed lookups also log a `provider_lookup_slow` line with the time
each step took: `dns_ms`, `connect_ms`, `tls_ms`, `server_ms` (request sent to
first response byte), `total_ms`, and `reused_conn`, which is true when an open
connection skipped DNS, connect and TLS. A step that never finished is timed to
the moment of failure, so a hang shows up in the step that hung.

A lookup keeps running when the client that started it hangs up; scanners often
give up after a second or two. The answer is cached, so that IP's next request
gets a decision, and other requests sharing the lookup are not failed. Caller
cancellation does not start a provider cooldown.

Fresh lookup queue waits are bounded by `ABUSEIPDB_QUEUE_WAIT_SECONDS`; a saturated
queue returns unavailable without an outbound call. Cached allowed and blocked decisions remain authoritative until their existing
TTL expires. An uncached lookup during cooldown returns 503 with Retry-After,
unless fail-open is enabled, which allows it and logs the reason. Outages add no hostname bypass; only `SKIP_HOSTS` exempts a host. Quota and
cooldown state are stored in Valkey as abuseipdb:provider_state and restored by a
new process. Existing private CIDR bypass policy is unchanged.

Metrics expose goipabuse_quota_remaining (-1 means unknown),
goipabuse_quota_reset_timestamp_seconds, goipabuse_provider_resume_timestamp_seconds
and goipabuse_api_suppressed_total. Suppressed lookups do not increment the upstream
API request counter. Only this Go service calls AbuseIPDB; Grafana reads metrics.
See https://docs.abuseipdb.com/#api-daily-rate-limits for the provider header contract.

The example Compose service persists Valkey at /data with AOF every-second sync.
Existing deployments must snapshot and migrate cache data before adding a new mount;
a new empty volume alone does not preserve an existing container's cache.
