# Bot Correlation plugin

![BunkerWeb plugins version](https://img.shields.io/badge/bunkerweb_plugins-1.14-blue)

```mermaid
flowchart TD
    accTitle: Distributed bot correlation
    accDescr: Requests are correlated locally and only repeated distributed route bursts can trigger a denial.
    client([Client]) --> checks["Whitelist and service configuration"]
    checks --> correlation["Correlate user agent, IPs and request rate"]
    correlation <--> state[("Bounded shared memory")]
    correlation --> verdict{"Eligible and blocking enabled?"}
    verdict -->|No| upstream([Upstream])
    verdict -->|Yes| deny["HTTP 429 and native metrics"]
    state --> heartbeat["Periodic heartbeat"]
    classDef ok fill:#eafaf0,stroke:#27ae60,color:#14532d;
    classDef deny fill:#fdecea,stroke:#e74c3c,color:#7f1d1d;
    class upstream ok;
    class deny deny;
```

Version 4.1 detection engine. Detect distributed automated traffic using exact user-agent correlation within each BunkerWeb service. No session identifiers, cookies, query parameters, HTTP response status codes or application-specific paths are required. The collection manifest retains version 1.14.

## Setup

Install as an external BunkerWeb HTTP plugin. Start in detect mode:

```ini
USE_BOT_CORRELATION=yes
BOT_CORRELATION_MODE=detect
BOT_CORRELATION_WINDOW=10
BOT_CORRELATION_MIN_IPS=5
BOT_CORRELATION_MIN_REQUESTS=100
BOT_CORRELATION_MIN_REPEATS=3
```

Place the plugin after the whitelist in the configured access order if earlier observation is needed. Configure trusted proxies correctly and enable `USE_METRICS=yes` for native denial reports.

## Detection and blocking

The short window counts requests and distinct IPs per exact user agent and service. The optional long window independently observes sustained traffic and is report-only. Identical user agents alone are not evidence of malicious activity. Short-window group bursts are reported when both configured thresholds are reached.

Blocking also requires the same thresholds on the exact normalized path and HTTP method, repeated requests from at least the minimum number of IPs on that route, and repeated requests by the current client. No group-wide bans or cached blocking verdicts are used. Denial requires both plugin and core security modes to be block. Popular endpoints can still produce false positives; tune thresholds in detect mode first.

Rolling request totals use bounded time buckets and discard the oldest partial bucket conservatively. Each group tracks at most 64 IPs and up to the configured repeat count of timestamps per IP. Excess clients contribute to request totals but not distinct or repeated IP counts. Failed writes or lock contention cannot authorize a denial.

## Settings

- `USE_BOT_CORRELATION` (default `no`): Enable distributed bot correlation.
- `BOT_CORRELATION_MODE` (default `detect`): Detect only or block corroborated distributed request bursts.
- `BOT_CORRELATION_WINDOW` (default `10`): Sliding window in seconds (5–600).
- `BOT_CORRELATION_MIN_IPS` (default `5`): Distinct IP threshold (3–64).
- `BOT_CORRELATION_OBSERVE_SLOW` (default `yes`): Observe sustained distributed user-agent traffic; report only.
- `BOT_CORRELATION_SLOW_WINDOW` (default `600`): Long observation window in seconds (60–3600).
- `BOT_CORRELATION_HEARTBEAT` (default `60`): Timer-based status interval in seconds (0 disables, otherwise 10–3600).
- `BOT_CORRELATION_PERF_SAMPLE` (default `10`): Measure CPU time for every Nth analyzed request per worker (0 disables, 1 measures all).
- `BOT_CORRELATION_MIN_REQUESTS` (default `100`): Minimum group and route requests in the short window (1–1000000).
- `BOT_CORRELATION_MIN_REPEATS` (default `3`): Minimum repeated requests per IP on the same route (2–10).
- `BOT_CORRELATION_SLOW_MIN_IPS` (default `10`): Distinct IP threshold for sustained observation (3–64).
- `BOT_CORRELATION_SLOW_MIN_REQUESTS` (default `1000`): Minimum sustained requests (1–1000000).

## IP rotation observation (4.1)

Enabled by default with `BOT_CORRELATION_OBSERVE_ROTATION=yes`. The detector groups exact user agents by service and generic first URL path segment (optional `/apps_ext/` prefix removed). It ignores matrix parameters and query strings and does not inspect session identifiers or HTTP status codes. The default thresholds are 15 requests, 12 distinct IPs and an IP/request ratio of at least 85% in 10 seconds. Evidence is bounded to 64 distinct IPs, so high-volume ratios may be underestimated. Reports are rate-limited per group and window. The existing blocking predicate is unchanged, even in block mode. The extra shared-memory operation may increase CPU time and contention. Disable the detector if needed.

- `BOT_CORRELATION_OBSERVE_ROTATION` (default `yes`): Observe highly distributed application bursts; never blocks by itself.
- `BOT_CORRELATION_ROTATION_WINDOW` (default `10`): Observation window in seconds (5–600).
- `BOT_CORRELATION_ROTATION_MIN_IPS` (default `12`): Minimum distinct IPs (3–64).
- `BOT_CORRELATION_ROTATION_MIN_REQUESTS` (default `15`): Minimum requests (1–1000000).
- `BOT_CORRELATION_ROTATION_MIN_IP_RATIO` (default `85`): Minimum distinct IP to request ratio in percent (1–100).

## Monitoring

Search the NGINX error log for `[BOTCORRELATION]`. A timer emits per-service cumulative counters at the configured interval, including during idle periods. `seen` counts enabled non-whitelisted requests; `analyzed` counts requests with a successful short-window group update. `suspicious`, `block_eligible` and `blocked` count plugin decisions, not gateway totals. `blocked=true` records a denial decision. Actual denials use the core access dispatcher and metrics hook; native dashboard rendering requires integration verification.

Performance sampling measures process CPU time during correlation, excluding final telemetry updates and logging, not HTTP wall latency. The heartbeat reports sampled average and maximum CPU microseconds, free shared-memory pages, lock contention and storage errors. Counters are approximate during reloads and may reset after a full restart.

## Limitations and privacy

- HTTP only; no external services or cross-instance coordination.
- 32 MiB evidence zone plus 1 MiB telemetry per instance. Full storage drops evidence rather than evicting active groups.
- HMAC-SHA1 with a locally generated secret pseudonymizes group keys, IPs and paths. User agents appear in warning logs; NGINX may append raw request information. Apply appropriate access controls and retention.
- Exact user-agent matching can miss bots that rotate user agents. Exact normalized route matching may miss attacks spreading across different paths; these remain reportable at group level.
- Version 4 removes the previous session-specific settings, score weights and fixed blocking TTL. Blocking now depends on current window evidence. Review existing settings before upgrading.
- Version 4 thresholds are initial defaults, not production-validated values. Native reports and real deployment behavior still require dedicated integration validation.

## Tests

Run `busted spec/botcorrelation_helpers_spec.lua` from the repository root.
