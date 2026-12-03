# Bot Correlation plugin

![BunkerWeb plugins version](https://img.shields.io/badge/bunkerweb_plugins-1.14-blue)

```mermaid
flowchart TD
    accTitle: Distributed bot correlation
    accDescr: Requests are correlated locally and only strong session and resource evidence can trigger a denial.
    client([Client]) --> checks["Whitelist and service configuration"]
    checks --> correlation["Correlate user agent, application and URL session"]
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

Detect distributed automated traffic using request correlation rather than IP reputation. The plugin is disabled by default and has no external service dependencies.

## Setup

Install as an external BunkerWeb HTTP plugin. Enable it per service using:

```ini
USE_BOT_CORRELATION=yes
BOT_CORRELATION_MODE=detect
```

For earlier visibility into requests denied by other plugins, place `botcorrelation` after `whitelist` and before `dnsbl` in the existing `PLUGINS_ORDER_ACCESS` list. Preserve the rest of the configured order. Ensure the real client IP is correctly established by trusted proxies. Enable `USE_METRICS=yes` for native denial reports.

## Request flow

The exact user agent, service, application (first path segment) and first URL session token form a group. Session tokens may also be taken from a matching application referer. A matching group with enough distinct IPs scores the configured weight plus 50; distributed static resource retrieval adds 30. Both IP and resource-IP thresholds must be met before a blocking verdict is established. The verdict expires after a fixed TTL. Additional URL session parameters do not increase the score. No HTTP status codes are used as evidence.

Slow and cross-user-agent observations, as well as optional referer-only groups, are report-only. An identical user agent alone never triggers blocking. Actual HTTP 429 denial requires both plugin and BunkerWeb security modes to be block. In detect mode, eligible requests are logged with `shadow_would_block=true`. No global IP bans are issued.

## Settings

| Setting                             | Default  | Context   | Multiple | Description                                                                                                                |
| ----------------------------------- | -------- | --------- | -------- | -------------------------------------------------------------------------------------------------------------------------- |
| `USE_BOT_CORRELATION`               | `no`     | multisite | no       | Enable distributed bot correlation.                                                                                        |
| `BOT_CORRELATION_MODE`              | `detect` | multisite | no       | Detect only or block correlated sessions.                                                                                  |
| `BOT_CORRELATION_WINDOW`            | `60`     | multisite | no       | Sliding window in seconds (5–600).                                                                                         |
| `BOT_CORRELATION_MIN_IPS`           | `5`      | multisite | no       | Distinct IP threshold (3–64).                                                                                              |
| `BOT_CORRELATION_USER_AGENT_WEIGHT` | `60`     | multisite | no       | Weight for matching user agents in a correlated group (0–100).                                                             |
| `BOT_CORRELATION_REPORT_SCORE`      | `50`     | multisite | no       | Minimum report score (1–250).                                                                                              |
| `BOT_CORRELATION_BLOCK_SCORE`       | `100`    | multisite | no       | Minimum blocking score (1–250).                                                                                            |
| `BOT_CORRELATION_BLOCK_TIME`        | `600`    | multisite | no       | Fixed verdict lifetime in seconds (5–3600).                                                                                |
| `BOT_CORRELATION_OBSERVE_REFERERS`  | `no`     | multisite | no       | Report distributed resource requests with matching user agent and referer, even without a session. Never blocks by itself. |
| `BOT_CORRELATION_OBSERVE_CROSS_UA`  | `yes`    | multisite | no       | Observe shared sessions across changing user agents; report only.                                                          |
| `BOT_CORRELATION_OBSERVE_SLOW`      | `yes`    | multisite | no       | Observe shared sessions over a longer window; report only.                                                                 |
| `BOT_CORRELATION_SLOW_WINDOW`       | `600`    | multisite | no       | Long observation window in seconds (60–3600).                                                                              |
| `BOT_CORRELATION_HEARTBEAT`         | `60`     | multisite | no       | Timer-based status interval in seconds (0 disables, otherwise 10–3600).                                                    |
| `BOT_CORRELATION_PERF_SAMPLE`       | `10`     | multisite | no       | Measure CPU time for every Nth analyzed request per worker (0 disables, 1 measures all).                                   |

## Monitoring

Search the NGINX error log for `[BOTCORRELATION]`. A timer emits per-service cumulative counters at the configured interval, including during idle periods. `seen` counts enabled non-whitelisted requests; `analyzed` excludes invalid or missing request data. `suspicious`, `block_eligible` and `blocked` count plugin decisions, not gateway totals. `blocked=true` records a denial decision. Actual denials use the core access dispatcher and metrics hook; native dashboard rendering requires integration verification.

Performance sampling measures process CPU time during correlation, excluding final telemetry updates and logging, not HTTP wall latency. The heartbeat reports sampled average and maximum CPU microseconds, free shared-memory pages, lock contention and storage errors. Counters are approximate during reloads and may reset after a full restart.

## Limitations and privacy

- HTTP only; URL session tokens only, not cookie-based sessions.
- 32 MiB evidence zone plus 1 MiB telemetry per instance; no cross-instance storage.
- HMAC-SHA1 with a locally generated secret pseudonymizes keys. Distinct IP and UA sets are bounded to 64 per group. Full storage or lock contention may drop evidence.
- Referrers and user agents are client-controlled. Shared session evidence is heuristic, not proof of malicious activity.
- NGINX can append raw request and referer information to logs. Apply appropriate access controls, retention and pseudonymization before exporting logs.
- Start in detect mode and review representative traffic before enabling blocking.
- Initial standalone implementation was version 0.3.1; the manifest follows the collection's shared version. Production heartbeat was observed on BunkerWeb 1.6.18; full collection compatibility and native reporting require integration validation.

## Tests

Run `busted spec/botcorrelation_helpers_spec.lua` from the repository root.
