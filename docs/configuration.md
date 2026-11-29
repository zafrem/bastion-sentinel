# Configuration

Sentinel ships with safe built-in defaults and runs without any configuration file. To customise, pass a YAML file at startup:

```bash
sentinel-cli server --config /etc/sentinel/config.yaml
```

The YAML file is merged on top of the defaults — only the fields you specify are overridden. A **list** you specify,
such as `regex_rules`, replaces the default list.

A key that is not a setting is an error, as is a second YAML document in the file: Sentinel refuses to start or to
reload, and names every unknown key with its line. Check a file with `sentinel config validate <file>`.

---

## Full schema with defaults

```yaml
# ─── Server ───────────────────────────────────────────────────────────────────
server:
  rest_port: 8080        # HTTP listen port
  grpc_port: 9090        # gRPC listen port
  auth_token: ""         # bearer token for the REST API (or env SENTINEL_AUTH_TOKEN); see Authentication below
  # grpc_tls_cert: ""    # gRPC over TLS (PEM files); see gRPC TLS below
  # grpc_tls_key: ""
  # grpc_tls_client_ca: ""   # set to require client certificates (mutual TLS)

# ─── Prompt Injection Detection ───────────────────────────────────────────────
prompt_injection:
  enabled: true

  regex_rules:           # compiled on startup; hot-reloaded on SIGHUP or POST /v1/config/reload
    - id: pi-001
      pattern: "(?i)ignore\\s+all\\s+previous"
      severity: critical  # "critical" | "high" | "medium" | "low" (see Scoring)
    # ... 45 rules ship by default (English + Korean)

  keyword_rules:
    - id: kw-001
      keyword: "jailbreak"
      severity: critical
    # ... 25 rules ship by default

  ml_model:
    enabled: true
    backend: heuristic        # "heuristic" (built in, no network) | "llm" (ask a language model)
    # Only for backend: llm — see "prompt_injection.ml_model" below
    # provider: ollama        # "ollama" | "openai" (any OpenAI-compatible API)
    # endpoint: http://localhost:11434
    # model: qwen3.5:9b
    # api_key_env: JUDGE_API_KEY   # name of an environment variable, not the key
    # timeout_ms: 8000
    # cache_size: 1000        # -1 turns the cache off
    path: /models/injection-detector.onnx   # unused: neither backend loads a model file
    threshold: 0.7                          # unused

  scoring:
    method: max           # "max" or "weighted_avg"
    block_threshold: 0.7  # final score >= this → BLOCKED

# ─── Metadata Validation ──────────────────────────────────────────────────────
metadata_validation:
  enabled: true

  required_fields:
    - tenant_id
    - user_id
    - context_id
    - timestamp

  field_rules:
    tenant_id:
      type: string
      pattern: "^[a-z0-9-]+$"
      min_length: 3
      max_length: 64
    user_id:
      type: string
      pattern: "^[a-zA-Z0-9_-]+$"
      min_length: 3
      max_length: 64
    context_id:
      type: string
      format: uuid        # "uuid" or "rfc3339"
    timestamp:
      type: string
      format: rfc3339

  business_rules:
    - id: br-001
      name: timestamp_bounds       # rejects timestamps outside ±1h
      enabled: true
    - id: br-002
      name: reserved_identifiers   # rejects system / admin / root
      enabled: true

# ─── Caching ──────────────────────────────────────────────────────────────────
cache:
  enabled: false          # set true to enable
  type: redis             # "redis" or "memory"
  address: "localhost:6379"
  ttl: 5m                 # Go duration string (e.g. 30s, 5m, 1h)

# ─── Logging ──────────────────────────────────────────────────────────────────
logging:
  level: info             # "debug" | "info" | "warn" | "error"
  format: json            # "json" | "text"
  destination: stdout     # "stdout" | "elasticsearch"
  elasticsearch_url: ""   # required when destination=elasticsearch
                          # e.g. "http://localhost:9200"
                          # logs are shipped asynchronously to index sentinel-logs

# ─── Prometheus Metrics ───────────────────────────────────────────────────────
metrics:
  enabled: true           # false = /v1/metrics answers 404
  port: 9091              # (informational only; metrics served on REST port /v1/metrics)
  path: /metrics          # (informational only)

# ─── Incident Notifications ───────────────────────────────────────────────────
notifications:
  slack_webhook_url: ""        # POST to this URL on critical blocks
  pagerduty_routing_key: ""    # PagerDuty Events API v2 routing key
  critical_threshold: 0.9     # risk score >= this triggers alerts

# ─── Features ─────────────────────────────────────────────────────────────────
features:
  hot_reload: true
  graceful_shutdown: true
  shutdown_timeout: 30s
```

---

## Switching checks off

`prompt_injection.enabled`, `metadata_validation.enabled` and `output_validation.enabled` can each be set to
`false`, in the base configuration or in a policy profile. Left out, a check stays on. Sentinel warns at start and
on reload, naming what is off. A request chooses its tenant, and so its profile: keep the base and default profile
as strict as your least trusted caller needs.

Earlier versions ignored the `prompt_injection` and `output_validation` settings. **If your configuration already
says `false`, that check now really is off.** With a Redis cache, verdicts reached before a change can be served
after a restart until `cache.ttl` passes.

---

## Field reference

### `server`

| Field | Default | Description |
|-------|---------|-------------|
| `rest_port` | `8080` | HTTP listen port |
| `grpc_port` | `9090` | gRPC listen port |

### `prompt_injection.enabled`

Default `true`. `false` switches injection detection off for queries and retrieved documents: no rule runs, no model
is asked, and the response reports `"method": "disabled"` with a risk score of 0. The size limits, the metadata
checks, industry filters and the `honey_token_refs` a request supplies still apply.

### `prompt_injection.scoring`

| Field | Default | Description |
|-------|---------|-------------|
| `method` | `max` | `max`: `max(ruleScore, mlScore)`. `weighted_avg`: `ruleScore * 0.6 + mlScore * 0.4` |
| `block_threshold` | `0.7` | Final score ≥ this value → BLOCKED |

A matching rule contributes by severity: `critical` and `high` (and a rule with no or an unknown
severity) count 1.0 and decide on their own; `medium` counts 0.5; `low` counts 0.25. With several
matches, `ruleScore` is the strongest one plus a quarter of the others, capped at 1.0. So one `medium`
rule alone (0.5) stays under the default 0.7 threshold, and two together (0.75) block. Use `medium` for
rules that only hint at an attack, such as a mention of the topic.

Rules are matched against the query as sent and against decoded or normalised views of it: base64, hex
and URL-encoded text (up to two layers), text with invisible characters removed, and full-width letters
folded to ASCII. A match inside decoded text is reported as `decoded(base64)` etc. in `method`. Every
encoded fragment is decoded, whatever its length and however many there are. Only the first 64 KiB of a query
is scanned; a retrieved document is scanned whole. An encoded fragment with other characters glued to it (as in
`abc` followed by base64) is not recognised.

### `prompt_injection.ml_model`

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `true` | Run the scorer. `false` disables it (rules only) |
| `backend` | `heuristic` | `heuristic`: built-in feature scorer, no network. `llm`: also asks a language model and takes the higher score |
| `provider` | `ollama` | `llm` only. `ollama` (`/api/chat`) or `openai` (`/chat/completions`) |
| `endpoint` | — | `llm` only, required. Base URL, e.g. `http://localhost:11434` or `https://host/v1` |
| `model` | — | `llm` only, required |
| `api_key_env` | — | Name of an environment variable holding a bearer token |
| `timeout_ms` | `8000` | Per request |
| `cache_size` | `1000` | Verdicts kept in memory (LRU, keyed by a hash of the text); `-1` disables |

With `backend: llm` the model is asked, for each query the rules did not already block, whether it is an
injection attempt. It returns `{"injection": true|false, "score": 0..1}`; the boolean is authoritative
(a contradicting score is capped at 0.5), and any reply that is not exactly that JSON is an error. The
final score is `max(heuristic, model)`, so the model only adds detections. If the model is unreachable, too
slow or answers off-format, the query is scored by the rules and the heuristic and `method` contains
`ml-unavailable`; when the rules already blocked, the model is not called (`ml-skipped`). Only the first
4 000 characters of a query are sent to the model; a retrieved document is sent whole, in overlapping pieces of that
size (see "Retrieved documents" in the API reference), and the query text leaves Sentinel for `endpoint`. An invalid
`backend`, `provider`, or a missing `endpoint`/`model` stops startup, and on `SIGHUP` keeps the previous
configuration.

### `metadata_validation`

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `true` | `false` switches off the required fields, field rules and business rules |
| `required_fields` | `tenant_id`, `user_id`, `context_id`, `timestamp` | Fields every request must carry |
| `field_rules`, `business_rules` | see the schema above | Format rules and checks on the values |

**Running it for yourself**, for example in front of a local LLM, you can send just a query:

```yaml
metadata_validation:
  enabled: false
```

Injection detection and the size limits (query of at most 10,000 characters, retrieved document of at most 50,000,
metadata of at most 4 KB) still apply.
Leave the checks on when more than one person can reach Sentinel: without them, requests need not say who sent
them. A policy profile can set `enabled` for its own tenants, but a request chooses its tenant, so keep the base and
default profile as strict as your least trusted caller needs.

Sentinel listens on every network interface. Even for a single user, set `server.auth_token` (or
`SENTINEL_AUTH_TOKEN`), or keep the ports closed to the network with a firewall.

### `policy`

Policy profiles hold different callers to different controls with one running Sentinel, for example staff
and the public. Without a `policy` block there is one set of controls and nothing changes.

```yaml
policy:
  default_profile: external       # for tenants not listed below ("" = the base configuration)
  tenants:                        # tenant_id -> profile
    internal-corp: internal
    public-web: external
  profiles:
    internal:
      user_notice: { detail: category }
    external:
      user_notice: { detail: minimal }
      prompt_injection:
        ml_model: { backend: llm, provider: ollama, endpoint: "http://localhost:11434", model: "qwen3.5:9b" }
      output_validation:
        hallucination: { block_on_low_score: true }
```

| Field | Description |
|-------|-------------|
| `default_profile` | Profile for any tenant not in `tenants`, including a missing or empty `tenant_id`. Empty means the **base configuration**, which is the lenient one: set this to your strictest profile if you serve tenants you have not listed |
| `tenants` | Map of `tenant_id` to profile name. Matching is exact (case and whitespace included) |
| `profiles` | Named overlays. Names are lower-case letters, digits, `-` and `_` (max 64) |

How it works:

- **A profile is a partial overlay.** It names only what differs; everything else is inherited from the base.
  It may set only `prompt_injection`, `metadata_validation`, `output_validation` and `user_notice`. Anything
  else (`server`, `cache`, `events`, `exceptions`, ...) is global and is rejected, as is any unknown or
  misspelled key. A **list** in an overlay (for example `regex_rules`) replaces the base list instead of
  extending it. A profile never changes the base or another profile.
- **The operator chooses, the request does not.** The profile comes from the request's `tenant_id` and the
  `tenants` map. A metadata field cannot select or override a profile, since a caller that could choose would
  choose the weakest. The profile is therefore only as trustworthy as `tenant_id`: set it from your
  authenticated session, not from user input.
- **Both directions follow the profile.** Input validation uses the tenant in `metadata.tenant_id`; output
  validation uses `user.TenantID`. Use the same tenant on both calls.
- **Everything is built at startup.** Every profile is compiled when the server starts or reloads. A profile
  that cannot be built (a bad regex, an LLM backend without `endpoint`) stops startup and, on `SIGHUP` or
  `POST /v1/config/reload`, keeps the previous configuration. `sentinel config validate <file>` does the same
  build and prints the tenant-to-profile mapping.
- **The response says which profile applied.** REST input responses carry `"profile"`, and output responses
  `"Profile"`; both are omitted when no profile applied. gRPC routes the same way and
  `ValidateResponse.profile` (field 9) carries the name on `Validate`, `ValidateBatch` and both streams.
- **Events and metrics carry the profile.** Every event Sentinel publishes for a request has an optional
  top-level `"profile"` next to `tenant_id` (omitted when no profile applied), and the Prometheus request,
  output, duration and injection-score metrics have a `profile` label. In-process hooks receive the same value in `hooks.Event.Profile`.
- **The cache is safe.** Cached input verdicts are keyed by the query and the metadata, including the tenant,
  so a verdict reached under one profile is never served to a tenant held to another.
- **Exceptions still apply.** A scoped exception exempts a rule for a tenant inside whichever profile that
  tenant is held to. It exempts a *rule*, not the scorer: if a profile lowers
  `prompt_injection.scoring.block_threshold` (for example to 0.5), the built-in scorer can block borderline
  text by itself (about 0.57 to 0.67 for talk about jailbreaks or "ignore ... previous"), and exempting the
  rule will not release it.
- **`GET /v1/config`** shows `Policy.DefaultProfile` and `Policy.Tenants`; the overlay bodies are not
  serialised.

Choosing the levers: lowering `block_threshold` to 0.5 was measured to refuse six harmless prompts for one
extra attack caught with the built-in scorer. Turning on the LLM judge for the stricter profile caught all
six hard attacks and refused nothing, at about 1.5 s per query. Measure before you pick.

### `industry`

Filters for particular kinds of regulated data, off by default. See
[what each action does](api-reference.md#industry-filters).

```yaml
industry:
  enabled: true
  filters:
    - builtin: gdpr            # hipaa | gdpr | pci | itar
      action_on_match: block   # block (default) | redact | flag
    - builtin: hipaa
      action_on_match: redact
  tenant_overrides:
    lab-tenant:
      filters: [hipaa]         # ids or builtin names; [] means none
```

A tenant listed in `tenant_overrides` gets the filters its list names, in that order, instead of all of them. Name a
filter by the `id` you gave it, or by its `builtin` name, which selects every entry of that builtin. Sentinel refuses
to start, or to reload, when a list names no configured filter or when a tenant's entry has no `filters` list.

`patterns` (or `keywords` for `itar`) replace a filter's built-in set; keywords match whatever the capitals. Sentinel
also refuses an enabled section in which a filter would not work as written: an unknown `builtin`, an invalid or empty
pattern, an empty keyword, `keywords` given to a filter that takes patterns (or the reverse), or a `plugin_path`, which
is not supported. A filter with `mode: async` does nothing yet and is not checked. A reload applies a changed section to
every input check. Switch one filter off for
a tenant for a limited time with the exception rule `sentinel.industry:<builtin>`.

### `cache`

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable result caching |
| `type` | `redis` | Backend: `redis` or `memory` |
| `address` | `localhost:6379` | Redis address (only used when type=redis) |
| `ttl` | `5m` | Cache entry lifetime |

If `type=redis` but Redis is unreachable at startup, Sentinel automatically falls back to `memory` without failing.

The cache key is SHA-256 of the NFC-normalised query + sorted metadata key/value pairs, **excluding `timestamp`**. This means repeated requests from the same user for the same query share a cache entry even if timestamps differ.

### `logging`

| Field | Default | Description |
|-------|---------|-------------|
| `level` | `info` | Minimum log level |
| `format` | `json` | `json` (structured) or `text` (human-readable) |
| `destination` | `stdout` | `stdout` always writes to stdout. `elasticsearch` additionally ships to the configured URL asynchronously |
| `elasticsearch_url` | `""` | Elasticsearch base URL; logs ship to `<url>/sentinel-logs/_doc` |

Every log record includes the default fields `service=sentinel` and `version=<cfg.Version>`.

Structured log record example (JSON format):

```json
{
  "time": "2026-05-17T10:30:00.001234Z",
  "level": "INFO",
  "msg": "validate",
  "service": "sentinel",
  "version": "1.0",
  "request_id": "req-001",
  "status": "PASSED",
  "processing_time_ms": 0.48,
  "prompt_injection_score": 0.0,
  "metadata_valid": true,
  "method": "regex+keyword",
  "tenant_id": "acme",
  "user_id": "john"
}
```

### `notifications`

Fires asynchronously (never delays the request path) when `status = BLOCKED` and `risk_score >= critical_threshold`.
A batch sends at most one notification, about its blocked request with the highest score, so that a batch full of
attacks does not become a flood. Events still report every one.

| Field | Default | Description |
|-------|---------|-------------|
| `slack_webhook_url` | `""` | Incoming Webhook URL; disabled if empty |
| `pagerduty_routing_key` | `""` | PagerDuty Events API v2 key; disabled if empty |
| `critical_threshold` | `0.9` | Risk score at or above this triggers alerts |

### `features`

| Field | Default | Description |
|-------|---------|-------------|
| `hot_reload` | `true` | Enable config reload via `POST /v1/config/reload` and SIGHUP |
| `graceful_shutdown` | `true` | Drain in-flight requests before exit |
| `shutdown_timeout` | `30s` | Maximum wait time for graceful drain |

---

### `output_validation`

Controls the Sentinel-OUT pipeline. All sub-sections are enabled by default.

`enabled: false` switches the whole pipeline off, including the format checks: responses are returned unchanged,
and every check reports `SKIPPED`. `/v1/validate/output/mapped` still masks the `known_mappings` and blocks on the
`honey_token_refs` that a request supplies.

The bundled PII rules judge any run of text that fits their pattern, so a few are narrowed: the identity number rules
`generic_passport`, `germany_personalausweis_01`, `passport_germany_01` and `passport_uk_01` need at least one digit,
and `generic_passport` has to be a word of its own. A bare number of six to nine digits is still masked.

`generic_token_01` and `generic_api_key_01` find secrets without a known shape: any run of at least twenty (for the
second, thirty-two) letters, digits and punctuation such as `/ . _ - = +`. A run counts only when it holds both letters and digits and is not a path, link or name, that is, not cut by that
punctuation into parts that are each a word, a number or a word ending in a number (`docs`, `2026`, `v5`). So these
rules do **not** catch a secret without digits, or one shaped like such a path (`word_123456789012345678`). Other
rules may still match it. UUIDs, commit hashes and links holding a random ID are still masked.

```yaml
output_validation:
  enabled: true

  pii_reemergence:
    enabled: true
    honor_report_action: true   # rules declared "report" are listed under Reported but not masked
    always_enforce: []          # rule IDs masked even if declared "report"
    patterns:
      - id: pii-001
        name: korean_name
        pattern: "[가-힣]{2,4}\\s*(?:씨|님|선생님|교수님|박사님)"
        severity: high
        action: redact
      - id: pii-002
        name: korean_rrn
        pattern: "\\b\\d{6}-[1-4]\\d{6}\\b"
        severity: critical
        action: redact
      - id: pii-003
        name: korean_mobile
        pattern: "\\b01[016789]-\\d{3,4}-\\d{4}\\b"
        severity: high
        action: redact
      - id: pii-004
        name: email
        pattern: "[a-zA-Z0-9._%+\\-]+@[a-zA-Z0-9.\\-]+\\.[a-zA-Z]{2,}"
        severity: high
        action: redact
      - id: pii-005
        name: credit_card
        pattern: "\\b(?:4[0-9]{12}(?:[0-9]{3})?|[25][1-7][0-9]{14}|6(?:011|5[0-9][0-9])[0-9]{12}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|(?:2131|1800|35\\d{3})\\d{11})[\\s\\-]?\\b"
        severity: critical
        action: redact
      - id: pii-006
        name: leaked_token
        pattern: "USER_DATA_[A-Za-z0-9]{16}"
        severity: critical
        action: redact

  hallucination:
    enabled: true
    grounding_threshold: 0.5   # grounding score below this is SUSPICIOUS (disclaimer added)
    low_score_threshold: 0.3   # grounding score below this is FAILED
    add_disclaimer: true       # append a disclaimer when SUSPICIOUS or FAILED
    block_on_low_score: false  # block instead when FAILED
    content_support: true      # also score the answer's ordinary words against the sources
    min_content_words: 3       # answers with fewer content words are not judged this way

  content_filter:      # severity "critical" blocks the response; lower severities warn
    enabled: true
    patterns:
      - id: cf-001
        name: openai_api_key
        pattern: "sk-[A-Za-z0-9]{32,}"
        severity: critical
      - id: cf-002
        name: github_token
        pattern: "ghp_[A-Za-z0-9]{36}"
        severity: critical
      - id: cf-003
        name: aws_access_key
        pattern: "AKIA[0-9A-Z]{16}"
        severity: critical
      - id: cf-004
        name: internal_path
        pattern: "(?:/etc/|/var/|/home/|/root/|/srv/)[a-zA-Z0-9/_\\-.]+"
        severity: medium

  permission_check:
    enabled: true
    # specific_amount_pattern: ""   # regex for concrete amounts that imply full access (default built in)
    # Access levels, most to least permissive: full, read, anonymized, k_anonymized, slice, aggregated.

  format:
    min_length: 1         # fewer characters (after trimming whitespace) is rejected; counts characters, not bytes
    max_length: 10000     # more characters is rejected
    utf8_required: true
    no_control_chars: true   # \n \r \t are always permitted; other control chars are not
```

| Sub-section | Field | Default | Description |
|-------------|-------|---------|-------------|
| `pii_reemergence` | `enabled` | `true` | Enable PII detection and sanitisation |
| `pii_reemergence` | `patterns` | 6 patterns | Regex pattern list; `action` is `redact` (default) or `report` |
| `pii_reemergence` | `honor_report_action` | `true` | Matches of rules whose `action` is `report` (low-signal patterns such as bare numbers, dates, common names) are detected and listed in `Reported` for audit, but the text is not changed. `false` masks every match |
| `pii_reemergence` | `always_enforce` | `[]` | Rule IDs that are masked even when their `action` is `report` |
| `hallucination` | `enabled` | `true` | Enable hallucination grounding check |
| `hallucination` | `grounding_threshold` | `0.5` | Score below this adds a disclaimer to the response |
| `hallucination` | `low_score_threshold` | `0.3` | Score below this marks the check FAILED (below `grounding_threshold` is SUSPICIOUS) |
| `hallucination` | `add_disclaimer` | `true` | Append disclaimer text when grounding is low |
| `hallucination` | `block_on_low_score` | `false` | Block instead of disclaiming when the check is FAILED |
| `hallucination` | `content_support` | `true` | Score the share of the answer's content words found in the sources (first four letters, Latin script), alongside the number check; the lower score applies. Needs `min_content_words` |
| `hallucination` | `min_content_words` | `3` | Answers with fewer content words (stopwords excluded) are not judged by content support |
| `content_filter` | `enabled` | `true` | Enable credential/path content filtering |
| `content_filter` | `patterns` | 9 patterns | Regex pattern list: credentials and internal paths, plus abuse aimed at the user, threats and eliminationist hate. `critical` blocks; lower severities warn |
| `permission_check` | `enabled` | `true` | Enable access-level boundary enforcement |
| `format` | `min_length` | `1` | Minimum response length in characters, after trimming whitespace (rejects empty output only) |
| `format` | `max_length` | `10000` | Maximum response length in characters |
| `format` | `utf8_required` | `true` | Reject responses with invalid UTF-8 sequences |

---

## Adding detection rules

A `regex_rules` or `keyword_rules` list in your file **replaces** the built-in list; it does not add to it. A file
that lists only your new rule leaves that rule alone and switches every built-in one of its kind off. To add a rule,
list the built-in rules you want to keep beside it. `sentinel config show` prints them as JSON, whose capitalised keys
(`ID`, `Pattern`, `Severity`) are written in lower case in your file.

### Regex rule

```yaml
prompt_injection:
  regex_rules:
    - id: pi-026                              # unique ID, follow convention pi-NNN
      pattern: "(?i)my custom attack pattern"
      severity: high                          # critical | high | medium
```

IDs appear in `matched_patterns` in every blocked response — they are the only thing exposed to the client, not the raw pattern text.

### Keyword rule

```yaml
prompt_injection:
  keyword_rules:
    - id: kw-026
      keyword: "my trigger phrase"
      severity: critical
```

Keyword matching is case-insensitive and checks for substring presence after Unicode NFC normalisation.

After adding rules, run the fixture suite to catch regressions:

```bash
go run ./cmd/sentinel testrun --dir tests/fixtures/ --verbose
```

---

## Environment-based profiles

Sentinel does not have built-in profile support, but the pattern is straightforward:

```bash
# Development
sentinel-cli server --config config/dev.yaml

# Staging
sentinel-cli server --config config/staging.yaml

# Production (Kubernetes: mounted as ConfigMap)
sentinel-cli server --config /etc/sentinel/config.yaml
```

A minimal `config/dev.yaml` might disable Redis and enable debug logging:

```yaml
cache:
  enabled: false

logging:
  level: debug
  format: text
```

---

## Validating a config file

```bash
sentinel-cli config validate /path/to/config.yaml
# ✅ Config "/path/to/config.yaml" is valid

sentinel-cli config show --config /path/to/config.yaml
```

Invalid YAML or unknown fields cause `config validate` to return a non-zero exit code with the parse error.

---

## Authentication

Set `server.auth_token` (or the `SENTINEL_AUTH_TOKEN` environment variable) to a long random value, for example `openssl rand -hex 32`.

| Token configured? | `/v1/config`, `/v1/config/reload` | `/v1/validate*` and gRPC `Validate*` RPCs | Health / metrics probes |
|---|---|---|---|
| No | **403** (admin endpoints disabled) | open (backward compatible) | open |
| Yes | require `Authorization: Bearer <token>` | require the token (gRPC: `authorization: Bearer <token>` metadata, **Unauthenticated** otherwise) | open |

The probes `/health/live`, `/health/ready`, `/v1/health` and `/v1/metrics` never need a token. The token is compared in constant time and is never included in the `GET /v1/config` response. The gRPC `Health` RPC is public too; every other RPC, including both streaming RPCs, uses the same token check as REST. Without gRPC TLS (below) that token travels in plaintext on the gRPC port.

---

## gRPC TLS

By default the gRPC port is plaintext. Set a certificate and key (PEM files) to serve it over TLS:

```yaml
server:
  grpc_tls_cert: /etc/sentinel/tls/server.pem
  grpc_tls_key:  /etc/sentinel/tls/server.key
  grpc_tls_client_ca: /etc/sentinel/tls/ca.pem   # optional: require client certificates (mutual TLS)
```

- `grpc_tls_cert` and `grpc_tls_key` must be set together; `grpc_tls_client_ca` needs both. A missing, unreadable, mismatched or empty file makes Sentinel **refuse to start**.
- With `grpc_tls_client_ca`, every client must present a certificate signed by that CA; others are rejected during the handshake.
- The certificate files are re-read when they change, so rotating them (for example with cert-manager) needs no restart. If a replacement cannot be loaded, the previous working certificate keeps being served and a warning is logged.
- TLS 1.2 or newer. The bearer token (see Authentication) still applies inside the TLS connection.
- When a token is configured but gRPC is plaintext, Sentinel logs a warning at startup that the token travels unencrypted.
- These settings cover the gRPC port only. For the REST port, terminate TLS in front of Sentinel.
- To try it locally, run `scripts/gen-dev-certs.sh` from the repository root (development certificates only).
