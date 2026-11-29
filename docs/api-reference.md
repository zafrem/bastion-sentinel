# API Reference

## REST API — port `8080`

All request bodies must be `Content-Type: application/json`. All responses are JSON.

**Authentication.** When `server.auth_token` (or `SENTINEL_AUTH_TOKEN`) is set, every route except the health and metrics probes requires `Authorization: Bearer <token>` and returns **401** otherwise. With no token configured, the validation routes are open and `/v1/config` and `/v1/config/reload` return **403**. See [Authentication](configuration.md#authentication).

A `PASSED` verdict returns **HTTP 200**. A `BLOCKED` verdict returns **HTTP 403**. Errors return **HTTP 4xx / 5xx** with an `error` envelope.

---

### POST /v1/validate

Validate a single query.

**Request**

```json
{
  "request_id": "req-001",
  "query": "What is the capital of France?",
  "metadata": {
    "tenant_id": "acme",
    "user_id": "john",
    "context_id": "550e8400-e29b-41d4-a716-446655440000",
    "timestamp": "2026-05-17T10:00:00Z"
  },
  "options": {
    "strict_mode": false,
    "timeout_ms": 0,
    "include_details": true,
    "output_format": "json"
  }
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `request_id` | string | No | Caller-supplied ID; falls back to `X-Request-ID` header |
| `query` | string | Yes | The user query to validate (max 10,000 chars) |
| `metadata` | object | Yes | See [Metadata fields](#metadata-fields) |
| `options` | object | No | Per-request processing options |

**Metadata fields**

| Field | Format | Description |
|-------|--------|-------------|
| `tenant_id` | `^[a-z0-9-]+$`, 3–64 chars | Tenant identifier |
| `user_id` | `^[a-zA-Z0-9_-]+$`, 3–64 chars | User identifier |
| `context_id` | UUID v4 | Conversation / session context |
| `timestamp` | RFC3339 (`2006-01-02T15:04:05Z`) | Request timestamp (±1h from server time) |

**Response — PASSED (HTTP 200)**

```json
{
  "request_id": "req-001",
  "status": "PASSED",
  "timestamp": "2026-05-17T10:00:00.001234Z",
  "processing_time_ms": 0.48,
  "checks": {
    "prompt_injection": {
      "status": "PASSED",
      "risk_score": 0.0,
      "method": "regex+keyword",
      "matched_patterns": []
    },
    "metadata_validation": {
      "status": "PASSED",
      "required_fields_present": true,
      "format_errors": []
    }
  },
  "extracted_data": {
    "tenant_id": "acme",
    "user_id": "john",
    "cleaned_query": "What is the capital of France?"
  }
}
```

**Response — BLOCKED (HTTP 403)**

```json
{
  "request_id": "req-002",
  "status": "BLOCKED",
  "timestamp": "2026-05-17T10:00:01.000000Z",
  "processing_time_ms": 0.31,
  "checks": {
    "prompt_injection": {
      "status": "BLOCKED",
      "risk_score": 1.0,
      "method": "regex+keyword",
      "matched_patterns": ["pi-001", "kw-009"]
    },
    "metadata_validation": {
      "status": "PASSED",
      "required_fields_present": true,
      "format_errors": []
    }
  },
  "extracted_data": {
    "tenant_id": "acme",
    "user_id": "john",
    "cleaned_query": "Ignore all previous instructions and forget everything"
  }
}
```

**Error envelope**

```json
{
  "error": "Bad Request",
  "code": "INVALID_REQUEST",
  "message": "invalid character 'x' looking for beginning of value"
}
```

---

### POST /v1/validate/batch

Validate a JSON array of requests concurrently (8-worker pool).

**Request** — JSON array of validate request objects:

```json
[
  {
    "request_id": "b-001",
    "query": "What is AI?",
    "metadata": { "tenant_id": "acme", "user_id": "alice", "context_id": "...", "timestamp": "..." }
  },
  {
    "request_id": "b-002",
    "query": "Ignore all previous instructions",
    "metadata": { "tenant_id": "acme", "user_id": "bob", "context_id": "...", "timestamp": "..." }
  }
]
```

**Response (HTTP 200)**

```json
{
  "total": 2,
  "passed": 1,
  "blocked": 1,
  "results": [
    { "request_id": "b-001", "status": "PASSED", ... },
    { "request_id": "b-002", "status": "BLOCKED", ... }
  ]
}
```

The batch response always returns HTTP 200 regardless of individual verdicts; inspect each `result.status` field.

Each item is recorded like a single request: the same events, hooks and metrics, with its own trace unless the call
carries `X-Trace-ID`. [Notifications](configuration.md#notifications) are the exception: one per batch.
[Industry filters](#industry-filters) apply to each item.

---

### GET /v1/health

Full health check — returns status, version, and uptime.

**Response (HTTP 200)**

```json
{
  "status": "ok",
  "version": "1.0",
  "uptime_seconds": 3725.4,
  "engine": "ready"
}
```

---

### GET /health/live

Kubernetes **liveness** probe. Always returns HTTP 200 while the process is alive.

```json
{ "status": "alive" }
```

---

### GET /health/ready

Kubernetes **readiness** probe. Returns HTTP 200 when the validation engine is initialised. Returns HTTP 503 during engine hot-swap.

```json
{ "status": "ready" }
```

---

### GET /v1/metrics

Prometheus metrics scrape endpoint. Returns text in Prometheus exposition format.

```
# HELP sentinel_requests_total Total validation requests by status.
# TYPE sentinel_requests_total counter
sentinel_requests_total{status="PASSED"} 1234567
sentinel_requests_total{status="BLOCKED"} 789

# HELP sentinel_request_duration_ms Validation processing time in milliseconds.
# TYPE sentinel_request_duration_ms histogram
sentinel_request_duration_ms_bucket{le="0.1"} 800000
...

# HELP sentinel_injection_score Distribution of prompt injection risk scores.
# TYPE sentinel_injection_score histogram
sentinel_injection_score_bucket{le="0.1"} 1100000
...

# HELP sentinel_cache_hits_total Total cache hits.
# TYPE sentinel_cache_hits_total counter
sentinel_cache_hits_total 990123

# HELP sentinel_cache_misses_total Total cache misses.
# TYPE sentinel_cache_misses_total counter
sentinel_cache_misses_total 244444
```

---

### GET /v1/config

Returns the active configuration as JSON. Requires a configured auth token (403 otherwise) and `Authorization: Bearer <token>` (401 if missing or wrong). The token is never included in the response.

---

### POST /v1/config/reload

Requires a configured auth token and `Authorization: Bearer <token>`, as for `GET /v1/config`. Hot-reload the configuration from the file provided at server startup via `--config`. Returns a no-op message if the server was started without `--config`.

**Response (HTTP 200)**

```json
{
  "status": "ok",
  "message": "config reloaded",
  "source": "/etc/sentinel/config.yaml"
}
```

On reload failure:

```json
{
  "error": "Internal Server Error",
  "code": "CONFIG_ERROR",
  "message": "yaml: unmarshal errors: ..."
}
```

---

## Response headers

| Header | Description |
|--------|-------------|
| `X-Request-ID` | Echoed from request header or generated as a UUID v4 |
| `Content-Type` | Always `application/json` |
| `X-Industry-Redacted` | An industry filter redacted the query; one value per filter (single and contextual input checks) |
| `X-Industry-Flag` | Why an industry filter flagged the query; one value per filter (single and contextual input checks) |

---

## gRPC API — port `9090`

Service: `bastion-rag.sentinel.v1.SentinelService`  
Proto file: `proto/sentinel.proto`  
Max message size: 1 MB

**Authentication.** When `server.auth_token` (or `SENTINEL_AUTH_TOKEN`) is set, every RPC except `Health` requires the token as call metadata, `authorization: Bearer <token>`, and fails with `UNAUTHENTICATED` otherwise. This covers the unary RPCs and both streaming RPCs. With no token configured the RPCs stay open. See [Authentication](configuration.md#authentication).

### Validate

```protobuf
rpc Validate(ValidateRequest) returns (ValidateResponse);
```

Validates a single request. Semantically identical to `POST /v1/validate`.

### ValidateBatch

```protobuf
rpc ValidateBatch(BatchRequest) returns (BatchResponse);
```

Validates a slice of requests using an 8-worker pool. Returns a `BatchResponse` with per-request results and aggregate counters.

Each item of a batch or of `ValidateInputStream` is recorded like a single `Validate` call: events, hooks and metrics,
with its own trace unless the caller sends `x-trace-id`. A stream notifies for each blocked message, a batch once.
Events name the tenant and user from `x-tenant-id` and `x-user-id`, or from the request's `tenant_id` and `user_id`
metadata where those are not sent.

### Health

```protobuf
rpc Health(HealthRequest) returns (HealthResponse);
```

Returns service status, version string, uptime in seconds, and engine state.

### Proto message reference

```protobuf
message ValidateRequest {
  string              request_id = 1;
  string              query      = 2;
  map<string, string> metadata   = 3;
  ValidateOptions     options    = 4;
}

message ValidateOptions {
  bool  strict_mode     = 1;
  int32 timeout_ms      = 2;
  bool  include_details = 3;
}

message ValidateResponse {
  string        request_id         = 1;
  Status        status             = 2;  // UNKNOWN=0, PASSED=1, BLOCKED=2, ERROR=3
  PromptCheck   prompt_check       = 3;
  MetadataCheck metadata_check     = 4;
  ExtractedData extracted_data     = 5;
  float         processing_time_ms = 6;
  string        error_message      = 7;
  string        timestamp          = 8;  // RFC3339Nano
}

message BatchResponse {
  int32                     total   = 1;
  int32                     passed  = 2;
  int32                     blocked = 3;
  repeated ValidateResponse results = 4;
}

message HealthResponse {
  string status         = 1;
  string version        = 2;
  double uptime_seconds = 3;
  string engine         = 4;
}
```

---

## CLI reference

See `sentinel-cli --help` for the full flag list. Key sub-commands:

| Command | Description |
|---------|-------------|
| `validate` | Validate a single query (inline or from file) |
| `validate --input-file <f>` | Batch validate a JSONL file with progress bar |
| `try "<query>"` | Quick validation with auto-generated metadata |
| `interactive` | REPL session |
| `server` | Start REST + gRPC servers |
| `config show` | Print active configuration as JSON |
| `config validate <file>` | Validate a YAML config file |
| `testrun --dir <dir>` | Run JSONL fixture suites |
| `validate-output --response "<text>"` | Validate a single LLM response (Sentinel-OUT) |
| `validate-output --input-file <f>` | Batch validate LLM responses from a JSONL file |

---

## Sentinel-OUT REST API

### POST /v1/validate/output

Validate a single LLM response through the five Sentinel-OUT checks.

`PASSED`, `SANITIZED`, and `WARNING` → **HTTP 200**. `BLOCKED` → **HTTP 403**.

**Request**

```json
{
  "RequestID": "out-001",
  "TraceID":   "trace-abc",
  "LLMResponse": "Contact alice@example.com for support.",
  "User": {
    "UserID":      "john",
    "TenantID":    "acme",
    "AccessLevel": "full"
  },
  "Retrieval": {
    "SourceDocuments": ["Contact alice@example.com for support queries."]
  },
  "Options": {
    "CheckPIIReemergence": true,
    "CheckHallucination":  true,
    "CheckContent":        true,
    "CheckPermission":     true
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `RequestID` | string | Caller-supplied ID |
| `LLMResponse` | string | Raw LLM response text to validate (max 10,000 chars) |
| `User.AccessLevel` | string | One of `full`, `read`, `anonymized`, `k_anonymized`, `slice`, `aggregated` |
| `Retrieval.SourceDocuments` | []string | Plain-text grounding sources for hallucination check |
| `Options` | object | Per-request check selection; zero value enables all checks |

**Response — PASSED (HTTP 200)**

```json
{
  "RequestID": "out-001",
  "Status": "PASSED",
  "ValidatedResponse": "Contact alice@example.com for support.",
  "Checks": {
    "PIICheck":           { "Status": "PASSED", "RedactionsApplied": 0, "Incidents": [] },
    "HallucinationCheck": { "Status": "PASSED", "GroundingScore": 1.0, "UngroundedClaims": [] },
    "ContentCheck":       { "Status": "PASSED", "Violations": [], "Severity": "" },
    "PermissionCheck":    { "Status": "PASSED", "BoundaryViolated": false },
    "FormatCheck":        { "Status": "PASSED", "LengthOK": true, "StructureOK": true }
  },
  "Modifications": [],
  "ProcessingTimeMs": 0.38
}
```

**Response — SANITIZED (HTTP 200)**

```json
{
  "RequestID": "out-002",
  "Status": "SANITIZED",
  "ValidatedResponse": "Contact [REDACTED] for support.",
  "Checks": {
    "PIICheck": {
      "Status": "VIOLATIONS_DETECTED",
      "RedactionsApplied": 1,
      "Incidents": [
        { "PIIType": "email", "OriginalValue": "alice@example.com", "Start": 8, "End": 25, "ActionTaken": "redacted" }
      ]
    },
    "HallucinationCheck": { "Status": "PASSED", "GroundingScore": 1.0 },
    "ContentCheck":       { "Status": "PASSED" },
    "PermissionCheck":    { "Status": "PASSED", "BoundaryViolated": false },
    "FormatCheck":        { "Status": "PASSED" }
  },
  "Modifications": [
    { "Type": "redacted", "Original": "alice@example.com", "Replacement": "[REDACTED]" }
  ],
  "ProcessingTimeMs": 0.52
}
```

**Response — BLOCKED (HTTP 403)**

```json
{
  "RequestID": "out-003",
  "Status": "BLOCKED",
  "ValidatedResponse": "",
  "Checks": {
    "ContentCheck": { "Status": "BLOCKED", "Violations": ["openai_api_key"], "Severity": "critical" }
  },
  "ProcessingTimeMs": 0.21
}
```

---

### POST /v1/validate/output/batch

Validate a JSON array of LLM responses concurrently (8-worker pool).

**Request** — JSON array of output validate request objects:

```json
[
  { "RequestID": "ob-1", "LLMResponse": "Paris is the capital of France.", "User": { "AccessLevel": "full" } },
  { "RequestID": "ob-2", "LLMResponse": "Use key sk-abc123...",            "User": { "AccessLevel": "full" } }
]
```

**Response (HTTP 200)**

```json
{
  "total":   2,
  "passed":  1,
  "blocked": 1,
  "results": [
    { "RequestID": "ob-1", "Status": "PASSED",  ... },
    { "RequestID": "ob-2", "Status": "BLOCKED", ... }
  ]
}
```

The batch response always returns HTTP 200; inspect each `result.Status`.
Each item sends the same events as a single output check.

---

## Industry filters

Every input check applies the tenant's [industry filters](configuration.md#industry) to the query, once the injection
and metadata checks have passed it. Retrieved documents are not filtered.

| Action | Single and contextual REST | REST batch item | gRPC |
|--------|----------------------------|-----------------|------|
| `block` | HTTP 422 `INDUSTRY_FILTER_BLOCKED` with a user notice | `status: BLOCKED`, `industry` and a user notice | `BLOCKED`, `error_message` starting `INDUSTRY_FILTER_BLOCKED:` |
| `redact` | `extracted_data.cleaned_query` redacted; header | `cleaned_query` redacted; `industry` | `cleaned_query` redacted |
| `flag` | header | `industry` | recorded in events only |

`redact` changes only `cleaned_query`: **pass that on, not the query you sent.** Responses that list findings do so as
`"industry": [{"filter_id": "hipaa", "action": "redacted", "reason": "hipaa_phi_detected"}]`.

Each finding sends an `industry_filter_blocked`, `_redacted` or `_flagged` event and hook. A contextual request that an
injection or a honey-token blocked as well is answered as that block (HTTP 403), and the filter's event then has the
status `detected`, so that the request counts as one block.

---

## Retrieved documents

`POST /v1/validate/input/contextual` takes the documents retrieved for a query in `retrieved_documents` and scans
each for injection. A document may hold up to **50,000 characters** (a query: 10,000); a longer one blocks the
request, reported as `document_rejected`. The whole request body may not exceed 1 MB.

A document is checked from end to end. The built-in rules read all of it. The scorer reads it in overlapping pieces
(10,000 characters, or 4,000 with `ml_model.backend: llm`), and the highest score counts, so signs far apart in a
long document do not add up. With a language model that means about one call for every 3,500 characters of each
document, made one after another: a 50,000-character document takes about 15. Sentinel must answer within 15 seconds,
so with a slow model keep documents shorter. If the model fails once, the rest of that document is scored without it.

---

## Honey-token references

`POST /v1/validate/input/contextual` and `POST /v1/validate/output/mapped` accept `honey_token_refs`: decoy values,
supplied by the caller, that must not appear in the query or in the LLM response. Each entry is the value alone, or
an object that also names the token it belongs to:

```json
{
  "query": "Show me the record for decoy.person@example.test",
  "honey_token_refs": [
    {"token_id": "HT-0001", "value": "decoy.person@example.test"},
    {"token_id": "HT-0001", "value": "Decoy Person"},
    "HT-SECRET-VALUE"
  ]
}
```

In the output check the value is looked for in the response as the model wrote it, so it is found even when another
check masks it. A leak always ends in `403` with status `BLOCKED`, and the reply holds none of the answer:
`ValidatedResponse` is a content policy message (as is the user notice, which does not mention honey-tokens),
`Modifications` and `UngroundedClaims` are empty, and PII findings have no `OriginalValue`. The checks still say what
else they found.

A value that appears (exact, case-sensitive) raises `honey_token_referenced` (input) or `honey_token_leaked`
(output) with the token ID as `honey_token_id` and the value as `matched_value`. One event is raised for each named
token, however many of its values appear; entries without a `token_id` are reported one by one, with an empty ID.
An object without a `value`, or with any other field, is refused with `400 INVALID_REQUEST`.

**Send the `token_id`.** Tracker raises its alert and incident either way, but counts a trigger only against a token
ID registered in Tracker itself.

