# Bastion-Sentinel (Module A)

## Overview
**Bastion-Sentinel** is the bidirectional security gateway of the Bastion-RAG framework. It serves as both the entry point (Sentinel-IN) and the exit point (Sentinel-OUT) for all interactions with the AI system.

Sentinel protects the system from malicious inputs (Prompt Injection) and ensures the safety and privacy of AI outputs (PII re-emergence, Hallucination filtering).

## Key Features
### Sentinel-IN (Input Gateway)
- **Prompt Injection Detection:** Multi-layered detection using regex, keywords, and ML models to block unauthorized instructions.
- **Metadata Verification:** Validates the structure and content of request metadata (e.g., UUIDs, tenant identifiers).

### Sentinel-OUT (Output Gateway)
- **PII Re-emergence Check:** Prevents the AI from accidentally revealing original PII that was previously anonymized.
- **Hallucination Detection:** Compares LLM responses against retrieved context to identify ungrounded claims.
- **Content Filtering:** Blocks inappropriate content, hate speech, and sensitive advice.
- **Permission Boundary Enforcement:** Ensures the response level matches the user's access permissions (e.g., K-anonymity).

## Architecture
- **Validation Engine:** A shared core that executes detection rules in parallel.
- **ML Scorer:** a built-in heuristic scorer, or optionally a language model that judges injection attempts (Ollama or any OpenAI-compatible API). No ONNX model is loaded.
- **Unified API:** one service for input (`/v1/validate`, also `/v1/sentinel/validate/input`) and output (`/v1/validate/output`).
- **Streaming:** gRPC streams validate input and output, one complete message at a time. Token-by-token validation is not implemented.

## Getting Started
### Prerequisites
- Go 1.26+
- Redis (Optional, for caching)

### Installation
```bash
go build -o sentinel ./cmd/sentinel
```

### Running the Server
```bash
# Run from the module root: the engine loads PII patterns from the relative
# path external/pii-pattern-engine/regex, so the working directory matters.
./sentinel server
```
The server starts with a built-in default configuration (REST `:8080`, gRPC
`:9090`). To override it, pass a YAML file with `--config <path>`; see the
configurable keys below.

### Running it for yourself
By default every request must say who sent it (`tenant_id`, `user_id`, `context_id`, `timestamp`). If you are the
only user, for example in front of a local LLM, set `metadata_validation.enabled: false` in the config file and send
just a query. Injection detection stays on. Sentinel listens on every network interface, so also set
`SENTINEL_AUTH_TOKEN` or firewall its ports. See [configuration](docs/configuration.md#metadata_validation).

## Behavior to know about

- **Events.** Sentinel reports to Tracker only when `events.nats_url` is set. `injection_blocked` means an injection caused the block; any other blocked input is reported as `request_blocked`, with its reasons.
- **Honey-tokens.** A query that names a listed decoy value is blocked. A response that contains one is blocked and replaced, so the answer is not returned ([API](docs/api-reference.md#honey-token-references)).
- **Industry filters** (HIPAA, GDPR, PCI, ITAR) apply to every input path, not to retrieved documents. `redact` rewrites the match in `cleaned_query` ([actions](docs/api-reference.md#industry-filters)).
- **Switches.** `prompt_injection`, `output_validation` and `metrics` can each be turned off with `enabled: false`; Sentinel warns at start and reload.
- **Strict configuration.** An unknown key, a second YAML document, or an industry filter that could not work as written stops start and reload. Check a file with `sentinel config validate <file>`. A rule list in the file replaces the built-in list.
- **Output masking.** PII found in a response is masked even for access level `full`. A Vault `TOK:…` token in a response can be masked as if it were a secret.
- **Size limits.** A query may be 10,000 characters, each retrieved document 50,000.

### Configurable detection patterns
The regexes used by the output validators and industry compliance filters are
externalized to the YAML config — override them without touching code. The
pattern fields are optional; when omitted the built-in default is used. An invalid
regex under `output_validation` falls back to the default. Under `industry` it is
an error: Sentinel refuses to start or reload (see
[configuration](docs/configuration.md#industry)). Available keys:

```yaml
output_validation:
  hallucination:
    claim_patterns:
      numerical:  ""   # default: \b\d{1,3}(?:,\d{3})*(?:\.\d+)?(?:\s*(?:만|억|천|M|K|B))?\b
      date:       ""   # default: \b\d{4}[-./]\d{1,2}[-./]\d{1,2}\b|\b\d{1,2}[-./]\d{1,2}[-./]\d{4}\b
      percentage: ""   # default: \b\d+(?:\.\d+)?%\b
  permission_check:
    specific_amount_pattern: ""   # default amount-detection regex

# Industry compliance filters accept per-filter regex/keyword overrides.
# When patterns/keywords are empty the built-in HIPAA/GDPR/PCI/ITAR sets apply.
industry:
  filters:
    - builtin: hipaa
      action_on_match: redact
      patterns: []     # empty → DefaultHIPAAPatterns (itar takes keywords instead)
```

## Documentation
- [Design Document](DESIGN.md)
- [SRS Document](docs/10_module_sentinel_srs_v3.md)
- [Configuration](docs/configuration.md)
- [API Reference](docs/api-reference.md)

**Technical deep-dives (code-based):**
- [Prompt Injection Detection](docs/prompt-injection-detection.md)
- [Metadata Filtering](docs/metadata-filtering.md)

## Testing & Fixtures
Fixture files live in `tests/fixtures/` as JSONL. The `"timestamp":"NOW"` placeholder is substituted with the current UTC time at runtime.

---

## Technical Stack

| Component | Technology |
|-----------|------------|
| Language | Go 1.26+ |
| gRPC / Protobuf | `google.golang.org/grpc` v1.64, `google.golang.org/protobuf` v1.36 |
| Caching | Redis 7.0+ (optional) via `github.com/redis/go-redis/v9` |
| CLI framework | `github.com/spf13/cobra` |
| Config | YAML via `gopkg.in/yaml.v3` |
| Metrics | Prometheus via `github.com/prometheus/client_golang` v1.23 |
| Logging | Structured JSON via `log/slog` (stdlib) |
| ML scoring | `ml.Scorer` interface — heuristic scorer by default, optional LLM judge |

---

## Implementation Status

### Sentinel-IN (Input Validation)

| Feature | Status |
|---------|--------|
| Prompt injection detection (regex + keyword) | ✅ |
| Metadata validation (schema + business rules) | ✅ |
| REST API (validate, batch, health, config) | ✅ |
| gRPC API (Validate, ValidateBatch, Health) | ✅ |
| Redis caching with in-memory fallback | ✅ |
| CLI (validate, try, testrun, interactive, config, server) | ✅ |
| Hot config reload via `POST /v1/config/reload` (bearer-token protected; disabled without `server.auth_token`) | ✅ |
| Payload size limits (query 10k chars, document 50k, metadata 4KB) | ✅ |
| Kubernetes health probes (`/health/live`, `/health/ready`) | ✅ |
| Prometheus metrics with injection score histogram | ✅ |
| SIGHUP hot reload | ✅ |
| Structured logging — `log/slog` JSON + Elasticsearch shipping | ✅ |
| Security incident alerts (Slack / PagerDuty) | ✅ |
| Batch progress bar | ✅ |
| Engine benchmarks (`go test -bench=.`) | ✅ |
| Dockerfile (multi-stage Alpine) | ✅ |
| Kubernetes manifests + HPA | ✅ |
| Integration docker-compose + k6 load test | ✅ |
| Heuristic scorer and optional LLM judge | ✅ |
| ML inference (ONNX) | Not implemented |

### Sentinel-OUT (Output Validation)

| Feature | Status |
|---------|--------|
| PII re-emergence detection (6 pattern families, EN + KR) | ✅ |
| PII auto-sanitization with modification log | ✅ |
| Hallucination detection (lexical grounding, claim extraction) | ✅ |
| Content filter (API keys, cloud credentials, internal paths) | ✅ |
| Permission boundary check (access level hierarchy) | ✅ |
| Format validation (length, UTF-8, control chars) | ✅ |
| REST API (`POST /v1/validate/output`, `/v1/validate/output/batch`) | ✅ |
| CLI (`validate-output` with `--explain`, `--access-level`) | ✅ |
| gRPC output stream (one complete response per message) | ✅ |
| Token-by-token validation | Not implemented |
| Vault PII mapping cross-reference (`/v1/validate/output/mapped`) | ✅ |

---

## Performance

Targets: p50 < 0.5 ms, p95 < 1.0 ms, at least 40,000 requests per second, detection accuracy of at least 95%.

Measured on one Apple M6 laptop, engine only (`go test ./engine -run '^$' -bench .`): about 35 µs for a short query, 66 µs for a short injection attempt, and about 9 ms for a 9,000-character query, which is above the latency target. Throughput over HTTP and detection accuracy were not measured here.

---

## Other modules
* [Vault](../vault)
* [Navigator](../navigator)
* [Anchor](../anchor)
* [Tracker](../tracker)

---


## License
Apache License 2.0

---

References: [Prompt Injection Defense](https://codeforlife.dev/bastion-rag-1-sentinel-prompt-injection-defense/) ([KO](https://codeforlife.dev/bastion-rag-1-sentinel-%ed%94%84%eb%a1%ac%ed%94%84%ed%8a%b8-%ec%9d%b8%ec%a0%9d%ec%85%98-%eb%b0%a9%ec%96%b4/)) · [Metadata Filtering](https://codeforlife.dev/bastion-rag-1-sentinel-metadata-filtering/) ([KO](https://codeforlife.dev/bastion-rag-1-sentinel-%eb%a9%94%ed%83%80%eb%8d%b0%ec%9d%b4%ed%84%b0-%ed%95%84%ed%84%b0%eb%a7%81/)) · [Bastion-RAG](https://codeforlife.dev/bastion-project-security-rag/) · [codeforlife.dev](https://codeforlife.dev/)
