# SPECTER

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
![Mode](https://img.shields.io/badge/analysis-static--only-55D59E)
![License](https://img.shields.io/badge/license-MIT-9D73FF)

## What SPECTER is for

**SPECTER is a backend-only static artifact-triage and threat-intelligence API.** It accepts a caller-supplied byte stream, extracts deterministic file metadata and indicators, assigns an explainable risk score, maps selected static characteristics to MITRE ATT&CK, and returns an analyst-ready report.

It is intended for authorized defensive research, training data, malware-triage workflows, attachment review, and detection-engineering demonstrations where a team needs a repeatable answer to: *what can we observe from this artifact without executing it?*

> **Strict boundary:** SPECTER never executes an uploaded sample, starts a sandbox, invokes a shell, loads the file as a library, creates network traffic, queries threat-intelligence providers, or retains uploaded bytes. Analysis is performed on an in-memory byte buffer and only metadata/results are kept for the running process.

## Current capabilities

- SHA-256 generation, size measurement, entropy calculation, and lightweight magic-byte classification
- Static string-based extraction of URLs and IPv4 indicators
- Explainable capability flags for selected terms such as `powershell.exe`, `VirtualAlloc`, `CreateProcess`, and `cmd.exe`
- Deterministic risk scoring and severity classification
- Static MITRE mapping for PowerShell indicators (`T1059.001`)
- Newest-first analysis history and a priority report
- Strict streaming 5 MiB raw-body limit; uploaded bytes are discarded immediately after analysis
- IOC output capped at 100 unique values with a 2,048-character maximum per value
- In-memory analysis history capped at 100 metadata-only records
- OpenAPI documentation, automated tests, locked dependencies, wheel packaging, Docker configuration, and CI

## What SPECTER does not do

SPECTER is not a malware execution service, dynamic sandbox, endpoint agent, scanner, live intelligence connector, YARA execution engine, or automatic detection/remediation system. Its findings are triage evidence and must not be treated as proof of malicious execution or compromise.

## Static analysis flow

```text
Caller-supplied bytes
        │
        ▼
Request-size and empty-body checks
        │
        ▼
In-memory static inspection
  ├── SHA-256 / size / entropy
  ├── magic-byte classification
  ├── IOC extraction
  ├── capability-term inspection
  ├── deterministic risk score
  └── ATT&CK mapping
        │
        ▼
Metadata-only analysis record
        │
        ▼
History and priority-report API
```

## API

The service exposes OpenAPI documentation at `/docs`.

> **Deployment note:** the portfolio MVP does not implement authentication. Run it only in a controlled environment until authenticated upload and history access are added.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Declares static-only, non-executing service mode. |
| `POST` | `/api/analyze` | Analyzes one raw byte stream; the sample is not retained. |
| `GET` | `/api/analyses` | Returns analysis history and static-triage metrics. |
| `GET` | `/api/reports/latest` | Returns the highest-risk analysis and defensive recommendations. |

### Analyze a file stream

Set `SPECTER_URL` to your deployment base URL. The endpoint accepts raw bytes and an optional `x-specter-filename` header.

```bash
curl -X POST "$SPECTER_URL/api/analyze" \
  -H 'content-type: application/octet-stream' \
  -H 'x-specter-filename: attachment.bin' \
  --data-binary @attachment.bin
```

A result contains metadata, extracted IOCs, suspicious static terms, ATT&CK mappings, an explainable score, and explicit non-execution safety fields.

## Risk score model

The MVP scoring model is deterministic by design:

- each extracted URL/IP contributes to the score;
- each selected suspicious static term contributes to the score; and
- high entropy contributes a bounded score increment.

Scores map to `low`, `medium`, or `high`. This is a triage heuristic for reproducible demonstrations, not a malware verdict or a substitute for analyst judgment.

## Run and verify

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --group dev
uv run uvicorn specter_api.main:app
```

```bash
uv run pytest -q
uv run python -m compileall -q specter_api
uv build
```

## Production evolution

A production-grade artifact-analysis service would need authenticated upload authorization, durable metadata storage, audit records, object-storage quarantine policies, rate limits, asynchronous job workers, content-type policy, more robust format parsers, signed rule packages, isolated dynamic-analysis infrastructure, and carefully approved read-only intelligence adapters.

Those additions must preserve SPECTER's primary rule: **static analysis must never accidentally become sample execution.**

## Roadmap

SPECTER is currently a working static-analysis MVP. Future development is divided into deliberate phases so additional capability does not weaken the non-execution boundary.

### Phase 1 — Static triage foundation (complete)

- [x] Raw byte-stream submission with a strict 5 MiB limit
- [x] SHA-256, size, entropy, and lightweight file-type classification
- [x] Static URL and IPv4 indicator extraction
- [x] Explainable capability-term findings
- [x] Deterministic risk scoring and severity
- [x] PowerShell ATT&CK mapping
- [x] Metadata-only history and priority reporting
- [x] Explicit sample-execution, network-activity, and retention safety markers
- [x] Tests, lockfile, wheel build, Docker configuration, and CI

### Phase 2 — Durable analyst case records

- [ ] Repository abstraction with SQLite development storage and PostgreSQL production support
- [ ] Database migrations and immutable analysis-event history
- [ ] Case status, analyst disposition, notes, tags, and evidence provenance
- [ ] Duplicate identification through hash-based lookup
- [ ] Retention policies and metadata export without retaining uploaded sample bytes by default
- [ ] Authentication, roles, service identities, and upload authorization

### Phase 3 — Deeper format-aware static analysis

- [ ] PE header, section, import-table, timestamp, and signature inspection
- [ ] ELF and Mach-O metadata parsers
- [ ] Office document, PDF, archive, and script-format inspection
- [ ] Bounded printable-string extraction with encoding awareness
- [ ] Per-format limits to prevent parser bombs and decompression abuse
- [ ] Parser isolation, fuzz tests, and a stable plugin contract

### Phase 4 — Detection engineering

- [ ] Approved YARA rule-pack evaluation without sample execution
- [ ] Rule provenance, signing, versioning, test fixtures, and false-positive regression tests
- [ ] Expanded ATT&CK mapping with confidence and evidence references
- [ ] Sigma-style detection recommendations generated from extracted evidence
- [ ] STIX/TAXII-compatible metadata export
- [ ] IOC confidence, normalization, deduplication, and analyst disposition

### Phase 5 — Safe enrichment and orchestration

- [ ] Approved, read-only threat-intelligence adapters with explicit egress allowlists
- [ ] Provider caching, timeouts, circuit breakers, redaction, and audit metadata
- [ ] Asynchronous analysis jobs with bounded workers and queue backpressure
- [ ] Structured logging, metrics, readiness probes, and operational alerts
- [ ] Rate limiting, request quotas, content policies, and cost controls

### Phase 6 — Isolated dynamic-analysis integration

- [ ] A connector contract for separately operated, strongly isolated sandboxes
- [ ] Environment allowlists, signed job requests, per-run authorization, and immutable audit logs
- [ ] Network simulation controls and explicit prohibition of uncontrolled internet access
- [ ] Normalized behavioral events, process trees, filesystem changes, and ATT&CK evidence
- [ ] Manual analyst approval before any sample is transferred to an execution environment

Dynamic execution will never run inside the SPECTER API process. It belongs in a separately reviewed isolation service with its own policy, authorization, containment, and monitoring controls.

## Project structure

```text
specter/
├── specter_api/
│   ├── analysis.py       # static byte-level metadata, IOC, score, and ATT&CK logic
│   ├── main.py           # FastAPI contracts, limits, history, and reports
│   └── __init__.py
├── tests/                # focused API and analysis behavior tests
├── .github/workflows/    # CI test, package, and container gates
├── Dockerfile
├── pyproject.toml
└── uv.lock
```

## Responsible use

Use SPECTER only for artifacts and environments you are authorized to analyze. The maintainer does not authorize misuse; every operator is responsible for permission, policy compliance, and handling sensitive intelligence appropriately.

SPECTER is released under the [MIT License](LICENSE).
