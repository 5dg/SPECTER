# SPECTER

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
![Mode](https://img.shields.io/badge/analysis-static--only-55D59E)
![License](https://img.shields.io/badge/license-MIT-9D73FF)

## What SPECTER is for

**SPECTER is a backend-only static artifact-triage and threat-intelligence API.** It accepts a caller-supplied byte stream, extracts file metadata and indicators, assigns a risk score with an itemized breakdown, maps detected capabilities to MITRE ATT&CK with the matching evidence, and returns a JSON report.

It is intended for authorized defensive research, training data, malware-triage workflows, attachment review, and detection-engineering demonstrations where a team needs a repeatable answer to: *what can we observe from this artifact without executing it?*

> **Strict boundary:** SPECTER never executes an uploaded sample, starts a sandbox, invokes a shell, loads the file as a library, creates network traffic, queries threat-intelligence providers, or retains uploaded bytes. Analysis runs SPECTER's own code over an in-memory byte buffer in a worker process. Results are kept only while the service runs. They include short matched strings and extracted indicators, never the uploaded file.

## Current capabilities

- SHA-256, size, entropy, and file-type classification from content, with a flag that says whether the file structure checked out
- URL and IPv4 extraction from single-byte and UTF-16 text (either byte order, any alignment), with confidence and context for each indicator
- Named capabilities such as encoded PowerShell commands, download-and-execute code, process injection APIs, autorun keys, and backup deletion, each with the matched text
- Deterministic risk score, severity, and a breakdown whose points always add up to the score
- ATT&CK mappings that list the rules and matched text behind them
- Newest-first analysis history and a priority report
- Streaming 5 MiB body limit for declared and chunked uploads; uploaded bytes are discarded after analysis
- At most 100 indicators per result, 2,048 characters each, with a flag when more were found
- History of up to 100 records, held in memory
- Analysis in two worker processes, so other requests are answered while a large sample is processed
- OpenAPI documentation, automated tests, locked dependencies, wheel packaging, Docker configuration, and CI

### Recognized file types

| Family | `file_type` values |
|---|---|
| `executable` | `windows_pe_candidate`, `dos_executable`, `elf`, `mach_o`, `java_class` |
| `document` | `pdf`, `office_open_xml`, `ole_compound`, `rtf` |
| `archive` | `zip`, `gzip`, `7z`, `rar`, `xz`, `zstd`, `bzip2`, `cab` |
| `image` | `png`, `jpeg`, `gif`, `webp`, `bmp`, `tiff`, `ico` |
| `shortcut` | `windows_shortcut` |
| `script`, `markup`, `text` | `script`, `html`, `xml`, `text` |
| `binary` | `unknown_binary` |

`windows_pe_candidate` covers binary content that starts with `MZ`. `file_details.structure_validated` is `true` only when a consistent PE header was found. PE, ELF, Mach-O, ZIP, PDF, BMP, and icon headers get structural checks; other types are recognized by signature alone. ZIP and Office files are identified from entry names (up to 4,096), and nothing is decompressed. Script detection from content is a guess unless there is a shebang line, and is marked as not validated.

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
In-memory static inspection in a worker process
  ├── SHA-256 / size / entropy
  ├── file-type classification
  ├── IOC extraction
  ├── capability rules and combinations
  ├── risk score with breakdown
  └── ATT&CK mapping
        │
        ▼
Analysis record without the uploaded bytes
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

A result contains:

| Field | Content |
|---|---|
| `id`, `analyzed_at`, `filename`, `sha256`, `size_bytes`, `entropy` | Record and file metadata |
| `file_type`, `file_details` | Type, family, description, and `structure_validated` |
| `iocs` | `type`, `value`, `confidence`, `context`, and `encoding` for each indicator |
| `iocs_truncated`, `ignored_version_strings` | Whether indicators were left out, and how many dotted version numbers were not listed |
| `suspicious_terms` | Any of `powershell.exe`, `pwsh.exe`, `powershell`, `pwsh`, `virtualalloc`, `createprocess`, `cmd.exe` |
| `capabilities` | Every matched rule with its description and matched text |
| `mitre_mappings` | `technique_id`, `technique_name`, `confidence`, `basis` (rule names), and `evidence` |
| `risk_score`, `score_breakdown`, `severity` | Score, its parts, and the resulting level |
| `safety` | Explicit non-execution, no-network, and no-retention markers |

A breakdown looks like this, for a score of 10:

```json
[
  {
    "id": "ip_host_url",
    "category": "network",
    "points": 10,
    "reason": "URL that uses a public IP address instead of a name",
    "evidence": ["http://185.220.101.5/x"]
  }
]
```

Errors: `400` for a malformed `Content-Length`, `413` above 5 MiB, `422` for an empty body, and `503` if a worker process stopped during the request. The next request starts new workers.

## Indicator handling

- A URL whose host is an IP address is one indicator. The address is not listed again unless it also appears on its own, and it scores once.
- Trailing punctuation, HTML entities, and binary bytes that follow certificate URLs are removed from URLs.
- A number such as `4.8.3.1` is left out and counted in `ignored_version_strings` when a version label comes before it. Without a label it is listed with `low` confidence.
- Private and reserved addresses, single-label host names, and a fixed list of schema and certificate hosts are listed with `low` confidence.
- `low` confidence indicators add no points. When there are more than 100 indicators, stronger ones are kept first, with up to 25 places held for IP addresses.

## Risk score model

The score is the sum of the entries in `score_breakdown`, limited to 100. When the limit applies, a negative `score_cap` entry accounts for the difference.

| Severity | Score |
|---|---|
| `low` | 0 to 29 |
| `medium` | 30 to 59 |
| `high` | 60 to 100 |

### Network and file entries

| Entry | Points |
|---|---|
| `public_urls` | 3 for each distinct public host, at most 9 |
| `ip_host_url` | 10 once, for a URL with a public IP host |
| `executable_url` | 6 once, for a URL ending in a program or script extension |
| `public_ips` | 5 for each public address, at most 10 |
| `high_entropy` | 10 above 7.2 bits per byte, from 1,024 bytes, not for archives, images, shortcuts, or documents |
| `office_macros` | 10 for an Office Open XML file with a VBA project |
| `type_mismatch` | 35 for program content under a document or image file name (T1036.008) |
| `double_extension` | 30 for names such as `invoice.pdf.exe` (T1036.007) |

Network entries can reach 35 points in total, so links and addresses alone never produce `high`.

### Capability rules

Each rule counts once, however often it matches. Executables use the second column, because imported API names are normal there. Rules worth 0 points appear in `capabilities` only.

| Rule | Meaning | Points | In executables | ATT&CK |
|---|---|---|---|---|
| `powershell_mention` | Names PowerShell | 0 | 0 | none |
| `powershell_program` | Carries the PowerShell executable name | 3 | 3 | T1059.001 |
| `powershell_invocation` | Runs PowerShell with arguments | 3 | 3 | T1059.001 |
| `cmd_mention` | Names the Windows command interpreter | 1 | 1 | none |
| `cmd_invocation` | Runs a command through cmd /c or /k | 3 | 3 | T1059.003 |
| `encoded_command` | PowerShell encoded-command flag | 30 | 15 | T1059.001, T1027.010 |
| `hidden_window` | PowerShell hidden-window flag | 12 | 12 | T1564.003 |
| `escaped_characters` | Words split with caret or backtick escapes | 10 | 10 | T1027.010 |
| `policy_bypass` | PowerShell execution-policy bypass | 5 | 5 | T1059.001 |
| `dynamic_execution` | Evaluates text as PowerShell code | 8 | 3 | T1059.001 |
| `powershell_download` | PowerShell or .NET download call | 8 | 2 | T1105 |
| `script_http_client` | Script HTTP object | 5 | 1 | none |
| `api_download` | Windows URL-to-file download API | 4 | 4 | T1105 |
| `tool_download` | Built-in Windows tool used as a downloader | 25 | 25 | T1105 |
| `bits_job` | Creates a BITS job | 0 | 0 | T1197 |
| `unix_download` | curl or wget with a URL | 4 | 1 | T1105 |
| `pipe_to_shell` | Pipes text into a shell | 12 | 12 | T1059.004 |
| `reverse_shell` | Connects a shell to a network socket | 60 | 60 | T1059.004 |
| `base64_decode` | Decodes Base64 data | 5 | 1 | T1140 |
| `decode_and_execute` | Decodes text and executes it in one expression | 25 | 25 | T1140 |
| `assembly_load` | Loads a .NET assembly from memory | 12 | 12 | T1620 |
| `script_shell` | Script shell automation object | 6 | 1 | none |
| `visual_basic_object` | Creates a COM object from Visual Basic | 3 | 0 | T1059.005 |
| `jscript_object` | Creates an ActiveX object from JavaScript | 3 | 0 | T1059.007 |
| `script_file_write` | Script writes a binary stream to disk | 5 | 1 | none |
| `script_run` | Runs a program from script | 4 | 0 | none |
| `mshta_remote` | mshta given a URL or inline script | 30 | 30 | T1218.005 |
| `regsvr32_remote` | regsvr32 given a remote scriptlet | 35 | 35 | T1218.010 |
| `rundll32_script` | rundll32 running inline script | 35 | 35 | T1218.011 |
| `wmi_process_create` | Starts a process through WMI | 12 | 12 | T1047 |
| `scheduled_task` | Creates a scheduled task | 8 | 4 | T1053.005 |
| `run_key` | Names a registry autorun key | 3 | 1 | none |
| `run_key_write` | Writes a registry autorun key | 15 | 15 | T1547.001 |
| `recovery_disabled` | Deletes backups or disables recovery | 40 | 30 | T1490 |
| `security_tool_disabled` | Disables or excludes from security tooling | 35 | 35 | T1685 |
| `amsi_tampering` | Refers to AMSI internals from script | 35 | 35 | T1685 |
| `event_logs_cleared` | Clears Windows event logs | 30 | 30 | T1685.005 |
| `credential_theft` | Credential-dumping command | 45 | 20 | T1003.001 |
| `lsass_name` | Names the LSASS process | 1 | 1 | none |
| `process_dump_api` | Process memory dump API | 1 | 1 | none |
| `web_shell` | Runs a request parameter as code or a command | 60 | 60 | T1505.003 |
| `auto_macro` | Office automatic macro name | 5 | 0 | none |
| `pdf_open_action` | PDF automatic action | 3 | 3 | none |
| `pdf_javascript` | PDF JavaScript | 5 | 5 | none |
| `pdf_launch` | PDF action that launches a program | 30 | 30 | none |
| `virtual_memory_api` | Allocates or reprotects memory | 2 | 1 | none |
| `process_create_api` | Process-creation API | 2 | 1 | none |
| `remote_memory_write` | Writes another process's memory | 5 | 2 | none |
| `remote_thread` | Starts or redirects code in another process | 6 | 3 | none |
| `process_unmap` | Unmaps process memory | 4 | 1 | none |
| `keyboard_capture_api` | Reads keyboard state | 3 | 0 | none |
| `window_hook_api` | Installs a window hook | 2 | 0 | none |
| `embedded_pe` | Windows executable carried inside another file type | 15 | 15 | none |

### Combinations

Combinations add points on top of the rules they contain. In plain text and markup the parts must be within 1,500 bytes of each other, so that documentation mentioning several terms does not add up.

| Combination | Meaning | Points | ATT&CK |
|---|---|---|---|
| `download_and_execute` | Downloads content and evaluates it as code | 30 | T1105 |
| `decode_and_load` | Decodes embedded data and loads it as an assembly | 25 | T1620 |
| `hidden_or_encoded_powershell` | PowerShell with an encoded command or hidden window | 30 | none |
| `powershell_with_url` | PowerShell invocation together with a public URL | 20 | none |
| `powershell_with_memory_api` | PowerShell invocation together with memory-allocation or remote-memory APIs | 20 | none |
| `powershell_url_and_memory_api` | PowerShell, a public URL and memory APIs all present | 15 | none |
| `script_dropper` | Script downloads or writes a file and runs a program | 30 | none |
| `api_download_and_run` | Downloads a URL to a file and starts a process | 25 | none |
| `process_injection` | Writes to another process and starts code there | 25 | T1055 |
| `process_hollowing` | Creates a process, unmaps its image, rewrites it and redirects its thread | 20 | T1055.012 |
| `macro_runs_program` | Automatic macro that starts a program or script object | 30 | T1059.005 |
| `pdf_automatic_script` | PDF that runs JavaScript when opened | 25 | T1059.007 |
| `keyboard_hook` | Keyboard capture API together with a window hook | 10 | T1056.001 |
| `lsass_dump` | Memory-dump API together with the LSASS process name | 25 | T1003.001 |
| `document_runs_interpreter` | Document, image or shortcut that carries an interpreter command | 25 | none |

Technique IDs follow ATT&CK v20. A mapping has `medium` confidence when a combination or a rule worth at least 12 points supports it, and `low` otherwise.

### Measured behavior and limits

This is a triage heuristic with false positives and false negatives, not a malware verdict.

The rules were checked against files of up to 5 MiB from one Windows 10 computer: a random sample of `System32` plus its top-level programs, and documentation, scripts, images, and archives from Python, Node.js, and Git installations. The files were assumed to be clean. Weights were adjusted on one half (1,536 files: 1,528 low, 8 medium, 0 high). The other half was scored once afterwards: 1,539 files, 1,535 low, 4 medium, 0 high. Files from the same products are in both halves, and there were only 3 PDFs and no Office documents, so these figures say little about other software. No detection rate on real malware has been measured.

Known gaps:

- Compressed, encrypted, or encoded content is not unpacked. Macros inside Office files, compressed PDF streams, and packed programs hide their strings.
- Commands assembled from joined string pieces or lightly escaped words are missed.
- A program that contains only a server address, or only keyboard-capture APIs and an upload address, stays `low`.
- System libraries that provide process and memory APIs can reach `medium`. `kernel32.dll` from Windows 10 scores 56.
- Installation guides that pipe a download into PowerShell evaluation can reach `medium`, and security documentation that quotes working attack commands can reach `high`.
- Each rule records at most 256 matches per text encoding, so padding with decoys can hide a nearby combination in prose.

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
│   ├── analysis.py       # builds the result for one sample
│   ├── filetypes.py      # file-type classification
│   ├── indicators.py     # URL and IPv4 extraction
│   ├── main.py           # FastAPI contracts, limits, history, and reports
│   ├── rules.py          # capability rules, combinations, weights, and ATT&CK names
│   ├── scanning.py       # text encodings and bounded pattern search
│   ├── scoring.py        # rule matching, score breakdown, and ATT&CK mapping
│   ├── workers.py        # analysis worker processes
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
