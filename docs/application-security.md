# Local application-security analysis

SentinelRAG provides an authenticated orchestration API for static analysis of explicitly selected local projects. It does not perform active exploitation, arbitrary command execution, or remote scanning. The feature is disabled until at least one allowed source root is configured.

## Windows setup

From the project root, configure one or more existing absolute directories in the environment of the API process. Windows uses semicolons to separate roots:

```powershell
$env:SENTINELRAG_ANALYSIS_ROOTS = 'C:\Source\Approved;D:\Workspaces'
```

An empty value is the safe default. Each requested project must be an absolute directory contained by a configured root. A root should be a dedicated directory with only projects you authorize the API operators to scan; an authorized analyst may request any project below a configured root. Do not configure a drive root or a broad profile directory for convenience.

Install the optional scanners into the same Python environment that runs FastAPI:

```powershell
cd C:\Users\Omkar\SentinelRAG\backend
python -m pip install -r requirements-security.txt
```

Semgrep, Bandit, and pip-audit are independent optional CLI tools. No scanner is downloaded or installed automatically at API startup. If an executable is missing, the scan reports it as `unavailable`; if all three are unavailable, the scan status is `failed`. Other tool errors and timeouts produce a `partial` scan. A source scan can still finish without useful findings if no supported scanner is available, so callers must inspect each `scanner_status` entry.

The scanner dependency file is separate from runtime requirements to avoid imposing Semgrep or audit dependencies on normal API deployments. Semgrep Community Edition supports Windows installation; see the [Semgrep Community Edition documentation](https://semgrep.dev/products/community-edition/). Bandit accepts recursive paths and JSON output; see its [CLI](https://bandit.readthedocs.io/en/latest/man/bandit.html) and [JSON output format](https://bandit.readthedocs.io/en/latest/formatters/json.html). pip-audit is used for Python dependency advisories; see [pip-audit's documentation and security model](https://github.com/pypa/pip-audit/blob/main/README.md).

## API and authorization

All routes use the existing bearer JWT verification.

| Method | Path | Role | Behavior |
| --- | --- | --- | --- |
| POST | `/api/v1/security/scans` | `admin`, `analyst` | Synchronously scan a configured local project directory |
| GET | `/api/v1/security/scans` | `admin`, `analyst`, `viewer` | List scan metadata for the caller's tenant |
| GET | `/api/v1/security/scans/{scan_id}` | `admin`, `analyst`, `viewer` | Return tenant-owned scan plus one bounded findings page |

Create request:

```json
{"project_path":"C:\\Source\\Approved\\my-project"}
```

`project_path` is the only accepted request field. The project name, relative paths, limits, and scanner commands are not caller-controlled. Scan IDs belonging to another tenant return the same `404` as an unknown ID. SQL queries filter both scan and finding rows by tenant ID before results are returned. There is no per-user filter within a tenant: all authorized roles in a tenant can read that tenant's scans.

List accepts `limit` from 1 to 100 and `offset` up to 1,000,000. Detail accepts `finding_limit` from 1 to 100 and `finding_offset` up to 10,000. Results are ordered by risk score, file, line, scanner, and rule for predictable review.

## Input boundaries and subprocess behavior

The scanner first resolves the requested path and checks it is below a configured root. It rejects lexical `..`, missing paths, non-directories, UNC network paths on Windows, escaping symlinks/reparse points, and invalid configured roots. It will not follow internal symlinks. Version-control, virtual environment, package, build, and cache directories are excluded. Only allowlisted source/configuration suffixes and `requirements*.txt` manifests are copied. Unsupported files in a mixed project are ignored; a project with no supported source files is rejected.

Current limits are 2,000 regular files, 5,000 tree entries, 1 MiB per supported file, 25 MiB total copied source, 45 seconds per scanner, and 5 MiB combined captured stdout/stderr per process. Only one scan may run at a time per API process; additional requests receive `429`. These values bound a synchronous request and can be tightened in `backend/app/security_analysis/`. The service snapshots supported files to a temporary directory and gives the scanners that copy, never the original project path. It does not invoke project code, package installers, build systems, or project scripts.

Scanner subprocesses are invoked with an argument list, `shell=False`, no stdin, a scrubbed environment, isolated home/config directories, process-group timeout handling, and bounded output readers. Scanner stderr is not included in API responses or logs. Scan completion is logged as a structured JSON event containing request/tenant/scan IDs, scanner states, and counts, not absolute source paths, evidence, or source contents. Finding evidence is limited to the reported line and passed through existing PII redaction and common credential-pattern redaction before persistence.

### Python dependency audit scope

Dependency scanning recognizes only exact-pinned `name==version` declarations from local `requirements*.txt` manifests and safe relative `-r` / `-c` includes captured in the snapshot. Direct URLs, options, markers, extras, unpinned ranges, conflicts, and unsupported input are skipped and cause a partial scanner status. A sanitized manifest is generated for pip-audit and run with `--no-deps`; the application does not install dependencies or resolve the project's environment. pip-audit contacts configured public PyPI/advisory services with package names and versions. It does not upload source code. The pip-audit documentation warns that requirements handling can invoke dependency resolution under some modes; SentinelRAG restricts input to exact pins and uses `--no-deps` to avoid that behavior. Advisory output may not contain severity, so such findings use `unknown` severity.

### Semgrep network behavior

Semgrep runs `scan --config auto` with metrics and version checks disabled, one worker, and a 512 MiB scanner memory setting. `auto` rules may be fetched from Semgrep's registry, so network access may be needed. No source is intentionally uploaded by this orchestration. Review Semgrep's current product and data-handling documentation for your deployment policy before enabling it in a sensitive environment.

## Findings, storage, and limitations

Semgrep, Bandit, and pip-audit outputs are normalized into a shared finding schema with deterministic IDs per scan, relative file paths, severity, CWE when present, line, redacted evidence, remediation, confidence, references, and a deterministic severity/confidence priority score. Exact duplicates from the same scanner/rule/location/title are removed. Cross-scanner findings are retained independently. Risk score is a sorting heuristic, not a calibrated likelihood or impact assessment. Scanner parsers reject malformed top-level output and mark malformed entries as partial rather than trusting arbitrary paths or metadata.

Scan metadata and findings use the existing SQLAlchemy database. SQLite tables are created at application startup alongside existing tables; there is no migration framework yet. Source snapshots are temporary and removed after execution; source files themselves are not persisted. Findings may include redacted excerpts and should still be treated as sensitive. The redactor is heuristic and cannot guarantee all secrets or personal data are removed.

The automated suite validates path restrictions, traversal, symlink behavior where the OS permits creating links, workload limits, malformed reports, subprocess argv/shell/timeout/output bounds, parsing, redaction, persistence, role dependencies, and tenant isolation. External scanner binaries and network advisory lookups are not part of ordinary unit tests. A scanner reporting success is not proof that a project is free of vulnerabilities, and a partial or failed scan must not be treated as a clean result.
