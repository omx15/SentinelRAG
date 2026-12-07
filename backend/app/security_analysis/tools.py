"""Optional static-analysis tool invocation with bounded output and timeouts."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from typing import Callable

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from app.security_analysis.normalization import (
    FindingRecord, deduplicate_findings, normalize_bandit, normalize_pip_audit,
    normalize_semgrep,
)
from app.security_analysis.scope import ProjectSnapshot

TOOL_TIMEOUT_SECONDS = 45
MAX_TOOL_OUTPUT_BYTES = 5 * 1024 * 1024
MAX_DEPENDENCY_ENTRIES = 2_000


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    state: str
    stdout: bytes = b""
    return_code: int | None = None


@dataclass(frozen=True, slots=True)
class ScannerResult:
    scanner: str
    state: str
    message: str
    finding_count: int
    duration_ms: int


def _safe_environment(home: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "COMSPEC"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    env.update({
        "HOME": home,
        "USERPROFILE": home,
        "XDG_CONFIG_HOME": str(Path(home) / "config"),
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUTF8": "1",
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_INDEX_URL": "https://pypi.org/simple",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "SEMGREP_SEND_METRICS": "off",
    })
    return env


def _read_pipe(pipe, output: bytearray, overflow: list[bool]) -> None:
    try:
        while True:
            block = pipe.read(64 * 1024)
            if not block:
                break
            available = MAX_TOOL_OUTPUT_BYTES - len(output)
            if available > 0:
                output.extend(block[:available])
            if len(block) > available:
                overflow[0] = True
    finally:
        pipe.close()


def execute_tool(
    executable: str,
    arguments: list[str],
    *,
    cwd: str,
    home: str,
    timeout: int = TOOL_TIMEOUT_SECONDS,
) -> ExecutionResult:
    """Run one installed scanner; inputs are server-built argv, never a shell string."""
    command = [executable, *arguments]
    creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
    try:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            env=_safe_environment(home),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            creationflags=creationflags,
            start_new_session=os.name != "nt",
        )
    except (OSError, ValueError):
        return ExecutionResult("failed")

    stdout = bytearray()
    stderr = bytearray()
    overflow = [False]
    readers = [
        threading.Thread(target=_read_pipe, args=(process.stdout, stdout, overflow), daemon=True),
        threading.Thread(target=_read_pipe, args=(process.stderr, stderr, overflow), daemon=True),
    ]
    for reader in readers:
        reader.start()
    try:
        return_code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            if os.name == "nt":
                process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                os.killpg(process.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError, AttributeError):
            try:
                process.kill()
            except OSError:
                pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        for reader in readers:
            reader.join(timeout=2)
        return ExecutionResult("timed_out")
    for reader in readers:
        reader.join(timeout=3)
    if any(reader.is_alive() for reader in readers):
        process.kill()
        return ExecutionResult("failed")
    if overflow[0]:
        return ExecutionResult("output_limit", return_code=return_code)
    return ExecutionResult("completed", bytes(stdout), return_code)


def _parse_json(result: ExecutionResult):
    if result.state != "completed":
        return None
    try:
        return json.loads(result.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _status(scanner: str, state: str, message: str, count: int, started: float) -> ScannerResult:
    return ScannerResult(scanner, state, message, count, round((time.monotonic() - started) * 1000))


def _run_semgrep(executable: str | None, scan_id: str, snapshot: ProjectSnapshot, staged: str, home: str, runner: Callable) -> tuple[ScannerResult, list[FindingRecord]]:
    started = time.monotonic()
    if not executable:
        return _status("semgrep", "unavailable", "Semgrep is not installed.", 0, started), []
    root = str(Path(staged).resolve())
    args = [
        "scan", "--config", "auto", "--json", "--metrics", "off", "--timeout", "10",
        "--max-memory", "512", "--jobs", "1", "--disable-version-check", root,
    ]
    result = runner(executable, args, cwd=staged, home=home)
    if result.state != "completed":
        message = "Semgrep timed out." if result.state == "timed_out" else "Semgrep output exceeded limits." if result.state == "output_limit" else "Semgrep failed."
        return _status("semgrep", result.state, message, 0, started), []
    payload = _parse_json(result)
    if payload is None:
        return _status("semgrep", "failed", "Semgrep returned malformed output.", 0, started), []
    try:
        findings, malformed = normalize_semgrep(scan_id, payload, root, snapshot.source_line)
    except ValueError:
        return _status("semgrep", "failed", "Semgrep returned malformed output.", 0, started), []
    has_errors = isinstance(payload.get("errors"), list) and bool(payload["errors"])
    state = "partial" if malformed or has_errors else "completed"
    message = "Some Semgrep results were malformed or the scanner reported errors." if state == "partial" else "Semgrep completed."
    return _status("semgrep", state, message, len(findings), started), findings


def _run_bandit(executable: str | None, scan_id: str, snapshot: ProjectSnapshot, staged: str, home: str, runner: Callable) -> tuple[ScannerResult, list[FindingRecord]]:
    started = time.monotonic()
    if not executable:
        return _status("bandit", "unavailable", "Bandit is not installed.", 0, started), []
    python_root = str(Path(staged).resolve())
    args = ["-r", python_root, "-f", "json", "-q"]
    result = runner(executable, args, cwd=staged, home=home)
    if result.state != "completed":
        message = "Bandit timed out." if result.state == "timed_out" else "Bandit output exceeded limits." if result.state == "output_limit" else "Bandit failed."
        return _status("bandit", result.state, message, 0, started), []
    payload = _parse_json(result)
    if payload is None:
        return _status("bandit", "failed", "Bandit returned malformed output.", 0, started), []
    try:
        findings, malformed = normalize_bandit(scan_id, payload, python_root, snapshot.source_line)
    except ValueError:
        return _status("bandit", "failed", "Bandit returned malformed output.", 0, started), []
    has_errors = isinstance(payload.get("errors"), list) and bool(payload["errors"])
    state = "partial" if malformed or has_errors else "completed"
    message = "Some Bandit results were malformed or the scanner reported errors." if state == "partial" else "Bandit completed."
    return _status("bandit", state, message, len(findings), started), findings


def _requirements(snapshot: ProjectSnapshot):
    pins: dict[str, tuple[str, str, int]] = {}
    conflicts: set[str] = set()
    partial = False
    active: set[str] = set()
    visited: set[str] = set()
    entries = 0

    def parse_manifest(path: str) -> None:
        nonlocal partial, entries
        if path in active:
            partial = True
            return
        if path in visited:
            return
        data = snapshot.files.get(path)
        if data is None:
            partial = True
            return
        active.add(path)
        visited.add(path)
        for line_number, raw_line in enumerate(data.decode("utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            entries += 1
            if entries > MAX_DEPENDENCY_ENTRIES:
                partial = True
                break
            if line.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
                target = line.split(None, 1)[1].strip().strip("\"'")
                if not target or "://" in target or Path(target).is_absolute() or "\\" in target:
                    partial = True
                    continue
                from posixpath import normpath, dirname, join
                resolved = normpath(join(dirname(path), target))
                if resolved == ".." or resolved.startswith("../"):
                    partial = True
                    continue
                parse_manifest(resolved)
                continue
            if line.startswith("-") or "://" in line or " @ " in line or ";" in line:
                partial = True
                continue
            line = re.sub(r"\s+--hash=[^\s]+", "", line)
            try:
                requirement = Requirement(line)
            except InvalidRequirement:
                partial = True
                continue
            specifiers = list(requirement.specifier)
            if requirement.url or requirement.extras or requirement.marker or len(specifiers) != 1:
                partial = True
                continue
            specifier = specifiers[0]
            if specifier.operator != "==" or "*" in specifier.version:
                partial = True
                continue
            try:
                version = str(Version(specifier.version))
            except InvalidVersion:
                partial = True
                continue
            canonical = canonicalize_name(requirement.name)
            existing = pins.get(canonical)
            if existing and existing[0] != version:
                conflicts.add(canonical)
                partial = True
                continue
            pins[canonical] = (version, path, line_number)
        active.remove(path)

    for manifest in snapshot.requirement_files:
        parse_manifest(manifest)
    for conflict in conflicts:
        pins.pop(conflict, None)
    locations = {name: (path, line) for name, (_version, path, line) in pins.items()}
    return pins, locations, partial


def _run_pip_audit(executable: str | None, scan_id: str, snapshot: ProjectSnapshot, staged: str, home: str, runner: Callable) -> tuple[ScannerResult, list[FindingRecord]]:
    started = time.monotonic()
    if not executable:
        return _status("pip-audit", "unavailable", "pip-audit is not installed.", 0, started), []
    pins, locations, partial = _requirements(snapshot)
    if not pins:
        return _status("pip-audit", "partial", "No fully pinned supported requirements were available to audit.", 0, started), []
    with tempfile.TemporaryDirectory(prefix="sentinelrag-deps-") as audit_dir:
        manifest = Path(audit_dir) / "requirements-pinned.txt"
        manifest.write_text(
            "".join(f"{name}=={value[0]}\n" for name, value in sorted(pins.items())),
            encoding="utf-8",
        )
        args = [
            "--no-deps", "--requirement", str(manifest), "--format=json",
            "--progress-spinner=off", "--timeout", "15", "--index-url", "https://pypi.org/simple",
        ]
        result = runner(executable, args, cwd=staged, home=home)
    if result.state != "completed":
        message = "pip-audit timed out." if result.state == "timed_out" else "pip-audit output exceeded limits." if result.state == "output_limit" else "pip-audit failed."
        return _status("pip-audit", result.state, message, 0, started), []
    payload = _parse_json(result)
    if payload is None:
        return _status("pip-audit", "failed", "pip-audit returned malformed output.", 0, started), []
    try:
        findings, malformed = normalize_pip_audit(scan_id, payload, locations)
    except ValueError:
        return _status("pip-audit", "failed", "pip-audit returned malformed output.", 0, started), []
    state = "partial" if partial or malformed else "completed"
    message = "Some dependency declarations were unsupported or malformed." if state == "partial" else "pip-audit completed."
    return _status("pip-audit", state, message, len(findings), started), findings


def analyze_staged_project(
    scan_id: str, snapshot: ProjectSnapshot, staged: str, home: str,
    tool_paths: dict[str, str | None] | None = None,
    runner: Callable = execute_tool,
) -> tuple[dict[str, ScannerResult], list[FindingRecord]]:
    tools = tool_paths or {
        name: shutil.which(name) for name in ("semgrep", "bandit", "pip-audit")
    }
    results: dict[str, ScannerResult] = {}
    findings: list[FindingRecord] = []
    for name, function in (
        ("semgrep", _run_semgrep),
        ("bandit", _run_bandit),
        ("pip-audit", _run_pip_audit),
    ):
        try:
            result, found = function(tools.get(name), scan_id, snapshot, staged, home, runner)
        except Exception:
            result = ScannerResult(name, "failed", f"{name} failed unexpectedly.", 0, 0)
            found = []
        results[name] = result
        findings.extend(found)
    return results, deduplicate_findings(findings)
