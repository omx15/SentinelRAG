import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.security.auth import Principal
from app.security_analysis.normalization import (
    deduplicate_findings, normalize_bandit, normalize_pip_audit, normalize_semgrep,
    redact_sensitive_text,
)
from app.security_analysis.scope import (
    MAX_FILE_BYTES, ProjectSnapshot, ScanRejected, resolve_project_path, snapshot_project,
)
from app.security_analysis.tools import (
    ExecutionResult, ScannerResult, _requirements, _run_bandit, _run_semgrep,
    analyze_staged_project, execute_tool,
)


class ProjectScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "workspace"
        self.project = self.root / "project"
        self.project.mkdir(parents=True)
        (self.project / "main.py").write_text("print('synthetic')\n", encoding="utf-8")
        self.addCleanup(self.temp.cleanup)

    def test_only_absolute_paths_inside_configured_roots_are_accepted(self) -> None:
        resolved = resolve_project_path(str(self.project), (str(self.root),))
        self.assertEqual(resolved, self.project.resolve())
        with self.assertRaises(ScanRejected) as traversal:
            resolve_project_path(str(self.root / ".." / "outside"), (str(self.root),))
        self.assertEqual(traversal.exception.status_code, 422)
        if os.name == "nt":
            with self.assertRaises(ScanRejected) as network_path:
                resolve_project_path(r"\\server\share\project", (str(self.root),))
            self.assertEqual(network_path.exception.status_code, 422)
        with self.assertRaises(ScanRejected) as relative:
            resolve_project_path("project", (str(self.root),))
        self.assertEqual(relative.exception.status_code, 422)
        with self.assertRaises(ScanRejected) as unconfigured:
            resolve_project_path(str(self.project), ())
        self.assertEqual(unconfigured.exception.status_code, 503)

    def test_outside_project_and_file_targets_are_rejected(self) -> None:
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        with self.assertRaises(ScanRejected) as denied:
            resolve_project_path(str(outside), (str(self.root),))
        self.assertEqual(denied.exception.status_code, 403)
        with self.assertRaises(ScanRejected) as not_directory:
            resolve_project_path(str(self.project / "main.py"), (str(self.root),))
        self.assertEqual(not_directory.exception.status_code, 422)

    def test_escaping_symlink_is_rejected(self) -> None:
        outside_file = Path(self.temp.name) / "outside.py"
        outside_file.write_text("synthetic external source", encoding="utf-8")
        link = self.project / "escape.py"
        try:
            os.symlink(outside_file, link)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symlink creation is unavailable in this Windows environment: {error}")
        with self.assertRaises(ScanRejected) as denied:
            snapshot_project(self.project)
        self.assertIn("outside its root", denied.exception.detail)

    def test_link_escape_check_is_exercised_without_windows_symlink_privilege(self) -> None:
        external = Path(self.temp.name) / "external.py"
        external.write_text("synthetic", encoding="utf-8")
        link_path = self.project / "simulated-link.py"
        link_path.write_text("placeholder", encoding="utf-8")
        original_resolve = Path.resolve

        def resolve_path(path, strict=False):
            if path == link_path:
                return external
            return original_resolve(path, strict=strict)

        with patch("app.security_analysis.scope._is_link_or_reparse", side_effect=lambda entry: entry.path == str(link_path)), \
             patch.object(Path, "resolve", resolve_path):
            with self.assertRaises(ScanRejected) as denied:
                snapshot_project(self.project)
        self.assertIn("outside its root", denied.exception.detail)

    def test_internal_symlink_is_not_followed(self) -> None:
        target = self.project / "main.py"
        link = self.project / "alias.py"
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symlink creation is unavailable in this Windows environment: {error}")
        snapshot = snapshot_project(self.project)
        self.assertEqual(list(snapshot.files), ["main.py"])

    def test_unsupported_only_projects_and_oversized_files_are_rejected(self) -> None:
        unsupported = self.root / "unsupported"
        unsupported.mkdir()
        (unsupported / "notes.txt").write_text("not source", encoding="utf-8")
        with self.assertRaises(ScanRejected) as error:
            snapshot_project(unsupported)
        self.assertEqual(error.exception.status_code, 422)

        large = self.project / "large.py"
        large.write_bytes(b"x" * (MAX_FILE_BYTES + 1))
        with self.assertRaises(ScanRejected) as oversized:
            snapshot_project(self.project)
        self.assertEqual(oversized.exception.status_code, 413)

    def test_excessive_scan_workload_is_rejected(self) -> None:
        (self.project / "second.py").write_text("x", encoding="utf-8")
        with patch("app.security_analysis.scope.MAX_FILES", 1):
            with self.assertRaises(ScanRejected) as error:
                snapshot_project(self.project)
        self.assertEqual(error.exception.status_code, 413)

    def test_snapshot_excludes_unrecognized_files_and_never_executes_source(self) -> None:
        marker = self.project / "executed.marker"
        source = self.project / "danger.py"
        source.write_text(
            f"from pathlib import Path\nPath({str(marker)!r}).write_text('bad')\n", encoding="utf-8"
        )
        (self.project / "image.png").write_bytes(b"ignored binary")
        snapshot = snapshot_project(self.project)
        self.assertIn("danger.py", snapshot.files)
        self.assertNotIn("image.png", snapshot.files)
        with tempfile.TemporaryDirectory() as stage_parent:
            staged = snapshot.stage(stage_parent)
            self.assertTrue((staged / "danger.py").exists())
        self.assertFalse(marker.exists())


class ToolExecutionTests(unittest.TestCase):
    def test_execute_tool_uses_fixed_argv_and_never_enables_shell(self) -> None:
        captured = {}

        class FakeProcess:
            stdout = io.BytesIO(b"{}")
            stderr = io.BytesIO(b"")
            pid = 12345
            def wait(self, timeout=None):
                return 0

        def fake_popen(command, **kwargs):
            captured["command"] = command
            captured.update(kwargs)
            return FakeProcess()

        with tempfile.TemporaryDirectory() as directory, patch(
            "app.security_analysis.tools.subprocess.Popen", side_effect=fake_popen
        ):
            result = execute_tool("bandit.exe", ["-f", "json"], cwd=directory, home=directory)
        self.assertEqual(result.stdout, b"{}")
        self.assertEqual(captured["command"], ["bandit.exe", "-f", "json"])
        self.assertIs(captured["shell"], False)
        self.assertNotIn("synthetic source", captured["command"])

    def test_timeout_and_output_limit_are_reported(self) -> None:
        class TimeoutProcess:
            stdout = io.BytesIO(b"")
            stderr = io.BytesIO(b"")
            pid = 12346
            killed = False
            def wait(self, timeout=None):
                if not self.killed:
                    raise __import__("subprocess").TimeoutExpired("tool", timeout)
                return -9
            def send_signal(self, _signal):
                self.killed = True
            def kill(self):
                self.killed = True

        with tempfile.TemporaryDirectory() as directory, patch(
            "app.security_analysis.tools.subprocess.Popen", return_value=TimeoutProcess()
        ):
            result = execute_tool("scanner", [], cwd=directory, home=directory, timeout=1)
        self.assertEqual(result.state, "timed_out")

        class OutputProcess:
            stdout = io.BytesIO(b"123456")
            stderr = io.BytesIO(b"")
            def wait(self, timeout=None):
                return 0

        with tempfile.TemporaryDirectory() as directory, \
             patch("app.security_analysis.tools.MAX_TOOL_OUTPUT_BYTES", 4), \
             patch("app.security_analysis.tools.subprocess.Popen", return_value=OutputProcess()):
            result = execute_tool("scanner", [], cwd=directory, home=directory)
        self.assertEqual(result.state, "output_limit")

    def test_malformed_and_unavailable_scanner_outputs_are_explicit(self) -> None:
        snapshot = ProjectSnapshot("p", Path("."), {"main.py": b"danger()\n"}, 9, 1)
        malformed_runner = lambda *_args, **_kwargs: ExecutionResult("completed", b"not-json", 0)
        semgrep, findings = _run_semgrep("semgrep", "00000000-0000-0000-0000-000000000001", snapshot, ".", ".", malformed_runner)
        self.assertEqual(semgrep.state, "failed")
        self.assertEqual(findings, [])
        unavailable = analyze_staged_project(
            "00000000-0000-0000-0000-000000000001", snapshot, ".", ".",
            tool_paths={"semgrep": None, "bandit": None, "pip-audit": None},
        )
        self.assertEqual({item.state for item in unavailable[0].values()}, {"unavailable"})

    def test_pinned_requirement_parser_skips_unpinned_and_remote_inputs(self) -> None:
        snapshot = ProjectSnapshot(
            "p", Path("."),
            {
                "main.py": b"pass\n",
                "requirements.txt": (
                    b"safe-lib==1.2.3\nrange-lib>=2.0\n"
                    b"remote-lib @ https://example.invalid/pkg.whl\n"
                    b"-e .\n"
                ),
            },
            100,
            2,
        )
        pins, locations, partial = _requirements(snapshot)
        self.assertEqual({name: value[0] for name, value in pins.items()}, {"safe-lib": "1.2.3"})
        self.assertEqual(locations["safe-lib"], ("requirements.txt", 1))
        self.assertTrue(partial)


class NormalizationTests(unittest.TestCase):
    def test_semgrep_and_bandit_results_share_normalized_shape_and_redact_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / "main.py"
            source.write_text('api_key = "ghp_abcdefghijklmnopqrstuvwxyz123456"\n', encoding="utf-8")
            evidence = lambda _path, _line: source.read_text(encoding="utf-8").strip()
            semgrep_payload = {
                "results": [{
                    "check_id": "python.lang.security.audit.hardcoded-token",
                    "path": str(source),
                    "start": {"line": 1},
                    "extra": {
                        "message": "Do not expose sk-abcdefghijklmnopqrstuvwxyz1234",
                        "severity": "ERROR",
                        "metadata": {
                            "shortDescription": "Hardcoded token",
                            "cwe": ["CWE-798"],
                            "confidence": "HIGH",
                            "references": ["https://example.test/rule"],
                        },
                    },
                }],
                "errors": [],
            }
            bandit_payload = {
                "results": [{
                    "test_id": "B106", "filename": str(source), "line_number": 1,
                    "issue_severity": "MEDIUM", "issue_confidence": "HIGH",
                    "issue_text": "Hardcoded password", "issue_cwe": {"id": 259},
                    "more_info": "https://bandit.readthedocs.io/",
                }],
                "errors": [],
            }
            semgrep, malformed = normalize_semgrep(
                "00000000-0000-0000-0000-000000000001", semgrep_payload, str(root), evidence
            )
            bandit, bad_bandit = normalize_bandit(
                "00000000-0000-0000-0000-000000000001", bandit_payload, str(root), evidence
            )
        self.assertEqual((malformed, bad_bandit), (0, 0))
        self.assertEqual(semgrep[0].severity, "high")
        self.assertEqual(semgrep[0].cwe, "CWE-798")
        self.assertEqual(bandit[0].cwe, "CWE-259")
        self.assertEqual(semgrep[0].file_path, "main.py")
        self.assertNotIn("ghp_", semgrep[0].evidence)
        self.assertNotIn("sk-", semgrep[0].description)
        self.assertGreater(semgrep[0].priority_score, bandit[0].priority_score)

    def test_pip_audit_schema_unknown_severity_and_dedup_priority_are_deterministic(self) -> None:
        payload = [{
            "name": "unsafe_pkg", "version": "1.0",
            "vulns": [{
                "id": "PYSEC-2099-1", "aliases": ["CVE-2099-1234"],
                "description": "CWE-79 reflected output issue", "fix_versions": ["1.1"],
            }],
        }]
        records, malformed = normalize_pip_audit(
            "00000000-0000-0000-0000-000000000001", payload,
            {"unsafe-pkg": ("requirements.txt", 3)},
        )
        self.assertEqual(malformed, 0)
        self.assertEqual(records[0].severity, "unknown")
        self.assertEqual(records[0].cwe, "CWE-79")
        self.assertEqual(records[0].file_path, "requirements.txt")
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2099-1234", records[0].references)
        self.assertEqual(deduplicate_findings(records + records), records)

    def test_sensitive_evidence_redaction_covers_assignment_and_common_tokens(self) -> None:
        cleaned = redact_sensitive_text(
            'password="synthetic-secret-value" email alice@example.test '
            'token=ghp_abcdefghijklmnopqrstuvwxyz123456 "api_key": "synthetic value with spaces"'
        )
        self.assertNotIn("synthetic-secret-value", cleaned)
        self.assertNotIn("alice@example.test", cleaned)
        self.assertNotIn("ghp_", cleaned)
        self.assertNotIn("synthetic value with spaces", cleaned)


class ScanPersistenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
        import app.models.security_scan
        import app.models.document
        Base.metadata.create_all(self.engine)
        self.session = sessionmaker(bind=self.engine, expire_on_commit=False)()
        self.addCleanup(self.engine.dispose)
        self.addCleanup(self.session.close)

    def test_scan_persists_redacted_findings_and_is_tenant_isolated(self) -> None:
        from app.api.security_scans import get_security_scan, get_security_scans
        from app.repositories.security_scans import get_tenant_scan
        from app.services.security_scans import analyze_local_project

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "demo"
            project.mkdir()
            marker = project / "ran.marker"
            (project / "main.py").write_text(
                f"open('marker').write('unsafe')  # api_key='synthetic-secret-value'\n", encoding="utf-8"
            )
            record, _ = normalize_bandit(
                "00000000-0000-0000-0000-000000000001",
                {"results": [{
                    "test_id": "B102", "filename": "main.py", "line_number": 1,
                    "issue_severity": "HIGH", "issue_confidence": "HIGH",
                    "issue_text": "Use of exec", "issue_cwe": {"id": 78},
                }]},
                str(project), lambda path, line: (project / path).read_text(encoding="utf-8").splitlines()[line - 1],
            )
            scanners = {
                "semgrep": ScannerResult("semgrep", "completed", "Semgrep completed.", 0, 1),
                "bandit": ScannerResult("bandit", "completed", "Bandit completed.", 1, 1),
                "pip-audit": ScannerResult("pip-audit", "partial", "No fully pinned supported requirements were available to audit.", 0, 1),
            }
            observed = {}
            def fake_analysis(scan_id, snapshot, staged, home):
                observed["path"] = Path(staged).resolve()
                observed["source"] = (observed["path"] / "main.py").read_text(encoding="utf-8")
                findings, _ = normalize_bandit(
                    scan_id,
                    {"results": [{
                        "test_id": "B102", "filename": str(observed["path"] / "main.py"),
                        "line_number": 1, "issue_severity": "HIGH", "issue_confidence": "HIGH",
                        "issue_text": "Use of exec", "issue_cwe": {"id": 78},
                    }]},
                    str(observed["path"]), snapshot.source_line,
                )
                return scanners, findings
            principal = Principal("analyst", "tenant-a", frozenset({"analyst"}))
            with patch("app.services.security_scans.settings", SimpleNamespace(analysis_roots=(str(root),))), \
                 patch("app.services.security_scans.analyze_staged_project", side_effect=fake_analysis):
                with self.assertLogs("sentinelrag.security_analysis", level="INFO") as captured:
                    scan = analyze_local_project(self.session, principal, str(project), request_id="request-test")

            event = json.loads(captured.output[0].split("INFO:sentinelrag.security_analysis:", 1)[1])
            self.assertEqual(event["event"], "local_security_scan_completed")
            self.assertNotIn(str(project), captured.output[0])
            self.assertNotIn("synthetic-secret-value", captured.output[0])

            self.assertEqual(scan.status, "partial")
            self.assertEqual(scan.finding_count, 1)
            self.assertNotEqual(observed["path"], project)
            self.assertFalse(marker.exists())
            detail = get_security_scan(
                scan.id, principal=principal, db=self.session, finding_limit=100, finding_offset=0
            )
            self.assertEqual(detail.findings[0].file_path, "main.py")
            self.assertNotIn("synthetic-secret-value", detail.findings[0].evidence)
            other = Principal("analyst-b", "tenant-b", frozenset({"analyst"}))
            with self.assertRaises(HTTPException) as denied:
                get_security_scan(scan.id, principal=other, db=self.session, finding_limit=100, finding_offset=0)
            self.assertEqual(denied.exception.status_code, 404)
            self.assertEqual(get_security_scans(principal=other, db=self.session, limit=20, offset=0), [])
            self.assertIsNone(get_tenant_scan(self.session, "tenant-b", scan.id))

    def test_scan_endpoint_roles_are_restricted(self) -> None:
        from app.api.security_scans import create_security_scan, get_security_scan

        import inspect
        create_dep = inspect.signature(create_security_scan).parameters["principal"].default.dependency
        read_dep = inspect.signature(get_security_scan).parameters["principal"].default.dependency
        analyst = Principal("a", "t", frozenset({"analyst"}))
        viewer = Principal("v", "t", frozenset({"viewer"}))
        self.assertIs(create_dep(analyst), analyst)
        self.assertIs(read_dep(viewer), viewer)
        with self.assertRaises(HTTPException) as denied:
            create_dep(viewer)
        self.assertEqual(denied.exception.status_code, 403)

    def test_concurrent_scan_is_rejected_before_starting_another_job(self) -> None:
        from app.services import security_scans

        security_scans._SCAN_SLOT.acquire()
        try:
            with self.assertRaises(ScanRejected) as rejected:
                security_scans.analyze_local_project(
                    self.session, Principal("analyst", "tenant-a", frozenset({"analyst"})), "unused"
                )
            self.assertEqual(rejected.exception.status_code, 429)
        finally:
            security_scans._SCAN_SLOT.release()


if __name__ == "__main__":
    unittest.main()
