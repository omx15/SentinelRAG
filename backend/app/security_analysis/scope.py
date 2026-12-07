"""Validate and snapshot local projects without following escaping symlinks."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat

MAX_FILES = 2_000
MAX_TREE_ENTRIES = 5_000
MAX_TOTAL_BYTES = 25 * 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024
_EXCLUDED_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "__pycache__",
    ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", "target", "vendor",
})
_SUPPORTED_EXTENSIONS = frozenset({
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java",
    ".kt", ".kts", ".rb", ".php", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs",
    ".swift", ".scala", ".sh", ".yaml", ".yml", ".toml", ".xml", ".html", ".vue",
    ".sql",
})
_REQUIREMENTS_NAME = re.compile(r"^requirements(?:[-_][a-zA-Z0-9_.-]+)?\.txt$", re.IGNORECASE)


class ScanRejected(ValueError):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class ProjectSnapshot:
    root_name: str
    source_root: Path
    files: dict[str, bytes]
    total_bytes: int
    file_count: int

    @property
    def supported_files(self) -> list[str]:
        return [
            name for name in sorted(self.files)
            if Path(name).suffix.lower() in _SUPPORTED_EXTENSIONS
        ]

    @property
    def requirement_files(self) -> list[str]:
        return [
            name for name in sorted(self.files)
            if _REQUIREMENTS_NAME.fullmatch(Path(name).name)
        ]

    def stage(self, parent: str) -> Path:
        target = Path(parent) / "source"
        target.mkdir()
        for relative, data in self.files.items():
            destination = target.joinpath(*Path(relative).parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        return target

    def source_line(self, relative_path: str, line_number: int | None) -> str:
        if line_number is None or line_number < 1:
            return ""
        data = self.files.get(relative_path)
        if data is None:
            return ""
        lines = data.decode("utf-8").splitlines()
        if line_number > len(lines):
            return ""
        return lines[line_number - 1][:500]


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def resolve_project_path(raw_path: str, configured_roots: tuple[str, ...] | list[str]) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip() or len(raw_path) > 2_048 or "\x00" in raw_path:
        raise ScanRejected(422, "Project path is invalid")
    if os.name == "nt" and raw_path.startswith(("\\\\", "//")):
        raise ScanRejected(422, "Network project paths are not supported")
    lexical_parts = raw_path.replace("\\", "/").split("/")
    if ".." in lexical_parts:
        raise ScanRejected(422, "Project path traversal is not allowed")
    requested = Path(raw_path)
    if not requested.is_absolute():
        raise ScanRejected(422, "Project path must be absolute")
    if not configured_roots:
        raise ScanRejected(503, "Local project analysis is not configured")

    try:
        candidate = requested.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ScanRejected(422, "Project path does not exist") from None
    if not candidate.is_dir():
        raise ScanRejected(422, "Project path must name a directory")

    allowed: list[Path] = []
    for configured in configured_roots:
        root_path = Path(configured)
        if os.name == "nt" and str(root_path).startswith(("\\\\", "//")):
            raise ScanRejected(503, "Network analysis roots are not supported")
        if not root_path.is_absolute():
            raise ScanRejected(503, "Configured analysis root is invalid")
        try:
            resolved_root = root_path.resolve(strict=True)
        except (OSError, RuntimeError):
            raise ScanRejected(503, "Configured analysis root is unavailable") from None
        if not resolved_root.is_dir():
            raise ScanRejected(503, "Configured analysis root is not a directory")
        allowed.append(resolved_root)

    if not any(_is_within(candidate, root) for root in allowed):
        raise ScanRejected(403, "Project path is outside configured analysis roots")
    return candidate


def _is_link_or_reparse(entry) -> bool:
    if entry.is_symlink():
        return True
    if os.name == "nt":
        try:
            attributes = os.stat(entry.path, follow_symlinks=False).st_file_attributes
            return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        except (OSError, AttributeError):
            return True
    return False


def snapshot_project(project_root: Path) -> ProjectSnapshot:
    files: dict[str, bytes] = {}
    regular_file_count = 0
    tree_entry_count = 0
    total_bytes = 0
    stack = [project_root]
    while stack:
        current = stack.pop()
        try:
            entries = os.scandir(current)
        except OSError:
            raise ScanRejected(422, "Project directory could not be read") from None
        with entries:
            for entry in entries:
                tree_entry_count += 1
                if tree_entry_count > MAX_TREE_ENTRIES:
                    raise ScanRejected(413, "Project exceeds the directory-entry limit")
                path = Path(entry.path)
                if _is_link_or_reparse(entry):
                    try:
                        target = path.resolve(strict=True)
                    except (OSError, RuntimeError):
                        raise ScanRejected(422, "Project contains an invalid link or reparse point") from None
                    if not _is_within(target, project_root):
                        raise ScanRejected(422, "Project contains a link or reparse point outside its root")
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name.casefold() not in _EXCLUDED_DIRS:
                            stack.append(path)
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    raise ScanRejected(422, "Project tree changed during inspection") from None

                regular_file_count += 1
                if regular_file_count > MAX_FILES:
                    raise ScanRejected(413, "Project exceeds the file-count limit")
                relative = path.relative_to(project_root).as_posix()
                is_supported = path.suffix.lower() in _SUPPORTED_EXTENSIONS
                is_manifest = bool(_REQUIREMENTS_NAME.fullmatch(path.name))
                if not (is_supported or is_manifest):
                    continue
                try:
                    resolved = path.resolve(strict=True)
                    if not _is_within(resolved, project_root):
                        raise ScanRejected(422, "Project file resolves outside its root")
                    with path.open("rb") as source:
                        data = source.read(MAX_FILE_BYTES + 1)
                except ScanRejected:
                    raise
                except OSError:
                    raise ScanRejected(422, "Project file could not be read") from None
                if len(data) > MAX_FILE_BYTES:
                    raise ScanRejected(413, "Project contains an oversized supported file")
                try:
                    data.decode("utf-8")
                except UnicodeDecodeError:
                    raise ScanRejected(422, "Project contains a supported file that is not UTF-8") from None
                total_bytes += len(data)
                if total_bytes > MAX_TOTAL_BYTES:
                    raise ScanRejected(413, "Project exceeds the total source-size limit")
                files[relative] = data

    supported = any(Path(name).suffix.lower() in _SUPPORTED_EXTENSIONS for name in files)
    if not supported:
        raise ScanRejected(422, "Project contains no supported source files")
    return ProjectSnapshot(project_root.name[:255], project_root, files, total_bytes, regular_file_count)
