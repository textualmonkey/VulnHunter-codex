from __future__ import annotations

import importlib.util
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path


SCRIPT = (
    Path(__file__).parents[1]
    / "skills"
    / "security-scan"
    / "scripts"
    / "prepare_scan.py"
)
SPEC = importlib.util.spec_from_file_location("prepare_scan", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_prepare_scan_creates_contract_and_git_metadata(tmp_path: Path) -> None:
    repo = tmp_path / "sample repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "initial")
    _git(repo, "remote", "add", "origin", "https://example.invalid/sample.git")

    metadata = MODULE.prepare_scan(
        str(repo),
        timestamp=datetime(2026, 7, 18, 8, 30, tzinfo=timezone.utc),
    )

    results_dir = Path(metadata["scan"]["results_dir"])
    persisted = json.loads((results_dir / "scan-metadata.json").read_text("utf-8"))
    assert persisted == metadata
    assert metadata["target"]["repository_url"] == "https://example.invalid/sample.git"
    assert metadata["target"]["commit"] != "unknown"
    assert metadata["scan"]["mode"] == "static-read-only"
    assert {path.name for path in results_dir.iterdir()} == {
        "scan-metadata.json",
        "work",
        "findings",
        "poc",
        "exploit_tests",
    }


def test_prepare_scan_uses_unique_directory_for_same_timestamp(tmp_path: Path) -> None:
    fixed_time = datetime(2026, 7, 18, tzinfo=timezone.utc)
    first = MODULE.prepare_scan(str(tmp_path), timestamp=fixed_time)
    second = MODULE.prepare_scan(str(tmp_path), timestamp=fixed_time)

    assert first["scan"]["results_dir"] != second["scan"]["results_dir"]
    assert Path(second["scan"]["results_dir"]).name.endswith("-2")
