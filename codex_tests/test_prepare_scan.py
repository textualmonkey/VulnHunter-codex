from __future__ import annotations

import importlib.util
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path


SCRIPT = (
    Path(__file__).parents[1]
    / "plugins"
    / "vulnhunter-codex"
    / "skills"
    / "security-scan"
    / "scripts"
    / "prepare_scan.py"
)
VALIDATOR = SCRIPT.with_name("validate_scan.py")
RESOLVER = SCRIPT.with_name("resolve_python.ps1")
SPEC = importlib.util.spec_from_file_location("prepare_scan", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
VALIDATOR_SPEC = importlib.util.spec_from_file_location("validate_scan", VALIDATOR)
assert VALIDATOR_SPEC and VALIDATOR_SPEC.loader
VALIDATOR_MODULE = importlib.util.module_from_spec(VALIDATOR_SPEC)
VALIDATOR_SPEC.loader.exec_module(VALIDATOR_MODULE)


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
    assert metadata["target"]["working_tree_status"] == []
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


def _write_completed_contract(results_dir: Path) -> None:
    (results_dir / "report.md").write_text("# Report\n", encoding="utf-8")
    (results_dir / "recon.md").write_text("# Recon\n", encoding="utf-8")
    (results_dir / "coverage.json").write_text(
        json.dumps(
            {
                "counts": {"total_inputs": 1},
                "inputs": [{"id": "IN-001", "disposition": "candidate"}],
            }
        ),
        encoding="utf-8",
    )
    (results_dir / "findings.json").write_text(
        json.dumps([{"id": "VULN-001"}]),
        encoding="utf-8",
    )
    (results_dir / "scan-manifest.json").write_text(
        json.dumps({"counts": {"findings": 1}}),
        encoding="utf-8",
    )
    (results_dir / "findings" / "VULN-001.md").write_text(
        "# Finding\n",
        encoding="utf-8",
    )


def test_validate_scan_accepts_consistent_contract(tmp_path: Path) -> None:
    metadata = MODULE.prepare_scan(str(tmp_path))
    results_dir = Path(metadata["scan"]["results_dir"])
    _write_completed_contract(results_dir)

    summary = VALIDATOR_MODULE.validate_scan(str(results_dir), target_value=str(tmp_path))

    assert summary == {"inputs": 1, "findings": 1, "deferred": 0}


def test_validate_scan_rejects_duplicate_coverage_ids(tmp_path: Path) -> None:
    metadata = MODULE.prepare_scan(str(tmp_path))
    results_dir = Path(metadata["scan"]["results_dir"])
    _write_completed_contract(results_dir)
    (results_dir / "coverage.json").write_text(
        json.dumps(
            {
                "counts": {"total_inputs": 2},
                "inputs": [
                    {"id": "IN-001", "disposition": "candidate"},
                    {"id": "IN-001", "disposition": "safe"},
                ],
            }
        ),
        encoding="utf-8",
    )

    try:
        VALIDATOR_MODULE.validate_scan(str(results_dir))
    except VALIDATOR_MODULE.ContractError as exc:
        assert "duplicate coverage inputs ids" in str(exc)
    else:
        raise AssertionError("duplicate coverage ids were accepted")


def test_windows_python_resolver_returns_runnable_python() -> None:
    if os.name != "nt":
        return

    result = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(RESOLVER),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    python = Path(result.stdout.strip())
    assert python.is_file()
    subprocess.run(
        [str(python), "-c", "import sys; assert sys.version_info >= (3, 12)"],
        check=True,
        capture_output=True,
    )
