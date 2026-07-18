#!/usr/bin/env python3
"""Validate a completed VulnHunter Codex scan artifact contract."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence


REQUIRED_FILES = (
    "scan-metadata.json",
    "report.md",
    "scan-manifest.json",
    "coverage.json",
    "findings.json",
    "recon.md",
)


class ContractError(ValueError):
    """Raised when scan artifacts violate the contract."""


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ContractError(f"invalid JSON file {path.name}: {exc}") from exc


def _require_nonempty(path: Path) -> None:
    if not path.is_file() or path.stat().st_size == 0:
        raise ContractError(f"missing or empty required file: {path.name}")


def _unique_ids(records: Any, label: str) -> list[str]:
    if not isinstance(records, list):
        raise ContractError(f"{label} must be a JSON array")
    identifiers: list[str] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict) or not isinstance(record.get("id"), str):
            raise ContractError(f"{label}[{index}] must contain a string id")
        identifiers.append(record["id"])
    duplicates = sorted({item for item in identifiers if identifiers.count(item) > 1})
    if duplicates:
        raise ContractError(f"duplicate {label} ids: {', '.join(duplicates)}")
    return identifiers


def _git_status(target: Path) -> list[str] | None:
    probe = subprocess.run(
        ["git", "-C", str(target), "rev-parse", "--is-inside-work-tree"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if probe.returncode != 0:
        return None
    result = subprocess.run(
        [
            "git",
            "-C",
            str(target),
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if result.returncode != 0:
        raise ContractError("unable to inspect target working tree")
    return [
        line
        for line in result.stdout.splitlines()
        if line and not line[3:].replace("\\", "/").startswith(".vulnhunter/")
    ]


def validate_scan(results_value: str, *, target_value: str | None = None) -> dict[str, int]:
    results = Path(results_value).expanduser().resolve(strict=True)
    if not results.is_dir():
        raise ContractError(f"results path is not a directory: {results}")

    for filename in REQUIRED_FILES:
        _require_nonempty(results / filename)

    metadata = _load_json(results / "scan-metadata.json")
    coverage = _load_json(results / "coverage.json")
    findings = _load_json(results / "findings.json")
    manifest = _load_json(results / "scan-manifest.json")

    if not isinstance(coverage, dict):
        raise ContractError("coverage.json must be a JSON object")
    coverage_ids = _unique_ids(coverage.get("inputs"), "coverage inputs")
    counts = coverage.get("counts")
    if not isinstance(counts, dict) or counts.get("total_inputs") != len(coverage_ids):
        raise ContractError("coverage total_inputs does not match inputs length")

    finding_ids = _unique_ids(findings, "findings")
    manifest_counts = manifest.get("counts") if isinstance(manifest, dict) else None
    if not isinstance(manifest_counts, dict) or manifest_counts.get("findings") != len(finding_ids):
        raise ContractError("manifest findings count does not match findings.json")
    for finding_id in finding_ids:
        _require_nonempty(results / "findings" / f"{finding_id}.md")

    if target_value:
        target = Path(target_value).expanduser().resolve(strict=True)
        initial = metadata.get("target", {}).get("working_tree_status")
        current = _git_status(target)
        if initial is not None and current != initial:
            raise ContractError("target working tree changed after scan preparation")

    return {
        "inputs": len(coverage_ids),
        "findings": len(finding_ids),
        "deferred": sum(
            1
            for record in coverage["inputs"]
            if record.get("disposition") == "deferred"
        ),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results_dir", help="Completed scan results directory")
    parser.add_argument("--target", help="Optional target repository for no-change verification")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        summary = validate_scan(args.results_dir, target_value=args.target)
    except (ContractError, OSError, subprocess.SubprocessError) as exc:
        print(f"validate_scan: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
