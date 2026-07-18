#!/usr/bin/env python3
"""Prepare an immutable metadata envelope and artifact directory for a scan."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence


ARTIFACT_DIRS = ("work", "findings", "poc", "exploit_tests")


def _git(target: Path, args: Sequence[str]) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(target), *args],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def _working_tree_status(target: Path) -> list[str] | None:
    if not _git(target, ["rev-parse", "--is-inside-work-tree"]):
        return None
    status = _git(
        target,
        ["status", "--porcelain=v1", "--untracked-files=all"],
    )
    return [
        line
        for line in status.splitlines()
        if line and not line[3:].replace("\\", "/").startswith(".vulnhunter/")
    ]


def _slug(value: str) -> str:
    normalized = re.sub(r"[^a-zA-Z0-9._-]+", "-", value).strip("-.")
    return normalized or "repository"


def _unique_scan_dir(base: Path, stem: str) -> Path:
    candidate = base / stem
    suffix = 2
    while candidate.exists():
        candidate = base / f"{stem}-{suffix}"
        suffix += 1
    return candidate


def prepare_scan(
    target_value: str,
    *,
    output_root_value: str | None = None,
    timestamp: datetime | None = None,
    create: bool = True,
) -> dict[str, object]:
    target = Path(target_value).expanduser().resolve(strict=True)
    if not target.is_dir():
        raise ValueError(f"scan target is not a directory: {target}")

    now = timestamp or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")

    output_root = (
        Path(output_root_value).expanduser().resolve()
        if output_root_value
        else target / ".vulnhunter" / "scans"
    )
    scan_id = f"{_slug(target.name)}-{stamp}"
    results_dir = _unique_scan_dir(output_root, scan_id)

    branch = _git(target, ["branch", "--show-current"]) or "unknown"
    commit = _git(target, ["rev-parse", "HEAD"]) or "unknown"
    repository_url = _git(target, ["remote", "get-url", "origin"]) or target.name

    metadata: dict[str, object] = {
        "schema_version": "0.1.0",
        "target": {
            "path": str(target),
            "repository_url": repository_url,
            "branch": branch,
            "commit": commit,
            "working_tree_status": _working_tree_status(target),
        },
        "scan": {
            "id": results_dir.name,
            "results_dir": str(results_dir),
            "mode": "static-read-only",
            "created_at": now.isoformat().replace("+00:00", "Z"),
        },
    }

    if create:
        results_dir.mkdir(parents=True, exist_ok=False)
        for dirname in ARTIFACT_DIRS:
            (results_dir / dirname).mkdir()
        metadata_path = results_dir / "scan-metadata.json"
        temporary_path = metadata_path.with_suffix(".json.tmp")
        temporary_path.write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + os.linesep,
            encoding="utf-8",
        )
        temporary_path.replace(metadata_path)

    return metadata


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Local repository or source directory to scan")
    parser.add_argument(
        "--output-root",
        help="Optional artifact root; defaults to <target>/.vulnhunter/scans",
    )
    parser.add_argument(
        "--no-create",
        action="store_true",
        help="Resolve and print metadata without creating artifact directories",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        metadata = prepare_scan(
            args.target,
            output_root_value=args.output_root,
            create=not args.no_create,
        )
    except (OSError, ValueError) as exc:
        print(f"prepare_scan: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(metadata, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
