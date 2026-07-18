#!/usr/bin/env python3
"""Verify and normalize a completed Codex Security scan bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Sequence


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$")


class NativeScanError(ValueError):
    """Raised when a native scan bundle is incomplete or inconsistent."""


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise NativeScanError(f"invalid JSON file {path.name}: {exc}") from exc


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise NativeScanError(f"{label} must be a JSON object")
    return value


def _array(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise NativeScanError(f"{label} must be a JSON array")
    return value


def _optional_object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _optional_array(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _required_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise NativeScanError(f"{label} must be a non-empty string")
    return value


def _identifier(value: Any, label: str) -> str:
    identifier = _required_string(value, label)
    if not SAFE_ID_RE.fullmatch(identifier):
        raise NativeScanError(f"{label} contains unsupported characters")
    return identifier


def _safe_file(root: Path, relative_value: Any, label: str) -> tuple[Path, str]:
    relative = Path(_required_string(relative_value, label))
    if relative.is_absolute() or ".." in relative.parts:
        raise NativeScanError(f"{label} must be a safe relative path")
    unresolved = root / relative
    if unresolved.is_symlink():
        raise NativeScanError(f"{label} must not be a symbolic link")
    try:
        resolved = unresolved.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise NativeScanError(
            f"{label} escapes or is missing from the scan directory"
        ) from exc
    if not resolved.is_file():
        raise NativeScanError(f"{label} is not a regular file")
    return resolved, relative.as_posix()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _document(value: Any, expected_type: str, label: str) -> dict[str, Any]:
    document = _object(value, label)
    if document.get("documentType") != expected_type:
        raise NativeScanError(f"{label} has an unexpected documentType")
    _required_string(document.get("schemaVersion"), f"{label}.schemaVersion")
    return document


def _normalize_path(value: Any, label: str) -> str:
    path = Path(_required_string(value, label))
    if path.is_absolute() or ".." in path.parts:
        raise NativeScanError(f"{label} must be repository-relative")
    return path.as_posix()


def _normalize_location(value: Any, finding_id: str, index: int) -> dict[str, Any]:
    location = _object(value, f"finding {finding_id} location {index}")
    start = location.get("startLine")
    end = location.get("endLine", start)
    if not isinstance(start, int) or start < 1:
        raise NativeScanError(
            f"finding {finding_id} location {index} has invalid startLine"
        )
    if not isinstance(end, int) or end < start:
        raise NativeScanError(
            f"finding {finding_id} location {index} has invalid endLine"
        )
    normalized = {
        "path": _normalize_path(
            location.get("path"), f"finding {finding_id} location {index}.path"
        ),
        "start_line": start,
        "end_line": end,
        "role": location.get("role")
        if isinstance(location.get("role"), str)
        else "unknown",
    }
    return normalized


def _normalize_finding(value: Any, index: int) -> dict[str, Any]:
    finding = _object(value, f"findings[{index}]")
    finding_id = _identifier(finding.get("findingId"), f"findings[{index}].findingId")
    identity = _object(finding.get("identity"), f"finding {finding_id}.identity")
    fingerprints = _object(
        finding.get("fingerprints"), f"finding {finding_id}.fingerprints"
    )
    taxonomy = _optional_object(finding.get("taxonomy"))
    severity = _optional_object(finding.get("severity"))
    confidence = _optional_object(finding.get("confidence"))
    cwe = _optional_array(taxonomy.get("cwe"))
    locations = [
        _normalize_location(item, finding_id, location_index)
        for location_index, item in enumerate(
            _array(finding.get("locations"), f"finding {finding_id}.locations")
        )
    ]
    if not locations:
        raise NativeScanError(f"finding {finding_id} has no source locations")
    return {
        "native_finding_id": finding_id,
        "fingerprint": _required_string(
            fingerprints.get("primary"), f"finding {finding_id}.fingerprints.primary"
        ),
        "rule_id": _required_string(
            finding.get("ruleId"), f"finding {finding_id}.ruleId"
        ),
        "semantic_anchor": _required_string(
            identity.get("anchor"), f"finding {finding_id}.identity.anchor"
        ),
        "semantic_instance": identity.get("instance")
        if isinstance(identity.get("instance"), str)
        else None,
        "title": _required_string(finding.get("title"), f"finding {finding_id}.title"),
        "severity": severity.get("level")
        if isinstance(severity.get("level"), str)
        else "unknown",
        "confidence": confidence.get("level")
        if isinstance(confidence.get("level"), str)
        else "unknown",
        "category": taxonomy.get("category")
        if isinstance(taxonomy.get("category"), str)
        else "unknown",
        "cwe": sorted(
            {
                _required_string(item, f"finding {finding_id}.taxonomy.cwe")
                for item in cwe
            }
        ),
        "locations": locations,
    }


def import_native_scan(scan_value: str | Path) -> dict[str, Any]:
    scan_dir = Path(scan_value).expanduser().resolve(strict=True)
    if not scan_dir.is_dir():
        raise NativeScanError(f"native scan path is not a directory: {scan_dir}")

    manifest_path, _ = _safe_file(scan_dir, "scan-manifest.json", "scan manifest")
    manifest = _document(
        _load_json(manifest_path), "codex-security.scan-manifest", "scan-manifest.json"
    )
    scan = _object(manifest.get("scan"), "scan-manifest.json.scan")
    if scan.get("status") != "completed":
        raise NativeScanError("native scan status must be completed")
    scan_id = _identifier(scan.get("id"), "scan-manifest.json.scan.id")
    producer = _object(scan.get("producer"), "scan-manifest.json.scan.producer")
    target = _object(scan.get("target"), "scan-manifest.json.scan.target")

    findings_path, findings_ref = _safe_file(
        scan_dir, scan.get("findingsRef"), "scan.findingsRef"
    )
    coverage_path, coverage_ref = _safe_file(
        scan_dir, scan.get("coverageRef"), "scan.coverageRef"
    )
    findings_document = _document(
        _load_json(findings_path), "codex-security.findings", findings_ref
    )
    coverage_document = _document(
        _load_json(coverage_path), "codex-security.coverage", coverage_ref
    )
    if (
        findings_document.get("scanId") != scan_id
        or coverage_document.get("scanId") != scan_id
    ):
        raise NativeScanError(
            "native canonical documents do not share the manifest scan id"
        )

    artifact_hashes: dict[str, str] = {}
    for index, value in enumerate(_array(scan.get("artifacts"), "scan.artifacts")):
        artifact = _object(value, f"scan.artifacts[{index}]")
        artifact_path, relative = _safe_file(
            scan_dir, artifact.get("path"), f"scan.artifacts[{index}].path"
        )
        expected = _required_string(
            artifact.get("sha256"), f"scan.artifacts[{index}].sha256"
        ).lower()
        if not SHA256_RE.fullmatch(expected):
            raise NativeScanError(f"scan artifact {relative} has an invalid SHA-256")
        if relative in artifact_hashes:
            raise NativeScanError(f"duplicate scan artifact path: {relative}")
        actual = _sha256(artifact_path)
        if actual != expected:
            raise NativeScanError(f"scan artifact hash mismatch: {relative}")
        artifact_hashes[relative] = actual
    for required in (findings_ref, coverage_ref):
        if required not in artifact_hashes:
            raise NativeScanError(
                f"canonical document is not sealed in manifest artifacts: {required}"
            )

    normalized_findings = [
        _normalize_finding(item, index)
        for index, item in enumerate(
            _array(findings_document.get("findings"), "findings.json.findings")
        )
    ]
    finding_ids = [item["native_finding_id"] for item in normalized_findings]
    fingerprints = [item["fingerprint"] for item in normalized_findings]
    if len(finding_ids) != len(set(finding_ids)):
        raise NativeScanError("native finding ids must be unique")
    if len(fingerprints) != len(set(fingerprints)):
        raise NativeScanError("native finding fingerprints must be unique")

    surfaces = []
    for index, value in enumerate(
        _array(coverage_document.get("surfaces"), "coverage.json.surfaces")
    ):
        surface = _object(value, f"coverage.json.surfaces[{index}]")
        surfaces.append(
            {
                "id": _identifier(surface.get("id"), f"coverage surface {index}.id"),
                "label": _required_string(
                    surface.get("label"), f"coverage surface {index}.label"
                ),
                "disposition": _required_string(
                    surface.get("disposition"), f"coverage surface {index}.disposition"
                ),
            }
        )
    surface_ids = [item["id"] for item in surfaces]
    if len(surface_ids) != len(set(surface_ids)):
        raise NativeScanError("native coverage surface ids must be unique")

    deferred = _array(coverage_document.get("deferred"), "coverage.json.deferred")
    return {
        "schema_version": "0.1.0",
        "source": {
            "kind": "codex-security.completed-scan",
            "scan_dir": str(scan_dir),
            "manifest_sha256": _sha256(manifest_path),
            "scan_id": scan_id,
            "producer": {
                "name": _required_string(producer.get("name"), "scan.producer.name"),
                "version": _required_string(
                    producer.get("version"), "scan.producer.version"
                ),
            },
            "sealed_at": _required_string(scan.get("sealedAt"), "scan.sealedAt"),
            "target": target,
            "canonical_artifacts": artifact_hashes,
        },
        "coverage": {
            "mode": coverage_document.get("mode"),
            "inventory_strategy": coverage_document.get("inventoryStrategy"),
            "completeness": coverage_document.get("completeness"),
            "surfaces": surfaces,
            "deferred": deferred,
        },
        "findings": sorted(
            normalized_findings, key=lambda item: item["native_finding_id"]
        ),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "native_scan_dir", help="Completed Codex Security scan directory"
    )
    parser.add_argument(
        "--out", required=True, help="Normalized snapshot JSON output path"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        snapshot = import_native_scan(args.native_scan_dir)
        output = Path(args.out).expanduser().resolve()
        if output.exists():
            raise NativeScanError(f"output file already exists: {output}")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except (NativeScanError, OSError) as exc:
        print(f"import_native_scan: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "findings": len(snapshot["findings"]),
                "out": str(output),
                "scan_id": snapshot["source"]["scan_id"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
