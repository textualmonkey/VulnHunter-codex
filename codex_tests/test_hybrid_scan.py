from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest


SCRIPTS = (
    Path(__file__).parents[1]
    / "plugins"
    / "vulnhunter-codex"
    / "skills"
    / "hybrid-security-scan"
    / "scripts"
)
sys.path.insert(0, str(SCRIPTS))

import import_native_scan  # noqa: E402
import reconcile_scans  # noqa: E402


REVISION = "a" * 40


def _write_json(path: Path, value: object) -> None:
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tree_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): _sha256(path)
        for path in root.rglob("*")
        if path.is_file()
    }


def _native_finding(
    finding_id: str = "csf_command",
    *,
    line: int = 10,
    cwe: str = "CWE-78",
    title: str = "Command injection reaches an operating-system shell",
) -> dict[str, object]:
    return {
        "findingId": finding_id,
        "occurrenceId": f"occ_{finding_id}",
        "ruleId": "command-injection.shell-execution",
        "identity": {"anchor": f"shell-execution-{finding_id}"},
        "fingerprints": {
            "algorithm": "codex-security/v1",
            "primary": f"codex-security/v1:sha256:{hashlib.sha256(finding_id.encode()).hexdigest()}",
        },
        "title": title,
        "severity": {"level": "high"},
        "confidence": {"level": "high"},
        "taxonomy": {"category": "command-injection", "cwe": [cwe]},
        "locations": [
            {"path": "src/app.py", "startLine": line, "endLine": line, "role": "sink"}
        ],
    }


def _write_native_scan(
    root: Path,
    findings: list[dict[str, object]],
    *,
    completeness: str = "complete",
    deferred: list[dict[str, object]] | None = None,
    revision: str = REVISION,
) -> Path:
    root.mkdir()
    scan_id = "native-scan-001"
    findings_document = {
        "documentType": "codex-security.findings",
        "schemaVersion": "1.0",
        "scanId": scan_id,
        "findings": findings,
    }
    coverage_document = {
        "documentType": "codex-security.coverage",
        "schemaVersion": "1.0",
        "scanId": scan_id,
        "mode": "repository",
        "completeness": completeness,
        "inventoryStrategy": "repository",
        "includePaths": ["src/"],
        "excludePaths": [],
        "surfaces": [
            {
                "id": "surface-app",
                "label": "Application entry point",
                "disposition": "reported" if findings else "no_issue_found",
                "receiptRefs": [],
            }
        ],
        "explicitExclusions": [],
        "deferred": deferred or [],
    }
    findings_path = root / "findings.json"
    coverage_path = root / "coverage.json"
    _write_json(findings_path, findings_document)
    _write_json(coverage_path, coverage_document)
    manifest = {
        "documentType": "codex-security.scan-manifest",
        "schemaVersion": "1.0",
        "scan": {
            "id": scan_id,
            "producer": {"name": "codex-security-plugin", "version": "0.1.11"},
            "status": "completed",
            "startedAt": "2026-07-18T10:00:00Z",
            "completedAt": "2026-07-18T10:10:00Z",
            "sealedAt": "2026-07-18T10:10:00Z",
            "target": {
                "kind": "git_revision",
                "targetId": "target-test",
                "displayName": "test/repo",
                "revision": revision,
            },
            "scope": {"includePaths": ["src/"], "excludePaths": []},
            "coverageRef": "coverage.json",
            "findingsRef": "findings.json",
            "artifacts": [
                {
                    "path": "findings.json",
                    "sha256": _sha256(findings_path),
                    "mediaType": "application/json",
                },
                {
                    "path": "coverage.json",
                    "sha256": _sha256(coverage_path),
                    "mediaType": "application/json",
                },
            ],
        },
    }
    _write_json(root / "scan-manifest.json", manifest)
    return root


def _vh_finding(
    finding_id: str = "VULN-001",
    *,
    line: int = 10,
    cwe: str = "CWE-78",
    title: str = "OS command injection through request input",
) -> dict[str, object]:
    return {
        "id": finding_id,
        "title": title,
        "cwe": cwe,
        "severity": "High",
        "confidence": "High",
        "sink": f"src/app.py:{line}",
        "entry_point": "src/app.py:5",
        "attacker_controlled_source": "request query",
        "source_to_sink_path": [
            {"location": "src/app.py:5", "operation": "request entry"},
            {"location": f"src/app.py:{line}", "operation": "shell execution"},
        ],
        "failed_control": "Untrusted command text reaches a shell without validation.",
        "impact": "Operating-system command execution.",
        "remediation_strategy": "Avoid the shell and pass a fixed argument vector.",
    }


def _write_vh_scan(
    root: Path,
    findings: list[dict[str, object]],
    *,
    deferred: int = 0,
    revision: str = REVISION,
    working_tree_status: list[str] | None = None,
) -> Path:
    root.mkdir()
    (root / "findings").mkdir()
    (root / "report.md").write_text("# VulnHunter report\n", encoding="utf-8")
    (root / "recon.md").write_text("# Reconnaissance\n", encoding="utf-8")
    scan_id = "vh-scan-001"
    _write_json(
        root / "scan-metadata.json",
        {
            "schema_version": "0.1.0",
            "target": {
                "path": str(root.parent),
                "commit": revision,
                "working_tree_status": working_tree_status or [],
            },
            "scan": {"id": scan_id, "results_dir": str(root)},
        },
    )
    _write_json(root / "findings.json", findings)
    for finding in findings:
        (root / "findings" / f"{finding['id']}.md").write_text(
            f"# {finding['title']}\n", encoding="utf-8"
        )
    inputs = [
        {
            "id": f"IN-{index:03d}",
            "name": f"input {index}",
            "disposition": "candidate",
            "finding_ids": [finding["id"]],
        }
        for index, finding in enumerate(findings, start=1)
    ]
    inputs.extend(
        {
            "id": f"IN-D{index:02d}",
            "name": f"deferred input {index}",
            "disposition": "deferred",
            "finding_ids": [],
        }
        for index in range(1, deferred + 1)
    )
    _write_json(
        root / "coverage.json",
        {
            "schema_version": "0.1.0",
            "scan_id": scan_id,
            "inputs": inputs,
            "counts": {
                "total_inputs": len(inputs),
                "safe": 0,
                "candidate": len(findings),
                "potential": 0,
                "deferred": deferred,
            },
        },
    )
    _write_json(
        root / "scan-manifest.json",
        {
            "schema_version": "0.1.0",
            "scan_id": scan_id,
            "completion_state": "complete",
            "counts": {"findings": len(findings)},
            "production_source_validation": {"unchanged": True},
        },
    )
    return root


def test_consensus_bundle_is_written_without_mutating_inputs(tmp_path: Path) -> None:
    native = _write_native_scan(tmp_path / "native", [_native_finding()])
    vh = _write_vh_scan(tmp_path / "vh", [_vh_finding()])
    native_before = _tree_hashes(native)
    vh_before = _tree_hashes(vh)

    result = reconcile_scans.write_bundle(
        native, vh, tmp_path / "hybrid", independence_status="proven"
    )

    assert result["summary"] == {
        "native_findings": 1,
        "vulnhunter_findings": 1,
        "consensus": 1,
        "ambiguous": 0,
        "native_only": 0,
        "vulnhunter_only": 0,
    }
    assert result["coverage_gate"]["reconciliation_complete"] is True
    assert result["coverage_gate"]["clean_scan_claim_allowed"] is False
    assert {path.name for path in (tmp_path / "hybrid").iterdir()} == {
        "native-snapshot.json",
        "reconciliation.json",
        "report.md",
    }
    assert native_before == _tree_hashes(native)
    assert vh_before == _tree_hashes(vh)


def test_one_sided_findings_remain_open(tmp_path: Path) -> None:
    native = _write_native_scan(tmp_path / "native", [_native_finding(line=10)])
    vh = _write_vh_scan(
        tmp_path / "vh",
        [
            _vh_finding(
                line=30, cwe="CWE-22", title="Path traversal reaches a file write"
            )
        ],
    )

    result = reconcile_scans.write_bundle(native, vh, tmp_path / "hybrid")

    assert result["summary"]["native_only"] == 1
    assert result["summary"]["vulnhunter_only"] == 1
    assert result["coverage_gate"]["reconciliation_complete"] is False


def test_equal_candidate_matches_are_ambiguous(tmp_path: Path) -> None:
    native = _write_native_scan(
        tmp_path / "native",
        [_native_finding("csf_one"), _native_finding("csf_two")],
    )
    vh = _write_vh_scan(tmp_path / "vh", [_vh_finding()])

    result = reconcile_scans.write_bundle(native, vh, tmp_path / "hybrid")

    assert result["summary"]["ambiguous"] == 1
    assert result["summary"]["consensus"] == 0
    decision = result["decisions"][0]
    assert decision["disposition"] == "ambiguous"
    assert decision["native_finding_ids"] == ["csf_one", "csf_two"]


def test_native_seal_mismatch_is_rejected(tmp_path: Path) -> None:
    native = _write_native_scan(tmp_path / "native", [_native_finding()])
    findings = json.loads((native / "findings.json").read_text(encoding="utf-8"))
    findings["findings"][0]["title"] = "Tampered after sealing"
    _write_json(native / "findings.json", findings)

    with pytest.raises(import_native_scan.NativeScanError, match="hash mismatch"):
        import_native_scan.import_native_scan(native)


def test_revision_mismatch_is_rejected(tmp_path: Path) -> None:
    native = _write_native_scan(tmp_path / "native", [])
    vh = _write_vh_scan(tmp_path / "vh", [], revision="b" * 40)

    with pytest.raises(reconcile_scans.ReconciliationError, match="revisions differ"):
        reconcile_scans.write_bundle(native, vh, tmp_path / "hybrid")


def test_native_reference_escape_is_rejected(tmp_path: Path) -> None:
    native = _write_native_scan(tmp_path / "native", [])
    manifest_path = native / "scan-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["scan"]["findingsRef"] = "../findings.json"
    _write_json(manifest_path, manifest)

    with pytest.raises(import_native_scan.NativeScanError, match="safe relative path"):
        import_native_scan.import_native_scan(native)


def test_deferred_and_dirty_inputs_block_reconciliation_completion(
    tmp_path: Path,
) -> None:
    native = _write_native_scan(
        tmp_path / "native",
        [],
        completeness="partial",
        deferred=[{"id": "surface-deferred", "reason": "worker unavailable"}],
    )
    vh = _write_vh_scan(
        tmp_path / "vh",
        [],
        deferred=1,
        working_tree_status=[" M src/app.py"],
    )

    result = reconcile_scans.write_bundle(native, vh, tmp_path / "hybrid")

    assert result["coverage_gate"]["native_complete"] is False
    assert result["coverage_gate"]["vulnhunter_complete"] is False
    assert (
        result["coverage_gate"]["target_alignment"]["status"]
        == "dirty_worktree_unproven"
    )
    assert result["coverage_gate"]["reconciliation_complete"] is False
    assert result["coverage_gate"]["clean_scan_claim_allowed"] is False


def test_clean_claim_requires_complete_aligned_zero_finding_scans(
    tmp_path: Path,
) -> None:
    native = _write_native_scan(tmp_path / "native", [])
    vh = _write_vh_scan(tmp_path / "vh", [])

    result = reconcile_scans.write_bundle(
        native, vh, tmp_path / "hybrid", independence_status="proven"
    )

    assert result["coverage_gate"]["reconciliation_complete"] is True
    assert result["coverage_gate"]["clean_scan_claim_allowed"] is True


def test_unproven_independence_blocks_final_claims(tmp_path: Path) -> None:
    native = _write_native_scan(tmp_path / "native", [])
    vh = _write_vh_scan(tmp_path / "vh", [])

    result = reconcile_scans.write_bundle(native, vh, tmp_path / "hybrid")

    assert result["inputs"]["independence_status"] == "unproven"
    assert result["coverage_gate"]["independence_proven"] is False
    assert result["coverage_gate"]["reconciliation_complete"] is False
    assert result["coverage_gate"]["clean_scan_claim_allowed"] is False
