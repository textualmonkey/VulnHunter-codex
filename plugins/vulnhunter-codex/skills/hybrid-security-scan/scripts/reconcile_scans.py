#!/usr/bin/env python3
"""Reconcile an immutable Codex Security scan with a VulnHunter scan."""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Iterable, Sequence

from import_native_scan import NativeScanError, import_native_scan


LOCATION_RE = re.compile(r"^(.*):(\d+)(?:-(\d+))?$")
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
TOKEN_RE = re.compile(r"[a-z0-9]+")
VULNHUNTER_ID_RE = re.compile(r"^VULN-[0-9]{3,}$")
STOP_WORDS = {
    "a",
    "an",
    "and",
    "at",
    "by",
    "can",
    "for",
    "from",
    "in",
    "is",
    "of",
    "on",
    "or",
    "the",
    "through",
    "to",
    "unsafe",
    "with",
}


class ReconciliationError(ValueError):
    """Raised when VulnHunter inputs cannot be reconciled safely."""


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReconciliationError(f"invalid JSON file {path.name}: {exc}") from exc


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ReconciliationError(f"{label} must be a JSON object")
    return value


def _array(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ReconciliationError(f"{label} must be a JSON array")
    return value


def _required_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReconciliationError(f"{label} must be a non-empty string")
    return value


def _validate_vulnhunter_contract(scan_dir: Path) -> None:
    validator_path = (
        Path(__file__).resolve().parents[2]
        / "security-scan"
        / "scripts"
        / "validate_scan.py"
    )
    spec = importlib.util.spec_from_file_location(
        "vulnhunter_security_scan_validator", validator_path
    )
    if not spec or not spec.loader:
        raise ReconciliationError("unable to load the VulnHunter scan validator")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        module.validate_scan(str(scan_dir))
    except (module.ContractError, OSError) as exc:
        raise ReconciliationError(f"VulnHunter scan contract failed: {exc}") from exc


def _safe_relative_path(value: str) -> str | None:
    path = Path(value.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts:
        return None
    return path.as_posix()


def _parse_location(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, str):
        return None
    match = LOCATION_RE.match(value.strip())
    if not match:
        return None
    normalized_path = _safe_relative_path(match.group(1))
    if not normalized_path:
        return None
    start = int(match.group(2))
    end = int(match.group(3) or start)
    if start < 1 or end < start:
        return None
    return {"path": normalized_path, "start_line": start, "end_line": end}


def _walk_location_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _walk_location_strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key in {"location", "sink", "entry_point", "source"}:
                yield from _walk_location_strings(item)
            elif key in {"source_to_sink_path", "affected_locations", "locations"}:
                yield from _walk_location_strings(item)


def _normalize_cwe(value: Any) -> list[str]:
    values = value if isinstance(value, list) else [value]
    found: set[str] = set()
    for item in values:
        if isinstance(item, str):
            found.update(match.upper() for match in CWE_RE.findall(item))
    return sorted(found)


def _tokens(*values: Any) -> set[str]:
    result: set[str] = set()
    for value in values:
        if isinstance(value, str):
            result.update(
                token
                for token in TOKEN_RE.findall(
                    value.lower().replace("_", "-").replace(".", "-")
                )
                if len(token) > 2 and token not in STOP_WORDS
            )
    return result


def _normalize_vulnhunter_finding(value: Any, index: int) -> dict[str, Any]:
    finding = _object(value, f"VulnHunter findings[{index}]")
    finding_id = _required_string(finding.get("id"), f"VulnHunter findings[{index}].id")
    if not VULNHUNTER_ID_RE.fullmatch(finding_id):
        raise ReconciliationError(
            f"VulnHunter finding id has an unexpected format: {finding_id}"
        )
    location_candidates = list(_walk_location_strings(finding))
    locations: list[dict[str, Any]] = []
    seen_locations: set[tuple[str, int, int]] = set()
    for candidate in location_candidates:
        parsed = _parse_location(candidate)
        if parsed:
            key = (parsed["path"], parsed["start_line"], parsed["end_line"])
            if key not in seen_locations:
                seen_locations.add(key)
                locations.append(parsed)
    if not locations:
        raise ReconciliationError(
            f"VulnHunter finding {finding_id} has no parseable locations"
        )
    title = _required_string(
        finding.get("title"), f"VulnHunter finding {finding_id}.title"
    )
    cwe = _normalize_cwe(finding.get("cwe"))
    return {
        "vulnhunter_finding_id": finding_id,
        "title": title,
        "severity": finding.get("severity")
        if isinstance(finding.get("severity"), str)
        else "unknown",
        "confidence": finding.get("confidence")
        if isinstance(finding.get("confidence"), str)
        else "unknown",
        "cwe": cwe,
        "locations": locations,
        "semantic_tokens": sorted(
            _tokens(
                title,
                finding.get("failed_control"),
                finding.get("impact"),
                finding.get("remediation_strategy"),
            )
        ),
    }


def _load_vulnhunter_scan(scan_value: str | Path) -> dict[str, Any]:
    scan_dir = Path(scan_value).expanduser().resolve(strict=True)
    if not scan_dir.is_dir():
        raise ReconciliationError(
            f"VulnHunter scan path is not a directory: {scan_dir}"
        )
    _validate_vulnhunter_contract(scan_dir)
    metadata = _object(
        _load_json(scan_dir / "scan-metadata.json"), "scan-metadata.json"
    )
    manifest = _object(
        _load_json(scan_dir / "scan-manifest.json"), "scan-manifest.json"
    )
    coverage = _object(_load_json(scan_dir / "coverage.json"), "coverage.json")
    findings = [
        _normalize_vulnhunter_finding(item, index)
        for index, item in enumerate(
            _array(_load_json(scan_dir / "findings.json"), "findings.json")
        )
    ]
    finding_ids = [item["vulnhunter_finding_id"] for item in findings]
    if len(finding_ids) != len(set(finding_ids)):
        raise ReconciliationError("VulnHunter finding ids must be unique")

    metadata_scan = _object(metadata.get("scan"), "scan-metadata.json.scan")
    metadata_target = _object(metadata.get("target"), "scan-metadata.json.target")
    scan_id = _required_string(metadata_scan.get("id"), "scan-metadata.json.scan.id")
    for label, value in (
        ("scan-manifest.json.scan_id", manifest.get("scan_id")),
        ("coverage.json.scan_id", coverage.get("scan_id")),
    ):
        if value != scan_id:
            raise ReconciliationError(f"{label} does not match scan metadata")
    counts = _object(coverage.get("counts"), "coverage.json.counts")
    manifest_counts = _object(manifest.get("counts"), "scan-manifest.json.counts")
    source_validation = _object(
        manifest.get("production_source_validation"),
        "scan-manifest.json.production_source_validation",
    )
    inputs = _array(coverage.get("inputs"), "coverage.json.inputs")
    if counts.get("total_inputs") != len(inputs):
        raise ReconciliationError("VulnHunter coverage input count is inconsistent")
    if manifest_counts.get("findings") != len(findings):
        raise ReconciliationError("VulnHunter manifest finding count is inconsistent")
    return {
        "scan_dir": str(scan_dir),
        "scan_id": scan_id,
        "revision": metadata_target.get("commit"),
        "working_tree_status": metadata_target.get("working_tree_status"),
        "completion_state": manifest.get("completion_state"),
        "source_unchanged": source_validation.get("unchanged"),
        "deferred_inputs": counts.get("deferred"),
        "total_inputs": counts.get("total_inputs"),
        "findings": sorted(findings, key=lambda item: item["vulnhunter_finding_id"]),
    }


def _locations_overlap(first: dict[str, Any], second: dict[str, Any]) -> bool:
    return (
        first["path"].casefold() == second["path"].casefold()
        and first["start_line"] <= second["end_line"]
        and second["start_line"] <= first["end_line"]
    )


def _pair_score(
    native: dict[str, Any], vulnhunter: dict[str, Any]
) -> dict[str, Any] | None:
    location_matches = sorted(
        {
            f"{native_location['path']}:{max(native_location['start_line'], vh_location['start_line'])}"
            for native_location in native["locations"]
            for vh_location in vulnhunter["locations"]
            if _locations_overlap(native_location, vh_location)
        }
    )
    if not location_matches:
        return None
    native_cwe = set(native["cwe"])
    vh_cwe = set(vulnhunter["cwe"])
    cwe_matches = sorted(native_cwe & vh_cwe)
    semantic_matches = sorted(
        _tokens(
            native["title"],
            native["rule_id"],
            native["category"],
            native["semantic_anchor"],
        )
        & set(vulnhunter["semantic_tokens"])
    )
    if not cwe_matches and len(semantic_matches) < 2:
        return None
    score = 6 + (3 if cwe_matches else 0) + min(len(semantic_matches), 3)
    reasons = [f"overlapping location {item}" for item in location_matches]
    if cwe_matches:
        reasons.append(f"shared taxonomy {', '.join(cwe_matches)}")
    if semantic_matches:
        reasons.append(f"shared semantics {', '.join(semantic_matches)}")
    return {"score": score, "reasons": reasons}


def _best_pairs(
    native_findings: list[dict[str, Any]], vh_findings: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], set[int], set[int]]:
    pairs: list[dict[str, Any]] = []
    by_native: dict[int, list[dict[str, Any]]] = defaultdict(list)
    by_vh: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for native_index, native in enumerate(native_findings):
        for vh_index, vh in enumerate(vh_findings):
            match = _pair_score(native, vh)
            if match:
                pair = {"native": native_index, "vulnhunter": vh_index, **match}
                pairs.append(pair)
                by_native[native_index].append(pair)
                by_vh[vh_index].append(pair)

    matches: list[dict[str, Any]] = []
    for pair in pairs:
        native_best = max(item["score"] for item in by_native[pair["native"]])
        vh_best = max(item["score"] for item in by_vh[pair["vulnhunter"]])
        native_top = [
            item for item in by_native[pair["native"]] if item["score"] == native_best
        ]
        vh_top = [
            item for item in by_vh[pair["vulnhunter"]] if item["score"] == vh_best
        ]
        if (
            pair["score"] == native_best == vh_best
            and len(native_top) == len(vh_top) == 1
        ):
            matches.append(pair)

    matched_native = {item["native"] for item in matches}
    matched_vh = {item["vulnhunter"] for item in matches}
    unresolved_pairs = [
        pair
        for pair in pairs
        if pair["native"] not in matched_native and pair["vulnhunter"] not in matched_vh
    ]
    return matches, unresolved_pairs, matched_native, matched_vh


def _ambiguous_components(pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    adjacency: dict[tuple[str, int], set[tuple[str, int]]] = defaultdict(set)
    pair_lookup: dict[tuple[int, int], dict[str, Any]] = {}
    for pair in pairs:
        native_node = ("native", pair["native"])
        vh_node = ("vulnhunter", pair["vulnhunter"])
        adjacency[native_node].add(vh_node)
        adjacency[vh_node].add(native_node)
        pair_lookup[(pair["native"], pair["vulnhunter"])] = pair

    components = []
    visited: set[tuple[str, int]] = set()
    for start in sorted(adjacency):
        if start in visited:
            continue
        queue = deque([start])
        native_indexes: set[int] = set()
        vh_indexes: set[int] = set()
        while queue:
            node = queue.popleft()
            if node in visited:
                continue
            visited.add(node)
            if node[0] == "native":
                native_indexes.add(node[1])
            else:
                vh_indexes.add(node[1])
            queue.extend(adjacency[node] - visited)
        component_pairs = [
            pair_lookup[(native_index, vh_index)]
            for native_index in sorted(native_indexes)
            for vh_index in sorted(vh_indexes)
            if (native_index, vh_index) in pair_lookup
        ]
        components.append(
            {
                "native_indexes": sorted(native_indexes),
                "vulnhunter_indexes": sorted(vh_indexes),
                "candidate_matches": component_pairs,
            }
        )
    return components


def _target_alignment(native: dict[str, Any], vh: dict[str, Any]) -> dict[str, Any]:
    target = native["source"]["target"]
    native_revision = target.get("revision") if isinstance(target, dict) else None
    vh_revision = vh.get("revision")
    known_native = isinstance(native_revision, str) and native_revision not in {
        "",
        "unknown",
    }
    known_vh = isinstance(vh_revision, str) and vh_revision not in {"", "unknown"}
    if known_native and known_vh and native_revision != vh_revision:
        raise ReconciliationError(
            f"scan revisions differ: native={native_revision}, VulnHunter={vh_revision}"
        )
    dirty = isinstance(vh.get("working_tree_status"), list) and bool(
        vh["working_tree_status"]
    )
    status = "revision_match" if known_native and known_vh else "revision_unproven"
    if dirty:
        status = "dirty_worktree_unproven"
    return {
        "status": status,
        "native_revision": native_revision,
        "vulnhunter_revision": vh_revision,
        "vulnhunter_worktree_dirty": dirty,
        "sufficient_for_final_consensus": status == "revision_match",
    }


def _decision(
    disposition: str,
    native_ids: list[str],
    vh_ids: list[str],
    reason: str,
    next_step: str,
    match_evidence: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "disposition": disposition,
        "native_finding_ids": native_ids,
        "vulnhunter_finding_ids": vh_ids,
        "reason": reason,
        "required_next_step": next_step,
        "match_evidence": match_evidence or [],
    }


def reconcile(
    native: dict[str, Any], vh: dict[str, Any], *, independence_status: str
) -> dict[str, Any]:
    if independence_status not in {"proven", "unproven"}:
        raise ReconciliationError("independence status must be proven or unproven")
    native_findings = native["findings"]
    vh_findings = vh["findings"]
    alignment = _target_alignment(native, vh)
    matches, unresolved_pairs, matched_native, matched_vh = _best_pairs(
        native_findings, vh_findings
    )
    ambiguous = _ambiguous_components(unresolved_pairs)
    ambiguous_native = {
        index for component in ambiguous for index in component["native_indexes"]
    }
    ambiguous_vh = {
        index for component in ambiguous for index in component["vulnhunter_indexes"]
    }

    decisions: list[dict[str, Any]] = []
    for pair in sorted(matches, key=lambda item: (item["native"], item["vulnhunter"])):
        decisions.append(
            _decision(
                "consensus",
                [native_findings[pair["native"]]["native_finding_id"]],
                [vh_findings[pair["vulnhunter"]]["vulnhunter_finding_id"]],
                "Both independent scans reported a compatible finding instance.",
                "Review the combined evidence before accepting the finding for remediation.",
                [{"score": pair["score"], "reasons": pair["reasons"]}],
            )
        )
    for component in ambiguous:
        decisions.append(
            _decision(
                "ambiguous",
                [
                    native_findings[index]["native_finding_id"]
                    for index in component["native_indexes"]
                ],
                [
                    vh_findings[index]["vulnhunter_finding_id"]
                    for index in component["vulnhunter_indexes"]
                ],
                "Multiple equally plausible semantic matches would make automatic merging lossy.",
                "Use a fresh xhigh adjudication pass and apply remediation-subsumption before merging.",
                [
                    {"score": pair["score"], "reasons": pair["reasons"]}
                    for pair in component["candidate_matches"]
                ],
            )
        )
    for index, finding in enumerate(native_findings):
        if index not in matched_native and index not in ambiguous_native:
            decisions.append(
                _decision(
                    "native_only",
                    [finding["native_finding_id"]],
                    [],
                    "Only Codex Security reported this finding.",
                    "Run independent VulnHunter forward tracing and adversarial falsification.",
                )
            )
    for index, finding in enumerate(vh_findings):
        if index not in matched_vh and index not in ambiguous_vh:
            decisions.append(
                _decision(
                    "vulnhunter_only",
                    [],
                    [finding["vulnhunter_finding_id"]],
                    "Only VulnHunter reported this finding.",
                    "Run independent native validation and attack-path analysis.",
                )
            )

    disposition_order = {
        "consensus": 0,
        "ambiguous": 1,
        "native_only": 2,
        "vulnhunter_only": 3,
    }
    decisions.sort(
        key=lambda item: (
            disposition_order[item["disposition"]],
            item["native_finding_ids"],
            item["vulnhunter_finding_ids"],
        )
    )
    for index, item in enumerate(decisions, start=1):
        item["decision_id"] = f"HYB-{index:03d}"

    native_complete = (
        native["coverage"].get("completeness") == "complete"
        and len(native["coverage"].get("deferred", [])) == 0
    )
    vh_complete = (
        vh.get("completion_state") == "complete"
        and vh.get("deferred_inputs") == 0
        and vh.get("source_unchanged") is not False
    )
    unresolved = sum(1 for item in decisions if item["disposition"] != "consensus")
    coverage_gate = {
        "native_complete": native_complete,
        "vulnhunter_complete": vh_complete,
        "independence_proven": independence_status == "proven",
        "target_alignment": alignment,
        "unresolved_decisions": unresolved,
        "reconciliation_complete": (
            native_complete
            and vh_complete
            and independence_status == "proven"
            and alignment["sufficient_for_final_consensus"]
            and unresolved == 0
        ),
    }
    coverage_gate["clean_scan_claim_allowed"] = (
        coverage_gate["reconciliation_complete"]
        and not native_findings
        and not vh_findings
    )

    summary = {
        "native_findings": len(native_findings),
        "vulnhunter_findings": len(vh_findings),
        "consensus": sum(1 for item in decisions if item["disposition"] == "consensus"),
        "ambiguous": sum(1 for item in decisions if item["disposition"] == "ambiguous"),
        "native_only": sum(
            1 for item in decisions if item["disposition"] == "native_only"
        ),
        "vulnhunter_only": sum(
            1 for item in decisions if item["disposition"] == "vulnhunter_only"
        ),
    }
    return {
        "schema_version": "0.1.0",
        "inputs": {
            "independence_status": independence_status,
            "native": {
                "scan_id": native["source"]["scan_id"],
                "scan_dir": native["source"]["scan_dir"],
                "manifest_sha256": native["source"]["manifest_sha256"],
                "producer": native["source"]["producer"],
            },
            "vulnhunter": {
                "scan_id": vh["scan_id"],
                "scan_dir": vh["scan_dir"],
            },
        },
        "summary": summary,
        "coverage_gate": coverage_gate,
        "decisions": decisions,
    }


def _cell(value: Any) -> str:
    if isinstance(value, list):
        value = ", ".join(str(item) for item in value) if value else "—"
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_report(result: dict[str, Any]) -> str:
    summary = result["summary"]
    gate = result["coverage_gate"]
    lines = [
        "# VulnHunter Hybrid Security Reconciliation",
        "",
        "## Scan inputs",
        "",
        f"- Native scan: `{result['inputs']['native']['scan_id']}`",
        f"- VulnHunter scan: `{result['inputs']['vulnhunter']['scan_id']}`",
        f"- Target alignment: `{gate['target_alignment']['status']}`",
        f"- Discovery independence: `{result['inputs']['independence_status']}`",
        "",
        "## Summary",
        "",
        "| Native | VulnHunter | Consensus | Ambiguous | Native only | VulnHunter only |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| {summary['native_findings']} | {summary['vulnhunter_findings']} | "
            f"{summary['consensus']} | {summary['ambiguous']} | {summary['native_only']} | "
            f"{summary['vulnhunter_only']} |"
        ),
        "",
        "## Coverage gate",
        "",
        f"- Native coverage complete: `{str(gate['native_complete']).lower()}`",
        f"- VulnHunter coverage complete: `{str(gate['vulnhunter_complete']).lower()}`",
        f"- Discovery independence proven: `{str(gate['independence_proven']).lower()}`",
        f"- Reconciliation complete: `{str(gate['reconciliation_complete']).lower()}`",
        f"- Clean-scan claim allowed: `{str(gate['clean_scan_claim_allowed']).lower()}`",
        "",
        "## Decisions",
        "",
        "| ID | Disposition | Native finding | VulnHunter finding | Required next step |",
        "| --- | --- | --- | --- | --- |",
    ]
    for decision in result["decisions"]:
        lines.append(
            "| "
            + " | ".join(
                _cell(value)
                for value in (
                    decision["decision_id"],
                    decision["disposition"],
                    decision["native_finding_ids"],
                    decision["vulnhunter_finding_ids"],
                    decision["required_next_step"],
                )
            )
            + " |"
        )
    if not result["decisions"]:
        lines.append("| — | no findings | — | — | No finding adjudication required. |")
    lines.extend(
        [
            "",
            "## Interpretation",
            "",
            "This report is a derived reconciliation record. It does not modify or replace either source scan.",
            "A consensus match is a conservative evidence correlation, not automatic permission to remediate.",
            "One-sided and ambiguous decisions remain open until the required independent pass is complete.",
            "",
        ]
    )
    return "\n".join(lines)


def write_bundle(
    native_scan_dir: str | Path,
    vh_scan_dir: str | Path,
    output_value: str | Path,
    *,
    independence_status: str = "unproven",
) -> dict[str, Any]:
    native = import_native_scan(native_scan_dir)
    vh = _load_vulnhunter_scan(vh_scan_dir)
    result = reconcile(native, vh, independence_status=independence_status)
    output_dir = Path(output_value).expanduser().resolve()
    if output_dir.exists():
        raise ReconciliationError(f"output directory already exists: {output_dir}")
    output_dir.mkdir(parents=True)
    (output_dir / "native-snapshot.json").write_text(
        json.dumps(native, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output_dir / "reconciliation.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output_dir / "report.md").write_text(render_report(result), encoding="utf-8")
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "native_scan_dir", help="Completed Codex Security scan directory"
    )
    parser.add_argument(
        "vulnhunter_scan_dir", help="Completed VulnHunter scan directory"
    )
    parser.add_argument("--out-dir", required=True, help="New hybrid output directory")
    parser.add_argument(
        "--independence-status",
        choices=("proven", "unproven"),
        default="unproven",
        help="Use proven only for isolated discovery passes; defaults to unproven",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = write_bundle(
            args.native_scan_dir,
            args.vulnhunter_scan_dir,
            args.out_dir,
            independence_status=args.independence_status,
        )
    except (NativeScanError, ReconciliationError, OSError) as exc:
        print(f"reconcile_scans: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "out_dir": str(Path(args.out_dir).expanduser().resolve()),
                **result["summary"],
                "reconciliation_complete": result["coverage_gate"][
                    "reconciliation_complete"
                ],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
