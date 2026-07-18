---
name: hybrid-security-scan
description: Reconcile an independently completed OpenAI Codex Security scan with a completed VulnHunter attacker-first scan of the same authorized source revision. Use for maximum-assurance security review, cross-scanner consensus, disagreement adjudication, native-only or VulnHunter-only finding follow-up, or requests to combine Codex Security with VulnHunter. Do not use when either scan is incomplete or targets a different revision.
---

# Run a hybrid security reconciliation

Treat Codex Security as an optional companion, not bundled source. Never copy,
modify, or repackage its proprietary plugin files. Preserve both source scan
directories and write only a derived hybrid bundle.

## Preconditions

- Confirm the repository is owned by the user or authorized for assessment.
- Require a completed `$codex-security:security-scan` directory and a completed
  `$vulnhunter-codex:security-scan` directory for the same source revision.
- Prefer scans produced independently in fresh tasks. Do not expose one scan's
  candidate content to the other discovery pass.
- Use `gpt-5.6-sol` with `high` reasoning for discovery and `xhigh` only for
  unresolved adjudication.
- Default both scans to static, non-executing review. Dynamic validation needs
  separate explicit authorization.

If Codex Security is unavailable, report the optional dependency and the exact
install command `codex plugin add codex-security@openai-curated`. Do not install
it silently from inside this skill.

## Acquire independent inputs

When both completed scan directories are supplied, proceed without rerunning
either scan.

When a scan is missing and isolated subagents are available, give one fresh
worker only the authorized target and `$codex-security:security-scan`, and a
different fresh worker only the target and `$vulnhunter-codex:security-scan`.
Require each worker to return its exact completed scan directory. Do not provide
either worker with the other scan's findings, confidence, report, or candidate
files. If isolated execution is unavailable, ask for separately completed scan
directories or record that discovery independence is unproven.

Do not invoke Codex Security's deep scan by default. Reserve it for an explicit
maximum-recall request because it is materially more expensive and requires
delegated workers.

## Reconcile

Read `references/hybrid-contract.md` before interpreting results. Resolve a
verified Python 3.12-or-newer executable using the same rules as
`$vulnhunter-codex:security-scan`, then run:

```text
<python> scripts/reconcile_scans.py <native_scan_dir> <vulnhunter_scan_dir> --out-dir <new_hybrid_dir> --independence-status <proven|unproven>
```

Choose a new directory beneath `<target>/.vulnhunter/hybrid/` unless the user
provides another output root. Never overwrite an existing hybrid directory.
Use `proven` only when the scans were produced in isolated fresh tasks or
workers without candidate leakage. Otherwise use `unproven`, including when
the user cannot establish discovery provenance.

The script must succeed before claiming reconciliation. It verifies the native
canonical artifact hashes, scan IDs, source revision alignment, VulnHunter
counts, conservative finding matches, and coverage gates. It writes:

- `native-snapshot.json`, a normalized immutable-source receipt;
- `reconciliation.json`, the machine-readable decision record; and
- `report.md`, the readable hybrid entry point.

## Adjudicate open decisions

- `consensus`: review combined evidence; do not patch automatically.
- `native_only`: run fresh VulnHunter forward tracing and falsification.
- `vulnhunter_only`: run fresh native validation and attack-path analysis.
- `ambiguous`: use a fresh `gpt-5.6-sol` xhigh pass. Merge only when one
  remediation closes every upstream source/control/sink instance.

Never match findings by title or CWE alone. Preserve distinct independently
attackable instances even when they share a vulnerability family.

After adjudication, update only a new derived reconciliation bundle; do not
edit either source scan. A clean-scan claim is allowed only when both scans have
complete coverage, the target alignment is proven, neither scan has findings,
and no decision remains open.

## Final response

Link the hybrid `report.md`, summarize consensus and open decisions, state the
coverage gate, and disclose any missing independence, dirty-worktree, deferred,
or snapshot-alignment limitation. Recommend remediation only for accepted
findings after human review.
