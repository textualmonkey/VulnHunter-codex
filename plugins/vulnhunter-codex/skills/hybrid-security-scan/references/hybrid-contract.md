# Hybrid reconciliation contract

## Inputs and immutability

The native input is a completed Codex Security bundle whose manifest seals its
canonical findings and coverage documents with SHA-256. The VulnHunter input is
a completed scan bundle that passes its own artifact validator. Treat both as
immutable evidence sources.

The bridge is Apache-licensed original code. It may consume documented scan
outputs, but it must not copy, modify, vendor, or redistribute the proprietary
Codex Security plugin, prompts, schemas, scripts, assets, or application code.

## Target alignment

Require equal known Git revisions. A matching revision is insufficient for a
dirty VulnHunter worktree because the two tools may have reviewed different
uncommitted content. Classify missing revisions or dirty state as unproven and
do not issue final consensus or clean-scan claims.

## Conservative matching

An automatic consensus match requires:

1. overlapping repository-relative source locations; and
2. either a shared CWE or at least two meaningful shared vulnerability terms.

Use mutual unique-best matching. If one result can match multiple findings at
the same score, retain the group as `ambiguous`. Titles, CWE values, severity,
or confidence labels alone never establish identity.

Apply remediation subsumption during human or xhigh adjudication: merge only
when repairing the merged root cause also repairs every upstream finding. Keep
separate sinks, routes, operations, controls, or attacker-triggerable instances
separate when one remediation would leave another exploitable.

## Decision states

- `consensus`: both scanners independently reported one compatible instance.
- `native_only`: requires VulnHunter forward tracing and falsification.
- `vulnhunter_only`: requires native validation and attack-path analysis.
- `ambiguous`: requires fresh evidence-based adjudication.

Consensus is correlation, not permission to patch. One-sided and ambiguous
states are unresolved rather than false positives.

## Coverage gates

Reconciliation is complete only when:

- native coverage is `complete` with no deferred units;
- VulnHunter is complete with no deferred inputs and no detected source change;
- independent discovery provenance is proven;
- target alignment is proven; and
- every finding is in an unambiguous consensus pair.

A clean-scan claim additionally requires zero findings in both scans. Complete
reconciliation with reportable consensus findings is not a clean scan.

## Derived bundle

Write a new directory containing `native-snapshot.json`,
`reconciliation.json`, and `report.md`. Record the source scan IDs, producer
version, native manifest hash, coverage gates, matching evidence, decisions,
and required next steps. Never rewrite or reseal a source bundle.
