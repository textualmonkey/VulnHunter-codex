# Scan artifact contract

Keep every artifact under the `results_dir` produced by `prepare_scan.py`.

```text
results_dir/
├── scan-metadata.json
├── report.md
├── scan-manifest.json
├── coverage.json
├── findings.json
├── recon.md
├── work/
├── findings/
├── poc/
└── exploit_tests/
```

## Required top-level files

- `scan-metadata.json`: immutable target path, repository URL, branch, commit,
  scan ID, mode, and creation time.
- `report.md`: readable entry point with target, executive summary, coverage,
  findings, potentials, code quality, deferred work, and limitations.
- `scan-manifest.json`: completion state, phase outcomes, worker coverage, model
  guidance used, artifact paths, and counts.
- `coverage.json`: every numbered input and its `safe`, `candidate`, `potential`,
  or `deferred` disposition, plus reviewed and excluded surfaces.
- `findings.json`: array of reportable findings. Use an empty array for a clean scan.

## Finding requirements

Assign one stable `VULN-NNN` identifier per distinct vulnerable sink location.
Each `findings/VULN-NNN.md` and JSON record must include:

- title, CWE, severity, and confidence;
- attacker model and prerequisites;
- entry point and attacker-controlled source;
- complete source-to-sink path with repository-relative file and line evidence;
- failed security control and exploit impact;
- falsification attempts and why the finding survived;
- PoC or safe reproduction guidance and its execution status;
- root-cause remediation strategy; and
- uncertainty, residual risk, and related instances.

Do not merge separate sink locations merely because they share a root cause.
Do deduplicate multiple traces that reach the same sink location.

## Completion checks

- Every input in reconnaissance appears in `coverage.json` exactly once.
- Every reportable finding has both a JSON record and Markdown report.
- Counts agree across `report.md`, `scan-manifest.json`, `coverage.json`, and
  `findings.json`.
- Failed workers and unreviewed surfaces appear as deferred coverage.
- No production source file was created, edited, or deleted by the scan.
