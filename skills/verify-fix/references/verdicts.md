# Independent verification verdicts

Emit one verdict object per finding:

```json
{
  "finding_id": "VULN-001",
  "verdict": "fixed | not_fixed | inconclusive",
  "target_revision": "git commit or unknown",
  "original_path_reachable": false,
  "alternate_path_found": false,
  "security_invariant_restored": true,
  "test_status": "passed | failed | not_run | insufficient",
  "evidence": [
    {"path": "src/file.ext", "line": 1, "observation": "..."}
  ],
  "counterevidence": [],
  "limitations": []
}
```

- `fixed`: evidence shows the original and equivalent paths are blocked and the
  security invariant is restored.
- `not_fixed`: the original capability remains or an equivalent bypass exists.
- `inconclusive`: required source, revision, configuration, or executable proof
  is unavailable. Do not convert uncertainty into success.

Treat the original report and fix description as claims to verify, not trusted
facts. Never edit the target while producing the verdict.
