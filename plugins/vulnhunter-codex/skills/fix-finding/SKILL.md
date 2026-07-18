---
name: fix-finding
description: Remediate one accepted VulnHunter security finding using test-driven development, bounded code changes, regression checks, and reviewable delivery. Use when the user selects a specific finding from a VulnHunter report and asks Codex to fix it. Do not use for bulk fixing, unaccepted findings, or speculative hardening.
---

# Fix one accepted finding

Work on exactly one finding per invocation. Require a finding identifier or
finding file and the target repository. Read `references/remediation.md`
completely before editing code.

## Workflow

1. Confirm the finding, target revision, affected files, and expected security
   invariant. Inspect `git status` and preserve unrelated user changes.
2. Revalidate the original source-to-sink path against current code. Stop if the
   finding is stale, unproven, or already fixed and report the evidence.
3. Create the smallest safe reproduction or regression test. Demonstrate RED:
   the test must fail for the vulnerable behavior for the expected reason.
4. Plan a root-cause fix that removes the vulnerability class rather than one
   payload. Include compatibility and residual-risk considerations.
5. Implement the bounded change. Do not refactor unrelated code.
6. Demonstrate GREEN with the security test, focused tests, and the repository's
   relevant broader checks. Record commands and outcomes.
7. Run an independent review pass for bypasses, alternate call paths, severity
   masking, and incomplete instances. Repair and rerun tests when needed.
8. Summarize changed files, proof, residual risk, and validation. Commit, push,
   open a PR, or create external issues only when the user explicitly requests
   that delivery action.

If a trustworthy RED test cannot be produced, stop before implementation unless
the user explicitly accepts a static-only proof and the report records that
limitation. Never claim verification from a test that did not exercise the
vulnerable path.
