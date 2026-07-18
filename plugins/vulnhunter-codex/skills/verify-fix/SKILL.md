---
name: verify-fix
description: Independently verify whether a specific VulnHunter finding is fixed in a supplied checkout using read-only source inspection and evidence-based verdicts. Use after remediation, on a fix branch or pull request, or when the user asks whether a vulnerability fix is complete. Do not implement or repair the fix.
---

# Independently verify a fix

Use a fresh verification context that did not implement the fix. Read
`references/verdicts.md` completely before analysis. Inspect the target checkout
without editing production source. The orchestrator may write only the verdict
artifact outside the target source tree.

## Workflow

1. Resolve the finding, original report revision, fixed checkout revision, and
   any additional trusted source roots.
2. Extract the original attacker-controlled source, sink, exploit path, security
   invariant, PoC, test, and proposed fix without adopting the fixer's claims.
3. Locate the corresponding current code. Verify every original path and search
   for equivalent alternate paths or root-cause instances.
4. Decide whether the vulnerable capability is blocked, the intended behavior
   remains, and the regression test meaningfully covers the exploit.
5. Do not run target code or network operations unless the user separately
   authorizes safe test execution. Static verification must label unexecuted
   evidence clearly.
6. Emit one schema-shaped verdict: `fixed`, `not_fixed`, or `inconclusive`, with
   file/line evidence, counterevidence, test status, and limitations.

Never turn verification into remediation. If the fix is incomplete, explain
the exact bypass or proof gap and stop.
