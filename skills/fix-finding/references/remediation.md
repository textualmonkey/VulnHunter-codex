# Remediation contract

Remediate one accepted finding without broadening scope.

1. Reconstruct the exact vulnerable path from current production source.
2. Add a security regression test that fails before the fix for the expected
   security reason. Avoid tests that merely assert implementation details.
3. Fix the root security invariant at the narrowest durable control boundary.
4. Search for sibling instances of the same root cause and report them; do not
   silently expand the patch to separate findings.
5. Run the new test, focused component tests, and relevant repository checks.
6. Review for bypass encodings, alternate entry points, state races, tenant or
   identity substitution, error-path failures, and compatibility regressions.

Record RED and GREEN commands and outcomes. A test first written after the fix
does not prove RED unless it is demonstrated against vulnerable behavior.
