# Attacker-first scan methodology

## Scope

Audit first-party production source and security-relevant deployment
configuration. Exclude tests, examples, generated code, vendored dependencies,
ordinary build files, documentation, and prior scan artifacts except when they
are needed to understand a production security boundary.

## Reconnaissance

Inventory all attacker-controllable inputs before searching for vulnerabilities:

- HTTP paths, queries, headers, cookies, bodies, multipart files, and WebSockets;
- RPC, GraphQL, message-queue, event, and webhook payloads;
- CLI arguments or files when an untrusted caller can supply them;
- environment or configuration values crossing a tenant or privilege boundary;
- database, cache, or queue values previously written from an attacker source;
- identity, tenant, resource, role, and authorization-scope parameters; and
- attacker-selected outbound origins whose responses become tainted.

Record entry point, variable, type, authentication state, trust boundary,
initial validation, and every production use. Partition by shared entry point
and infrastructure rather than arbitrary file counts.

## Forward tracing

For every input:

1. Read the entry point and enumerate all uses.
2. Follow assignments and function calls across files. Trace through routers,
   middleware, factories, callbacks, strategy tables, and dynamic dispatch.
3. At outbound calls, inspect every security-relevant argument, especially
   tenant, resource, authorization, wildcard, and credential parameters.
4. Exhaust branches and early returns. A safe branch does not clear an unsafe one.
5. Follow writes through stores and queues to all readers.
6. When input controls an outbound origin, treat the response as attacker data
   and continue tracing it into rendering, navigation, parsing, and storage.
7. Trace API responses through mappers to enumerate sensitive fields returned
   to the caller.
8. At a sink, inspect the actual production implementation and all callers.

Evaluate injection, path traversal, SSRF, XSS, redirects, deserialization,
file upload, authentication and authorization bypass, IDOR, CSRF, confused
deputy, tenant isolation, rate limiting, races, resource exhaustion, secrets,
cryptography, and sensitive-data exposure as applicable to the stack.

## Evidence gates

A reportable finding must pass all gates:

1. **Attacker control:** the attacker can supply or materially influence the source.
2. **Reachability:** the recorded production path reaches the sink under realistic conditions.
3. **Control failure:** validation, encoding, authorization, isolation, or another
   security control does not block the path.
4. **New capability:** exploitation grants a meaningful capability or impact the
   attacker did not already possess.
5. **Reproducibility:** a safe executable test, static PoC, or explicit proof
   argument demonstrates the issue.

When a premise is missing, classify the item as potential or inconclusive and
name the missing proof. Patterns without an exploitable path are code quality,
not vulnerabilities.

## Falsification

Independently attempt to disprove each candidate. Re-read cited lines, search
for upstream and downstream guards, verify deployment assumptions, inspect
alternate callers, and construct counterexamples. Reject candidates that depend
on unsupported configuration, impossible state, already-owned capability,
test-only code, or a control that actually fails closed.

## Safety

Prefer static proofs. Never target third-party systems, exfiltrate data, persist
access, evade controls, or execute destructive payloads. Dynamic reproduction
requires explicit user authorization, trusted local code, bounded targets, and
a clear rollback plan.
