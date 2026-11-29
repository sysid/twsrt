# ADR 0011: Credentials are declared once and enforced per target by feature

- **Status:** Accepted
- **Date:** 2026-11-29
- **Deciders:** Tom
- **Implementation:** `src/twsrt/lib/schema.py` (`credentials.envVars`), `compile.py` (merge and
  inject-host checks), `capabilities.py` (matrix), generators `srt.py`, `claude.py`, `codex.py`,
  `copilot.py`, `copilot_jetbrains.py`; `src/twsrt/lib/probe.py` (credential probes)
- **Related:** design `thoughts/designs/2026-11-29-vendor-neutral-core.md` MD11–MD15, FR-080–FR-162;
  `doc/REFERENCE.md` → "Credential features"; `SECURITY_CONCEPT.md` → "Credentials"; ADR 0012

## Context

Secrets in environment variables (API tokens) reach every process an agent starts. The targets
differ widely: srt and Claude can remove a variable or replace it with a placeholder that a
TLS-terminating proxy substitutes at named hosts; Copilot CLI removes variables with a flag and
masks them natively; Codex can only exclude variables from shell environments; JetBrains can do
neither. Masking also depends on vendor maturity that changes faster than policy intent: Claude
≤ 2.1.332 drops the termination scope, and srt and Copilot substitution is not yet proven on the
corporate network.

## Decision

1. **Declaration in the policy, keyed by name** (MD9):
   `credentials.envVars.<NAME> = {"mode": "deny"}` or
   `{"mode": "mask", "injectHosts": [...]}`. Equal declarations in several fragments merge;
   differing ones fail. Every inject host must be allowed by `network.allow`.
2. **Features per target in `config.toml`** (MD11): `[credential_features]` selects `deny`,
   `mask` and `tls-terminate` per target, validated against a capability matrix that is the one
   record of vendor capability. Defaults are `deny`; JetBrains has none.
3. **Never the real value** (MD13): a mask entry on a target without `mask` becomes `deny`
   (`lossy-safe`); without `deny` either it stays visible, a `lossy-unsafe` finding that refuses
   generation unless accepted.
4. **Termination is derived, never written** (MD14): with `tls-terminate`, twsrt emits
   `excludeDomains` = every allowed host overlapping no inject host. No schema or extension key
   sets `excludeDomains`; `extensions.srt` may supply only the CA settings (`caCertPath`,
   `caKeyPath`, `extraCaCertPaths`), merged in while termination is rendered. srt 0.0.83
   refuses masked variables without `network.tlsTerminate`, so srt `mask` requires
   `tls-terminate` (design revision 8).
5. **Ownership** (MD15): Claude owns `sandbox.credentials.envVars` and, under (4),
   `sandbox.network.tlsTerminate`; Copilot denies via `--secret-env-vars` and masks via
   `sandbox.credentials.envVars`, never both for one variable; Codex owns the set of `"exclude"`
   entries in `shell_environment_policy.filters` and refuses legacy `exclude`/`include_only`.
6. **Experimental cells** (srt and Copilot `mask`) work and add an `approx` finding until their
   success criteria pass (SC-005, SC-006).
7. **Probes for srt**: `twsrt test` checks that a denied variable is unset in the sandbox and a
   masked one carries the `fake_value_` placeholder, without ever reading a value into output.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Features per credential in fragments | Mixes vendor maturity into policy intent; every fragment changes when a vendor ships a fix |
| srt's list form (`[{name, mode}]`) as the schema | Needs dedup-by-name rules; Copilot's native form is keyed |
| Hand-written `excludeDomains` | Drifts from the allowlist; a new allowed host would be terminated silently |
| Masking through Claude's own engine today | Claude ≤ 2.1.332 terminates every host (P1); `deny` only until upstream fixes the scope |

## Consequences

**Positive**

- One declaration per secret; a vendor gaining a capability is a matrix cell plus a generator
  branch, never a schema change.
- A masked secret cannot reach an agent as its real value through any fallback (property test
  over all feature combinations).

**Negative**

- Masking at an inject host that stores request bodies (Jira, Confluence) lets an agent post the
  placeholder and read the real value back (U12): mask only read-only tokens there.
- Terminated hosts are dialed directly, bypassing `HTTPS_PROXY` (reported as a finding).
- JetBrains cannot protect variables at all; each declared variable must be accepted explicitly.
