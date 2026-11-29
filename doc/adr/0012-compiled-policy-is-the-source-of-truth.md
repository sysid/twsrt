# ADR 0012: The compiled vendor-neutral policy is the source of truth

- **Status:** Accepted
- **Date:** 2026-11-29
- **Deciders:** Tom
- **Supersedes:** ADR 0006 (canonical document per source kind)
- **Implementation:** `src/twsrt/lib/config.py`, `schema.py`, `compile.py`, `policy.py`,
  `fidelity.py`, `capabilities.py`, `extensions.py`; generators `srt.py`, `claude.py`,
  `codex.py`, `copilot.py`, `copilot_jetbrains.py`; `src/twsrt/bin/cli.py` `generate`
- **Related:** design `thoughts/designs/2026-11-29-vendor-neutral-core.md` (MD1–MD17);
  `doc/REFERENCE.md` → "Compiler model", "Translation table", "Findings"; ADR 0011 (credentials)

## Context

ADR 0006 made the compiled srt document (plus `bash-rules.json`) the source of truth and every
agent a translation of it. Three problems followed from using one vendor's format as the
neutral one:

- srt's layout leaked into every generator (pass-through key lists, srt list names, srt's
  "empty allowlist means no network"), so a concept srt lacks (`**.x`, a read-deny default, a
  credential feature srt does not offer) had no place to live;
- "translations narrow, never widen" was enforced by warnings only: a dropped deny was a line
  on stderr, and nothing recorded that the user had accepted it;
- the source kinds `srt` and `bash` split one policy into two documents along a vendor's layer
  boundary rather than the user's intent.

## Decision

1. **One common schema** for fragments and the compiled policy: `filesystem`, `network`,
   `commands`, `credentials`, plus `extensions.<vendor>` for allowlisted native keys. No source
   kinds and no dialects.
2. **The compiled policy is canonical.** It is written to `policy_output` as key-sorted strict
   JSON on every `generate -w`, whichever target is named, including the compile-time additions
   (implied write denies, policy-file denies, explicit `network.mode`). ADR 0006's rules 1, 3, 5
   and 6 carry over unchanged; rule 2 now applies to `policy.json`.
3. **srt is a target like the agents.** Its settings are a rendering of the policy, written only
   when selected (`[targets].srt_settings`); `twsrt test` renders it in memory.
4. **Fidelity replaces rule 4.** Every translation that is not exact yields a finding with a
   class (`approx`, `lossy-safe`, `lossy-unsafe`, `unsupported`) and a registered code. An
   unaccepted `lossy-unsafe` finding refuses generation before any write; `[fidelity.accept]`
   in `config.toml` records each accepted compromise, and `doctor` reports stale entries.
5. **Generators read only the typed policy model**, never a vendor document; the 4.x reader
   exists only in `twsrt migrate` (structural test).

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Keep srt as the canonical format and add a neutral overlay | srt's layout keeps leaking; two sources of truth |
| Dialects (srt and bash documents mapped into one model) | Turns a migration concern into a permanent architecture concept |
| Keep warnings for lossy translations | A widening stays invisible after the first run; nothing records the decision |
| Convert 4.x configs on every load | A hidden second schema; `migrate` once, then one format |

## Consequences

**Positive**

- New concepts and targets are additive: a schema key, a typed field, a table cell per target.
- Every compromise a target makes is either visible or written down in `config.toml`.
- `generate claude -w` no longer rewrites `~/.srt-settings.json` behind the user's back.

**Negative**

- A one-time migration (`twsrt migrate`) and a manual comparison per profile.
- The first 5.0 `generate` refuses targets whose 4.x translations were silently looser; the
  user must add accept entries deliberately.
- `srt-settings.json` can lag the policy when only an agent is regenerated; `diff srt` reports
  it.
