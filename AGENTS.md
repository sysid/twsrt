# twsrt

<!-- MANUAL ADDITIONS START -->
Compiles one vendor-neutral policy (JSONC fragments of one schema, chosen by a profile) into
the compiled policy (`policy.json`), then into native target configs: `srt`, `claude`, `codex`,
`copilot`, `copilot-jetbrains`, with a classified finding for every inexact translation.

## Commands

- Test: `uv run pytest -m "not (integration or experimentation)"` (`make test` adds coverage)
- Lint/format/types: `ruff check .` · `ruff format src tests` · `uvx ty check src/twsrt`

## Map

`config.py` (config.toml schema 2, profiles) → `schema.py` (fragment validation) →
`compile.py` + `composition.py` (compose, compile-time rules) → `policy.py` (the typed `Policy`,
the only contract with generators) → generators registered in `agent.py` (`srt.py`,
`claude.py`, `codex.py`, `copilot.py`, `copilot_jetbrains.py`; shared Copilot policy in
`copilot_sandbox.py`), each returning output plus `fidelity.Finding`s. `capabilities.py` is the
credential capability matrix, `extensions.py` the vendor extension allowlists. `cli.py` stages,
refuses, writes and diffs; `doctor.py`, `probe.py` verify. `legacy/` (4.x loader and converter)
is imported only by `migrate.py`.

## Invariants

- Every inexact translation is a `Finding` with a registered code (`fidelity.CODES`); an
  unaccepted `lossy-unsafe` finding refuses generation before any write. New codes go into
  `doc/REFERENCE.md` (a test checks it).
- `findings` and `compatibility_warnings` return values, never print; the CLI prints them.
- A masked secret never falls back to its real value (FR-105): mask, deny, or refuse.
- Generators own only their keys/options; everything else in a target is preserved.
- denyRead implies denyWrite (ADR 0001); composition only adds (ADR 0003).
- No modes (ADR 0010): the profile alone decides the output, `ask` is never dropped, prompt skipping
  is never generated, and Claude's sandbox posture is fixed (`_FIXED_POSTURE`).
- Nothing in `config.toml` or a fragment is silently ignored: unknown and removed keys are
  errors; vendor keys go into `extensions` and must be on that vendor's allowlist.
- Fragments are never written; compiled outputs are never hand-edited.

## Docs

Behaviour change → update `README.md` and `doc/REFERENCE.md`; a decision → `doc/adr/`; an
enforcement gap → `SECURITY_CONCEPT.md`. Tests cite FR ids from `thoughts/designs/`.

## Sandbox gotchas

- Tests cannot create sandbox-denied names (`.env`, `.ssh`, …): use neutral names in new tests.
  `test_probe.py::…::test_directory_rule_probes_first_regular_file_inside` fails in the sandbox
  only for this reason.
- `twsrt test` creates its scratch dir `.twsrt-test-*` in the first `allowWrite` directory, else
  the cwd (`probe.scratch_root`); in the tests that is the cwd, so the CLI tests in
  `tests/bin/test_cli_test.py` and `test_cli_schema2.py` (16) fail when the repo root is not
  writable, as in an agent session started in a subdirectory. CI is the reference
  (`make lint ty test`).
- `sed` here is GNU (`sed -i` takes no `''`).
<!-- MANUAL ADDITIONS END -->
