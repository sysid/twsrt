# ADR 0013: Granted repositories keep their git control files write-denied

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** Tom
- **Implementation:** `src/twsrt/lib/compile.py` `_protect_granted_repositories`;
  `src/twsrt/lib/fidelity.py` `posture-nested-git-hooks`, emitted by `claude.py`, `srt.py`,
  `codex.py` and `copilot_sandbox.py`
- **Amended:** 2026-12-29: Codex 0.178.0 and later protects the `.git` of a writable root inside
  another one (blocked with 0.180.0, writable with 0.172.0). The statements below about such
  roots hold for older versions
- **Related:** ADR 0001 (implied write denies), ADR 0008 (policy files write-denied);
  control `posture.persistence-paths` ([REFERENCE: Controls](../REFERENCE.md#controls));
  `SECURITY_CONCEPT.md` §3.4, §7.4, §7.7

## Context

Claude Code and Copilot CLI make `.git/config` and `.git/hooks` read-only in the session's
repository, the git root of the launch directory. A write grant on any other repository leaves
both writable (verified on Claude Code 2.1.337 and Copilot 1.0.121, macOS):

```
write.allow ~/work/other ──► sandboxed command writes ~/work/other/.git/hooks/pre-commit
                         ──► the user's next `git commit` there runs it, outside any sandbox
```

A hook is code the user runs later, unsandboxed: a write grant on a repository is an execution
grant.

srt, which Claude Code runs on, goes further below the launch directory: it write-denies
`**/.git/hooks/**` and `**/.git/config` below its cwd, on macOS by pattern at any depth, also for
repositories created later (verified with srt 0.0.83 on macOS), on Linux
by a scan at launch that reaches repositories one directory down (source only,
`linuxGetMandatoryDenyPaths`). Below a write grant outside the launch directory it denies
nothing, and its denies are anchored at its cwd, not at the git root: launched in a subdirectory
of a granted repository, srt leaves that repository's own `.git/config` and `.git/hooks` writable
(same srt 0.0.83 probe). Claude Code 2.1.337 bundles the same code; whether it adds a git-root
deny is not probed.

Codex makes all of `.git` read-only, but only directly under each writable root
(verified with codex 0.172.0 on macOS). A granted repository is its own
writable root and keeps its `.git`; a repository below the launch directory or a grant does not,
and neither does a repository inside another writable root: a workspace under `$TMPDIR`, itself a
`:workspace` root, had its top-level `.git/hooks` written.

Probes verified the fix for Claude Code and Copilot: a `denyWrite` (Claude Code) or
`readonlyPaths` (Copilot) entry for the granted repository's `.git/config` and `.git/hooks` beats
the grant, and the rest of `.git` stays writable, so commits keep working.

## Decision

1. **A compile-time rule**, next to ADR 0001 and ADR 0008: for every absolute or `~` literal
   `write.allow` entry `P`, also spelled `P/**` (srt and Copilot read it as `P`, FR-003), add
   `P/.git/config` and `P/.git/hooks` to `write.deny`. The entries are in `policy.json` and reach
   every target through the existing write-deny translation.
2. **Only entries that exist at generate time.** Claude Code's sandbox engine (srt) on Linux
   leaves a 0-byte read-only placeholder for every missing write deny (Claude Code sandboxing
   docs, "0-byte read-only files"); emitting `P/.git/config` for a grant that is no repository
   would turn `/tmp` or `~/.gradle` into a broken git repository. `compile_policy` takes the
   check as `existing` (the disk by default) so tests can state what exists. Only absence counts
   as missing: an entry twsrt cannot check (EPERM inside an agent sandbox, macOS privacy
   controls) fails compilation rather than leaving the repository open without a word.
3. **A symlinked entry is also denied at its real path**, like the policy files (ADR 0008,
   §7.4): srt keeps the link spelling, Seatbelt matches the real path, so `/tmp/repo` alone would
   deny nothing on macOS. `compile_policy` takes the resolution as `resolve` (`realpath` by
   default). A real path that is no literal rule (`[`, `*`, `?` or `$` in a name on disk) fails
   compilation: as a rule it would turn into a glob or be rejected as variable expansion.
4. **Relative and glob grants add nothing.** `.` is the session's repository, which the agents
   protect themselves; any other relative grant anchors at a launch directory unknown at compile
   time; a glob cannot name a repository.
5. **An explicit grant wins.** An entry equal to a `write.allow` entry, after expanding `~` and
   dropping a trailing `/` or `/**`, is not added, by its spelling or by its real path: the user
   granted it on purpose.
6. **The rest is a posture finding**, `posture-nested-git-hooks` (`unsupported`, never refuses).
   Claude and Codex report it on every run: both always write the launch directory, whose own
   repository keeps the gaps below. srt reports it when the policy has a write grant, Copilot CLI
   and Copilot in JetBrains when the policy makes a directory writable; their launch directory is
   writable only through `.`. Each engine gets its own text: srt and Claude Code name what srt
   protects below the launch directory. Still writable:
   - repositories below a write grant;
   - repositories below the launch directory (Copilot, Codex; srt and Claude Code on Linux beyond
     one directory down or created after launch);
   - a repository granted by a relative path other than `.`;
   - a `.git/hooks` created after `generate` in a granted repository;
   - submodule git directories, `.git/modules/<name>/{config,hooks}` (Claude Code, srt,
     Copilot);
   - the session's repository when it lies inside another writable root, such as `/tmp` or
     `$TMPDIR` (Codex);
   - a bare repository, whose `config` and `hooks` lie directly in it;
   - `.git/commondir` and a linked worktree's `.git` file (Claude Code, srt, Copilot; srt on
     Linux denies the launch directory's own `.git` file; the worktree file not probed for Codex):
     both point git at another git directory, whose `config` and `hooks` git then uses
     (gitrepository-layout(5), not probed);
   - a `core.hooksPath` directory.

## Consequences

- Compilation reads the disk once more, like the policy-file denies (ADR 0008) and Copilot glob
  snapshots: existence and real path. A repository cloned below a grant, or a grant that becomes a
  repository, after `generate` stays open until the next `generate -w`; `twsrt diff` then reports
  the difference.
- `twsrt test` probes the new entries like every write deny: an append-open that writes nothing
  on `.git/config`, a temporary file removed after the run in `.git/hooks`.
- Whether JetBrains leaves a granted repository's `.git/config` and `.git/hooks` writable is
  not probed; it gets the same entries and the same finding.
- For srt launched in a subdirectory of a repository, this rule is the only protection of the
  repository's own `.git`: srt can write the root only through an explicit grant, which the rule
  covers, or through a parent grant, which the finding reports.
- srt's behaviour on Linux and Claude Code's bundled copy rest on source, not on a probe.
- Codex receives the entries as read rules. Usually redundant, since Codex protects a granted
  repository's `.git` itself; for a granted repository inside another writable root (`$TMPDIR`),
  where Codex lifts that protection, they are the only one left. Not probed.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Emit the entries for every grant, without looking at the disk | Deterministic, but on Linux srt leaves `.git/config` placeholders in every non-repository grant |
| Deny `P/**/.git/hooks` as a glob to cover repositories below a grant | Copilot ignores globs in `readonlyPaths`: `lossy-unsafe`, so every run with a directory grant would be refused; srt drops write globs on Linux |
| Enumerate repositories below each grant | A walk of `~/dev` per compile; ADR 0009 already rejected repository enumeration |
| Per-generator rule (Claude and Copilot only) | Two places, and the rule would not be visible in `policy.json` |
| Also deny the `core.hooksPath` directory | twsrt cannot read a repository's git config portably; not probed |
| Also deny `P/.git/modules` | It holds each submodule's objects and refs too: `git submodule update` would fail. Documented in the finding instead |
| Also deny `P/.git/commondir`, a worktree's `.git` file, and `P/config`, `P/hooks` of a bare repository | Each entry closes one redirection while `core.hooksPath` keeps the class open, and bare detection is a heuristic. Documented in the finding instead |
