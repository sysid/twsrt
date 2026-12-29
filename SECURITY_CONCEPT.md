# Security Concept

This document explains **why** twsrt is built the way it is: what it defends against, which
principles follow, and where its protection ends. The
[wiki](https://github.com/sysid/twsrt/wiki) introduces the concepts and terms; how to use twsrt is
in the [README](README.md); exact translations and mechanics are in
[doc/REFERENCE.md](doc/REFERENCE.md).

## 1. Summary

AI coding agents (Claude Code, Codex, Copilot CLI, Copilot in JetBrains) work with broad access
to the developer's files, network and shell, and each has its own permission model and
configuration format. Maintaining security rules per agent invites drift and gaps.

twsrt keeps one vendor-neutral policy, written as JSONC fragments and selected by a profile,
compiles it into one **compiled policy** (`policy.json`), and translates that into the native
configuration of each target: srt and the four agents. Every rule a target cannot express exactly
is reported as a classified **finding**; a translation looser than the policy is refused unless
accepted in `config.toml` (§3.6).

Combined with a kernel sandbox (srt, or the agent's native sandbox) this gives **defense in
depth**: the kernel confines every spawned command, the agent's permission engine checks every
tool call. Neither layer alone is sufficient (§3.1).
What stays open is listed in §4.

**Key invariant.** The selected profile's fragments and the rules the compiler adds (§3.4)
determine the compiled policy. The compiled policy, the `[targets]` you configure and their
`[credential_features]` determine each target's output; `[fidelity.accept]` only decides whether it
is written. `generate` never writes a fragment; the compiled policy and the sections twsrt owns in
target files are generated, never hand-edited.

## 2. Threat model

The threat is the agent itself, acting on malicious, hallucinated or overly broad instructions:

- **Prompt injection**: instructions hidden in code comments, READMEs, issues or fetched web
  content redirect the agent.
- **Hallucinated commands**: plausible but dangerous commands (`rm` to "clean up", `curl` to
  "check" a URL).
- **Overly broad tool use**: correct tools on sensitive targets (reading credential files to
  "understand the project").

| Threat | Severity | Defense | Remaining gap |
|---|---|---|---|
| Reads `~/.aws/credentials` or a token from its environment | Critical | Commands: the kernel blocks the read in every target. Tokens: removed or masked (§7.6) | Built-in tools are checked by the agent only (§7.2); JetBrains removes no variable |
| Runs a destructive command (`rm -rf /`, `git push --force`) or escalates (`sudo`) | Critical | `commands.deny`: Claude, Copilot CLI (needs `copilot_output`), Codex (needs `codex_rules`) | Codex rules cover out-of-sandbox requests only; JetBrains has no command rules |
| Sends data to an unauthorized host | High | Commands: the proxy blocks every host outside `network.allow`. Built-in fetch: Claude `WebFetch` and Copilot CLI URL rules | JetBrains has no URL rules; Codex's web search runs outside the sandbox (§7.2) |
| Writes a secret file (`.env`, `*.pem`, `authorized_keys`) | High | Write allowlist, plus an implied write deny for every read deny (§3.4) | Globs on Linux (§7.1); globs and relative paths Copilot cannot express |
| Installs a malicious package without approval | High | `commands.ask` | Copilot CLI has no ask tier, so the rule becomes a deny; JetBrains has no command rules |
| Tampers with configuration: git hooks, CI files, its own settings, the twsrt policy | Medium | Policy files and granted repositories' git control files write-denied (§3.4) | Other repositories the agent can write (§7.7); rule files under a broad grant (§7.1) |
| A rule silently stops working (drift, symlink, vendor upgrade) | — | `diff`, `test`, `doctor` (§6) | `test` probes srt only |

Where a target can only express a rule more loosely, the `lossy-unsafe` finding refuses the run
unless you accept it (§3.6). §4 lists the gaps, including those no finding reports.

Assume the agent will occasionally act outside its intended scope, through injection or mistake.

The policy serves seven objectives. Each control twsrt compiles names the objectives it serves
([REFERENCE: Controls](doc/REFERENCE.md#controls)):

| Objective | Meaning |
|---|---|
| O1 | Secrets (credential files, tokens in the environment) are not readable |
| O2 | Nothing leaves over the network except to allowed hosts |
| O3 | Nothing is planted that later runs unsandboxed: git hooks, shell startup files, agent configuration |
| O4 | The agent cannot loosen the policy it runs under |
| O5 | No damage outside the workspace and the granted paths |
| O6 | No silent degradation: the sandbox is not off, not fail-open, has no escape hatch, and does not drift from the policy |
| O7 | No lateral access through OS services: keychain, sockets, IPC |

## 3. Security principles

### 3.1 Defense in depth

The two layers cover different things:

```
┌──────────────────────────────────────────────────────────────────┐
│ Layer 2: agent permissions (the agent's own engine, userspace)   │
│   Claude: Read/Edit/Bash/WebFetch rules (every tool)             │
│   Codex:  forbidden rules for out-of-sandbox requests            │
│   Copilot CLI: --deny-tool flags, URL rules; file and web tools  │
│                checked in software against its sandbox paths     │
│                                                                  │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ Layer 1: kernel sandbox (srt, or the agent's native one)   │  │
│  │   Scope: spawned commands and their children ONLY          │  │
│  │   Files:   filesystem.read.* / filesystem.write.*          │  │
│  │   Network: network.allow / network.deny (proxy)            │  │
│  │   Enforced by: Seatbelt (macOS) / bubblewrap (Linux)       │  │
│  │   Does NOT see in-process tools (Claude Read, WebFetch, …) │  │
│  └────────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────┘
```

| Capability | Kernel sandbox | Agent permissions |
|---|---|---|
| Block a command reading a denied path (`cat ~/.aws/credentials`) | **Yes** | Only if a `commands` rule matches the command text |
| Block a built-in tool reading a denied path (Claude `Read`) | **No** | Yes (best-effort) |
| Block a command reaching a host (`curl evil.com`) | **Yes** (proxy) | Only if a `commands` rule matches |
| Block a built-in fetch (Claude `WebFetch`) | **No** | Yes (domain rules) |
| Tell `git push` from `ls` | **No** | **Yes** |
| Ask before a command | **No** | Claude: per command; Codex: every out-of-sandbox request; Copilot: none (`ask` becomes a deny) |
| Hold when the agent has a bug | **Yes** (spawned commands) | No |

**Redundancy for commands, none for built-in tools.** If the permission engine wrongly allows a
command, the kernel still blocks the `read()` syscall. If it fails to enforce a `Read` deny,
nothing else stops the tool: it runs in the agent's own process, outside the sandbox (§7.2).

**Exception: an agent run inside srt.** `srt -c '<agent>'` sandboxes the agent process itself, its
built-in tools included; the agent's own sandbox must then be off
([wiki](https://github.com/sysid/twsrt/wiki/Who-Enforces-What#the-agent-inside-srt-one-strong-layer)).

All supported agents ship a native OS sandbox: Claude Code's is switched on and fixed by twsrt
([ADR 0010](doc/adr/0010-no-modes-profiles-select-policy.md)), Copilot CLI and JetBrains have a
local sandbox ([ADR 0009](doc/adr/0009-copilot-native-sandbox.md)), Codex's is always on. twsrt compiles
paths, hosts and secrets into each; command rules are a per-agent supplement.

### 3.2 One source of truth, no silent override

Every rule is declared once, in a fragment, and reaches every target through the compiled policy.
Fragments cannot include each other.

| Security domain | Policy section | Enforced by |
|---|---|---|
| File access | `filesystem` (`read.default`, `read`/`write` `allow`/`deny`) | Kernel for spawned commands; agent permissions for built-in tools |
| Network access | `network` (`allow`, `deny`, derived `mode`, local binding, Unix sockets) | Proxy for spawned commands; agent permissions for built-in fetch |
| Commands | `commands` (`deny`, `ask`, `allow`) | Agent permissions only: the kernel cannot tell `rm` from `git push` |
| Secrets in environment variables | `credentials` | Removed or masked per target (§7.6) |
| Vendor-only settings | `extensions.<vendor>` | Passed to that vendor only, from an allowlist |

One schema holds all sections; which layer enforces a rule is decided per target at translation
time ([ADR 0012](doc/adr/0012-compiled-policy-is-the-source-of-truth.md)).

Composition has **no precedence rule** such as "last fragment wins": silently overriding a value
could weaken the sandbox. Unequal values at the same key, or one value in opposing lists, are
errors; profiles add fragments but never override a parent. There is no "safer value wins"
heuristic either: it would hide an authoring error.

Generated output is never edited by hand: the next `generate -w` overwrites the edit, which then
gave only a false sense of security; `twsrt diff` reports it until then.

### 3.3 Fail-safe defaults

| Ambiguity | Behaviour | Rationale |
|---|---|---|
| A target can express a rule only more loosely | `lossy-unsafe` finding: the whole run is refused, nothing written, unless `[fidelity.accept]` records the decision | A widening is never silent |
| A target can express a rule only more strictly | `lossy-safe` finding, stricter form emitted (Copilot `ask` → `--deny-tool`; Codex write-deny glob → full `deny`) | Narrow rather than widen |
| `commands.allow` | Compiled into no target; for Codex an allow rule would mean "run outside the sandbox" | A translation must never widen the sandbox |
| A masked secret on a target without masking | Removed instead (`lossy-safe`); where removal is impossible too, `lossy-unsafe` | Never the real value without an explicit accept |
| Claude: a `read.deny` path that does not exist at generation time | Treated as a directory (`Read(p/**)`/`Edit(p/**)` added) | Blocks more rather than less |
| Unknown key, conflicting fragments, missing `filesystem.read.default` | Abort before writing | No output beats a guessed one |
| A path that is empty, contains `$` or a `..` component, starts with `//`, or uses `~` without `/` | Compilation fails | The intended path cannot be known |
| Turning a sandbox off | No key does: each target's posture is fixed, and an extension key that would switch it off (srt `enabled`, `filesystem.disabled`; Claude `sandbox.enabled`, `sandbox.filesystem.disabled`) fails compilation ([ADR 0010](doc/adr/0010-no-modes-profiles-select-policy.md)). Weakening keys remain allowed (§7.1) | No generated config runs without a sandbox |

### 3.4 What the compiler adds

**A read deny implies a write deny.** A path secret enough to hide is never meant to be rewritten:
overwriting `authorized_keys`, `.git/hooks` or `.env` is an integrity attack worse than reading it. The compiler therefore adds
every `filesystem.read.deny` entry to `filesystem.write.deny`, and the same string in `read.deny`
and `write.allow` fails compilation
([ADR 0001](doc/adr/0001-deny-read-implies-deny-write.md)). Claude receives the intent as `Read`
plus `Edit` denies; one `Edit` rule covers every file-editing tool. Why srt needs the explicit
write deny: §7.5.

**The policy protects itself.** Every compile adds to `filesystem.write.deny`: `config.toml`,
every registered fragment (selected by the profile or not), `policy_output` and
`[targets].srt_settings`. An agent able to edit a fragment loosens the next `generate -w`; one
able to edit `~/.srt-settings.json` loosens the next bare `srt` launch. No fragment can name
these paths portably, so the compiler injects them: absolute (`~/…` below the home directory),
because srt anchors relative entries at its launch directory, and behind a symlink also as the
real path (§7.4) ([ADR 0008](doc/adr/0008-policy-files-are-write-denied.md)).

Agent settings files are protected per target: Claude Code's sandbox write-protects its own, and
twsrt makes Copilot's `settings.json` and each `github-copilot.xml` read-only in the policy it gives
Copilot. Codex protects `.codex` only directly under a writable root (§7.1).

**A write grant on a repository is not an execution grant.** Copilot makes `.git/config` and
`.git/hooks` read-only only in the session's repository; srt, and Claude Code on it, also in the
repositories below the launch directory (verified for srt 0.0.83 on macOS). In a granted repository
outside the launch directory a sandboxed command could plant a hook that the user's next `git`
command there runs outside the sandbox. The compiler adds `P/.git/config` and `P/.git/hooks` to
`filesystem.write.deny` for every absolute or `~` literal write grant `P` (also spelled `P/**`)
where they exist, a symlinked one also at its real path (§7.4)
([ADR 0013](doc/adr/0013-granted-repositories-keep-git-control-files.md)). What stays open: §7.7.

### 3.5 Auditability

- **Deterministic compilation.** The same config and fragments produce the same compiled
  policy; lists are sorted. Exceptions that read the machine: the policy-file denies follow
  `$HOME` and symlinks, the granted-repository denies exist only for repositories present at
  generate time, and translation looks at the filesystem (Claude's file-or-directory decision,
  Copilot glob snapshots, Codex socket directories).
- **Drift detection.** `twsrt diff` recompiles in memory and compares the compiled policy and
  every target on disk.
- **Enforcement probes.** `twsrt test` runs a differential probe for each probeable rule of the
  srt rendering; rules it cannot probe are listed as `SKIP`. It does not probe the agents' native
  sandboxes or command rules ([sandbox probes](doc/REFERENCE.md#sandbox-probes)).
- **Errors with provenance.** Composition conflicts name the profile, the JSON pointer or both
  lists, and both fragment paths; schema errors name the fragment and the JSON pointer.
- **Classified findings** on every `generate` (§3.6). A few free-text warnings remain for hand
  edits that `-w` removes (Claude `deniedDomains`, Copilot `sandbox.credentials`, Codex
  `exclude` filters).
- **Secret-safe diagnostics.** No output prints an environment value or a credential. Probe
  stdout is never captured, except the three-digit proxy status of a wildcard-domain probe.
  `--verbose` prints no policy contents, except under `twsrt test`, which traces each probe's
  rule and command.

### 3.6 Fidelity is explicit

No target expresses every rule exactly, and the gaps differ per target. Every inexact
translation is a finding with a class and a stable code
([REFERENCE: Findings](doc/REFERENCE.md#findings)):

| Class | Meaning | Effect |
|---|---|---|
| `approx` | Same direction, documented edge cases differ | reported |
| `lossy-safe` | Stricter, or a grant dropped | reported |
| `lossy-unsafe` | Looser, including a dropped restriction | **refuses the run** unless accepted |
| `unsupported` | A fixed posture the target cannot provide, or a concept outside its scope | reported (residual risk) |

So `config.toml` states every compromise; `doctor` reports an accept entry that no longer matches
any finding. `unsupported` marks residual risk a target cannot address at all: in-process tools
outside the OS sandbox, MCP servers and hooks, posture another config layer can switch off.

## 4. Residual risk at a glance

What twsrt cannot close. "Finding" names what `generate` reports; `none` means you have to know it.

| Gap | Targets | Finding | What you can do | Detail |
|---|---|---|---|---|
| Built-in tools, MCP servers and hooks are not kernel-confined | Claude, Copilot; Codex for MCP, hooks and web search | `posture-unconfined-tools`, `posture-software-checks`; Codex web search: none | Put the highest-value secrets in `filesystem.read.deny` | §7.2 |
| Another config layer switches the profile or the proxy off | Codex | `posture-silent-deactivation` | `codex doctor` after changing Codex config | §7.3 |
| A symlinked deny path blocks nothing | srt (macOS) | none; `doctor` warns, `test` fails | Deny the real path too | §7.4 |
| Write globs are skipped on Linux | srt, Claude | none | Use literal paths | §7.1 |
| Git hooks in repositories below a write grant stay writable | all | `posture-nested-git-hooks` | Grant repositories one by one | §7.7 |
| The rule files are writable under a broad grant | Codex, Copilot CLI flag file | none | No write grant on a parent of these files | §7.1 |
| Keychain items are readable by commands on macOS | srt, Claude, Codex | `posture-keychain-readable` | None in twsrt | §7.6 |
| Secrets stay visible | JetBrains | `credential-visible` | Do not launch the IDE with them | §7.6 |
| Weakening extension keys | srt, Claude | none | Review every extension key | §7.1 |

## 5. Per-project policy

`generate --project` compiles a chosen profile into `./.twsrt/<profile>/` for a per-launch
`claude --setting-sources project,local --settings …` or `srt -s …`
([usage](README.md#per-project-policy),
[launch premise](doc/REFERENCE.md#claude-per-project-launch-premise)). Its properties:

- **No subtraction.** A project relaxes the policy only by selecting a profile that omits a
  fragment, so §3.2 holds and every relaxation is a profile in `config.toml`, never a file in the
  repository.
- **The user chooses, not the repository.** The profile is named at launch; omitting `-p` yields
  `default_profile`.
- **The global Claude file must be skipped.** Claude unions list settings across scopes, so a
  dropped deny stays dropped only with `--setting-sources project,local`. The repository's
  `.claude/settings*.json` still loads and can add rules. It cannot loosen the sandbox, because
  `allowUnsandboxedCommands: false` from `--settings` makes the sandbox admin-required (Claude
  Code 2.1.285 or later); a repository's `autoAllowBashIfSandboxed` still applies. Launching
  without the flags is not unsafe: the union is stricter.
- **The policy cannot rewrite itself.** The absolute path of `./.twsrt` is added to
  `filesystem.write.deny`, next to the global policy files (§3.4). Every launch regenerates the
  files, overwriting anything a repository ships there, and a symlinked `./.twsrt` or profile
  directory is refused.
- **Residual gap.** A session under the global policy in the same directory lacks that deny.
  Close it with `.twsrt` in a global fragment's `filesystem.write.deny`.

## 6. What to verify, and when

| When | Run | It proves |
|---|---|---|
| After editing a fragment or `config.toml` | `twsrt doctor` | Every profile compiles; no dead, duplicate or symlinked rule |
| Before relying on the files on disk | `twsrt diff` | They match the policy; exit 1 on drift |
| After an srt or OS upgrade, or a new rule | `twsrt test`, from a plain terminal | srt enforces each probeable rule; other targets are not probed |
| After an agent upgrade | [REFERENCE: After an agent upgrade](doc/REFERENCE.md#after-an-agent-upgrade) | The translation still fits the release |
| After any Codex configuration change | `codex doctor` | No other layer switched the profile off (§7.3) |

A control that is not probed is a control that is assumed.

## 7. Limits and known gaps

A security document that omits known gaps is worse than none.

### 7.1 What twsrt does not protect against

- **Kernel exploits.** If the OS sandbox falls, only the userspace agent layer remains.
- **Agent bugs in built-in tools** (§7.2). For commands the kernel layer still holds.
- **A policy that is too permissive.** twsrt translates faithfully: garbage in, garbage out,
  consistently. `twsrt test` proves the rules you wrote are enforced, not that they are the right
  ones.
- **Weakening extension keys.** `extensions.srt` passes srt keys through unjudged, including
  `ignoreViolations`, `enableWeakerNestedSandbox` and `enableWeakerNetworkIsolation`;
  `extensions.claude` likewise passes `sandbox.ignoreViolations` and `sandbox.enableWeaker*`.
- **Accepted findings.** An entry in `[fidelity.accept]` is a deliberate hole; `generate` keeps
  reporting it.
- **Rule files under a broad grant.** twsrt does not write-deny `codex_config`, `codex_rules` or
  the Copilot flag file `copilot_output`. Codex protects `.codex` only directly under a writable
  root, so a grant on a parent of the home directory leaves `~/.codex` writable. No finding
  reports it. Do not grant writes on a parent of these files.
- **Glob rules on Linux.** srt on Linux, and Claude Code on its bundled copy, skip every write
  glob except a trailing `/**` and expand read-deny globs when each command starts (srt 0.0.83
  source, not probed). A read-deny glob therefore loses its implied write deny (§7.5), a write-deny
  glob does nothing, and a match created during a command stays readable. No finding reports it
  ([REFERENCE: Translation table](doc/REFERENCE.md#translation-table), Linux cells). Use literal
  paths for rules that must hold on Linux.
- **Agent configuration loaded from added directories.** Copilot's `--add-dir` grants file access
  *and* loads that directory's `.github/skills` and `.github/agents` as trusted configuration.
  twsrt never emits `--add-dir`; adding one is a trust decision outside the policy.
- **The user.** Generated configs live in the user's home; a user can launch with full-access
  options. Non-bypassable enforcement needs managed (administrator) configuration, which twsrt
  does not write.

### 7.2 Built-in tools are guarded by the agent only

The kernel sandbox applies to spawned commands and their children. Claude Code's built-in tools
(Read, Write, Edit, Glob, Grep, WebFetch) and Copilot's file and web tools run in the agent's own
process:

```
cat ~/.aws/credentials   (spawned)     →  kernel blocks
Read(~/.aws/credentials) (in-process)  →  agent blocks only (best-effort)
```

Anthropic documents Claude Code's deny rules for built-in file tools as a *"best-effort
attempt"*, and community reports (GitHub #6631, #24846) show cases where they were not enforced.
Copilot reports its software-checked tools as the `unsupported` finding
`posture-software-checks`; Claude and Codex report MCP servers and hooks, which also run outside
the OS sandbox, as `posture-unconfined-tools`. Codex's web search also runs outside the sandbox
and its network proxy, under its own setting (`web_search`), which twsrt does not write; no
finding reports it.

| Access path | Enforcement confidence |
|---|---|
| Spawned command → denied path | **High**: kernel |
| Spawned command → denied host | **High**: proxy |
| Built-in tool → denied path or host | **Medium**: the agent's engine |
| Codex profile and proxy | **Medium**: another config layer can switch them off unseen (§7.3) |

**Recommendation.** Put the highest-value secrets (cloud credentials, SSH and GPG keys) in
`filesystem.read.deny` so every command is kernel-blocked, and treat agent rules as additional
coverage. When to verify: §6.

### 7.3 Codex profile silent deactivation

If `sandbox_mode` or `sandbox_workspace_write` appears in *any* loaded Codex config layer
(managed, project, a config profile), or `--sandbox` is passed, Codex falls back to its legacy
sandbox and ignores `default_permissions`, without an error. twsrt refuses to generate only when
these keys sit at the top level of the `config.toml` it owns (`_reject_legacy_sandbox`); every
other layer is invisible to it.

The same holds for the network proxy: Codex enforces the profile's `domains` only through it.
twsrt owns `features.network_proxy = true`, but `--disable network_proxy`,
`-c features.network_proxy=false` or the key in another layer turn it off, and sandboxed commands
then get unrestricted egress while `twsrt diff` reports no drift.

A trusted project's `.codex/config.toml` ranks above the user's file. By Codex's source (0.180.0)
it can replace `default_permissions`, the profile's denies included, or set
`approvals_reviewer = "auto_review"`, so that a model instead of the user approves escalations.

All of these are reported on every Codex render as the `unsupported` finding
`posture-silent-deactivation`. Mitigation: run `codex doctor` after changing any Codex config.

### 7.4 Symlinked deny paths (macOS)

srt keeps a deny path unresolved in the Seatbelt profile when its symlink target lies outside the
original tree, while Seatbelt matches the real path. `read.deny: ["~/.aws"]` therefore blocks
nothing when `~/.aws` is a symlink into a dotfiles repository, the most common layout for managed
configs; the implied write deny inherits the no-op.

Mitigation: deny the real path as well. `twsrt doctor` warns `symlinked-deny-path` for every
`read.deny`/`write.deny` entry that reaches a symlink without its real path denied, and
`twsrt test` probes each existing literal read deny through its real path, reporting the gap as a
`(realpath)` `FAIL`. twsrt's own policy files (§3.4) are emitted under both spellings
automatically.

### 7.5 In srt, a read deny is not a write deny

In srt, a `denyRead` entry stops *reading* a path; it does **not** stop *writing* it. Whether a
read-denied file can be overwritten depends only on whether it lies below an `allowWrite` root.
twsrt closes this with the implied write deny (§3.4), rendered as srt `denyWrite`; this section
records why that is necessary.

**What protects credential files from writes is the write allowlist.** srt's macOS profile denies
everything by default and allows writes only where configured:

```
(deny default)                          ← everything not allowed below is denied, writes included
(allow file-write* <allowOnly>)         ← srt's own paths + allowWrite
(deny  file-write* <denyWithinAllow>)   ← denyWrite plus srt's fixed .git denies, never denyRead
```

`~/.ssh` or `~/.aws/credentials` are unwritable because no `allowWrite` entry covers them; their
`denyRead` entries play no part in that. srt's own writable paths are
`/dev/{stdout,stderr,null,tty,dtracehelper,autofs_nowait}`, `/tmp/claude`, `/private/tmp/claude`,
`~/.npm/_logs` and `~/.claude/debug` (the last two dropped when a read deny covers them).

For a `denyRead` path P, srt denies reading it and denies moving it away, and emits no
`file-write*` deny (rule by rule: [ADR 0001](doc/adr/0001-deny-read-implies-deny-write.md)).
Without a matching `denyWrite`:

| Where the read-denied path P is | Read | Delete or rename | Overwrite or append | Create |
|---|---|---|---|---|
| Outside every `allowWrite` root (`~/.ssh`) | blocked | blocked | blocked by the **allowlist** | blocked by the **allowlist** |
| Inside an `allowWrite` root (`./.env`, `~/dev/x/secrets`) | blocked | blocked | **allowed** | **allowed** |
| Covered by a `denyWrite` as well | blocked | blocked | blocked | blocked |

`**/.env` is in the second row whenever `.` is write-allowed. A new `allowWrite` entry that covers a
credential path (`~/.config` covers `~/.config/gh`) moves that path from the first row to the
second: a read probe stays green, but the agent can replace the file. The implied write deny puts
every read-denied path in the third row, and `twsrt test` probes the write for each one it can make
concrete.

**Per target**, writes to a read-denied path inside a write root:

| Target | Result |
|---|---|
| srt (`srt -s`, `srt -c '<agent>'`) | blocked by the implied `denyWrite`; a hand-written srt file without it allows them |
| Copilot native sandbox (CLI, JetBrains) | paths in `deniedPaths` are blocked for reading (probed with CLI 1.0.114; writes not probed). Which globs and relative paths reach that list: [REFERENCE: Copilot native sandbox](doc/REFERENCE.md#copilot-native-sandbox) |
| Claude Code | Edit and Write tools blocked by the `Edit` deny; for commands, Claude folds `Edit` denies into its sandbox write rules ([ADR 0002](doc/adr/0002-claude-file-rules-as-permission-rules.md), live verification pending) |
| Codex | filesystem `deny`, which outranks `read`; not runtime-verified |

**Evidence** (srt's `dist/sandbox/`, read for 0.0.83):

- `sandbox-manager.js`, `getFsWriteConfig`: `denyWithinAllow` comes from `filesystem.denyWrite`,
  never from `denyRead`.
- `macos-sandbox-utils.js`, `generateReadRules`, `generateWriteRules` and
  `generateReadDenyUnlinkRules`: the rules above.
- Confirmed at runtime on 2026-10-03 with `srt -s`: inside `allowWrite`, a read-denied file was
  overwritten without a `denyWrite`.
- Linux (bubblewrap) is not probed. From the srt 0.0.83 source, srt skips every write glob there
  except a trailing `/**`, so the implied write deny of a read-deny glob is lost on Linux (§7.1).

### 7.6 Credentials

Declared secrets are removed or masked per target
([ADR 0011](doc/adr/0011-credentials.md)). The limits:

| Limit | Consequence | Mitigation |
|---|---|---|
| Removal acts on the environment only | A secret also stored in a file (`~/.netrc`, a token cache) stays readable | Put such files in `filesystem.read.deny` |
| Body read-back at inject hosts | With `mask`, srt substitutes the real value in request bodies too: an agent can post the placeholder to a host that stores content (Jira, Confluence) and read the real value back | Mask only read-only tokens at such hosts; prefer `deny` |
| Confused deputy | The proxy injects the real value into any request to an inject host, whatever the agent sends | Keep inject hosts narrow (exact hosts); srt reports an allowed wildcard overlapping an inject host (`credential-overlapping-wildcard`) |
| TLS termination bypasses the parent proxy | Terminated hosts are dialed directly, not through `HTTPS_PROXY` (`credential-direct-dial`) | Use `mask` only where direct dialing works |
| Claude terminates more than the inject hosts | Without `tls-terminate` it terminates every allowed host (`credential-terminates-all`). Claude Code ≤ 2.1.332 does so even with it; 2.1.358 honors the scope, versions in between are not checked (`credential-tls-scope-dropped`) | Keep Claude on `deny`, or use `tls-terminate` with 2.1.358 or later |
| Unproven substitution | srt and Copilot `mask` are experimental: substitution is not yet proven end to end | `approx` `credential-injection-unproven` on every run; `deny` is the default |
| JetBrains | Cannot remove or mask variables | Each declared variable is `lossy-unsafe`; accepted, it stays visible with its real value |
| Keychain items | On macOS, sandboxed commands can read them (`security find-generic-password`): under srt and Claude always, under Codex whenever the profile enables network, which twsrt does for every policy, network off included (`posture-keychain-readable`) | Copilot CLI and JetBrains: keychain fixed off. srt, Claude, Codex: none in twsrt; per-item access controls are not analyzed |
| git and gh credential helpers | Outside `credentials`; Copilot CLI and JetBrains keep git and gh authentication on | None in twsrt |

`twsrt test` proves removal and masking for srt without printing a value.

### 7.7 Git hooks outside a granted repository's own `.git`

The granted-repository denies (§3.4) cover the `.git/config` and `.git/hooks` that exist directly
in an absolute or `~` write grant when `generate` runs. Still writable, so a sandboxed command can
plant a hook that runs unsandboxed at the user's next `git` command there:

| Still writable | Claude Code, srt | Copilot | Codex |
|---|---|---|---|
| Repositories **below** a write grant (`~/dev` holds every repository in it): a glob cannot express it for Copilot, and twsrt does not enumerate repositories | yes | yes | yes |
| Repositories **below** the launch directory | no on macOS (verified for srt 0.0.83; Claude Code bundles the same code, not probed); on Linux those more than one directory down or created after launch (source only) | yes | yes |
| A repository granted by a relative path other than `.`: it anchors at a launch directory unknown at compile time | yes | yes | yes |
| A `.git/hooks` created after `generate` in a granted repository, or a repository cloned into a grant later, until the next `generate -w` (`twsrt diff` reports it) | yes | yes | no: Codex protects all of a root's `.git` itself |
| Submodule git directories, `.git/modules/<name>/{config,hooks}`: denying `.git/modules` would break `git submodule update` | yes | yes | no |
| The session's repository when it lies inside another writable root, such as `/tmp` or `$TMPDIR`: Codex before 0.178.0 then leaves its top-level `.git` writable (verified for `$TMPDIR`: writable with 0.172.0, blocked with 0.180.0) | no | no | before 0.178.0 |
| A bare repository: its `config` and `hooks` lie directly in it, where twsrt does not look | yes | yes | yes: Codex protects only a `.git` |
| `.git/commondir` and a linked worktree's `.git` file: both point git at another git directory, whose `config` and `hooks` git then uses (gitrepository-layout(5), not probed) | yes; srt on Linux denies the launch directory's own `.git` file | yes | `commondir` no: Codex protects all of a root's `.git`; the worktree file is not probed |
| A `core.hooksPath` directory | yes | yes | yes |

Codex makes all of `.git` read-only, but only directly under each writable root (verified
with codex 0.172.0 and 0.180.0 on macOS, ADR 0013). Claude and Codex report this as
`posture-nested-git-hooks` on every run, because both always write the launch directory; srt
reports it when the policy has a write grant, Copilot CLI and Copilot in JetBrains when the policy
makes a directory writable. twsrt does not chase redirections file by file (`commondir`, a
worktree file, bare layouts): each further entry closes one path while `core.hooksPath` keeps the
class open. Mitigation: grant repositories one by one rather than a parent directory, and do not
launch an agent in a directory that holds repositories below it.
