# twsrt Reference

Technical detail the [README](../README.md) links to: how the compiler
works, exactly what each agent receives, how `doctor` and `test` decide, and
how to extend twsrt. The [wiki](https://github.com/sysid/twsrt/wiki) explains
the concepts; the threat model and rationale are in [SECURITY_CONCEPT.md](../SECURITY_CONCEPT.md).

## Contents

- [Configuration](#configuration)
- [CLI](#cli)
- [Compiler model](#compiler-model)
- [Controls](#controls)
- [Translation table](#translation-table)
- [Findings](#findings)
- [Credential features](#credential-features)
- [Vendor extensions](#vendor-extensions)
- [srt rendering](#srt-rendering)
- [Rule mapping per agent](#rule-mapping-per-agent)
- [Claude sandbox key mapping](#claude-sandbox-key-mapping)
- [Claude merge example](#claude-merge-example)
- [Claude settings file](#claude-settings-file)
- [Claude per-project launch premise](#claude-per-project-launch-premise)
- [Codex translation rules](#codex-translation-rules)
- [Copilot flags](#copilot-flags)
- [Copilot native sandbox](#copilot-native-sandbox)
- [Doctor checks](#doctor-checks)
- [Sandbox probes](#sandbox-probes)
- [Diagnostic output](#diagnostic-output)
- [Invariants](#invariants)
- [Extending twsrt](#extending-twsrt)
- [After an agent upgrade](#after-an-agent-upgrade)
- [Adopting a vendor release](#adopting-a-vendor-release)
- [Scope and roadmap](#scope-and-roadmap)

## Configuration

`config.toml` (default `~/.config/twsrt/config.toml`, override with `-c`). Relative
paths resolve from its directory; `~` and absolute paths work everywhere. `twsrt
config --init` writes the required keys and every optional key commented out with
its default. Unknown keys are load errors; nothing is silently ignored. A file with
`schema_version` other than 2 or a `[sources]` table (twsrt 4.x) fails with a pointer to
`twsrt migrate`.

| Key | Required | Meaning |
|---|---|---|
| `schema_version` | yes | `2` |
| `default_profile` | yes | Profile compiled when `-p` is omitted |
| `policy_output` | no | The compiled policy, written on every `-w`; default `policy.json` next to `config.toml`. Set it explicitly when the config directory is a tracked dotfiles repository |
| `[fragments.<name>].path` | ≥ 1 | A `.jsonc` fragment of the common schema |
| `[profiles.<name>]` | ≥ 1 | `extends = [profile, …]` plus `fragments = [name, …]` |
| `[fidelity.accept]` | no | Per target, a list of `"code:rule"` or `"code:*"` entries accepting `lossy-unsafe` findings ([Findings](#findings)) |
| `[credential_features]` | no | Per target, a list drawn from `deny`, `mask`, `tls-terminate` ([Credential features](#credential-features)); absent target = matrix default |
| `[targets]` | no | Target files, below |

| `[targets]` key | Target | Notes |
|---|---|---|
| `srt_settings` | `srt` | The srt settings file; srt reads only `~/.srt-settings.json` unless launched with `-s` |
| `claude_settings` | `claude` | Must be named `settings.json`, the only user file Claude Code reads |
| `codex_config` | `codex` | |
| `codex_rules` | `codex` | Optional `forbidden` rules file; requires `codex_config` |
| `copilot_settings` | `copilot` | Native sandbox in `~/.copilot/settings.json`; required for Copilot `mask` |
| `copilot_output` | `copilot` | Flag snippet (`--deny-tool`, `--secret-env-vars`); independent of `copilot_settings` |
| `copilot_jetbrains_xml` | `copilot-jetbrains` | List, one `github-copilot.xml` per IDE product and version |

The removed mode keys (`claude_settings_yolo`, `copilot_output_yolo`, `claude_sync`,
`sandbox_overrides`) are load errors naming their replacement (ADR 0010).

### Fragment schema

| Key | Type | Meaning |
|---|---|---|
| `filesystem.read.default` | `allow` \| `deny` | Required in every composed profile |
| `filesystem.read.allow` / `.deny` | paths | Read grants / read denies; every read deny is also a write deny |
| `filesystem.write.allow` / `.deny` | paths | Write allowlist / write denies |
| `network.mode` | `off` \| `allowlist` | Optional; derived when absent: `allowlist` with any allow entry, else `off`. `off` with an allow entry, or `allowlist` without one, fails |
| `network.allow` / `.deny` | hosts | `x`, `*.x` (strict subdomains), `**.x` (apex and subdomains), IPv4 or `[IPv6]` (each optionally `:port`), CIDR (no port) |
| `network.localBinding`, `network.allUnixSockets` | bool | Local binding; all Unix sockets |
| `network.unixSockets` | paths | Unix socket grants |
| `commands.deny` / `.ask` / `.allow` | strings | Command rules; a blank string fails |
| `credentials.envVars.<NAME>` | object | `{"mode": "deny"}` or `{"mode": "mask", "injectHosts": [host, *.host, …]}`; `NAME` matches `[A-Za-z_][A-Za-z0-9_]*`; every inject host must be allowed by `network.allow` |
| `extensions.<vendor>` | object | Vendor-native keys on that vendor's allowlist ([Vendor extensions](#vendor-extensions)) |

Paths are absolute, `~/`-prefixed or relative to the launch directory. `$`, a leading `//`,
a bare `~` and `..` are rejected. An unknown key fails with the fragment path and the key's
JSON pointer.

## CLI

Global options go before the subcommand: `-c/--config PATH`, `-v/--verbose`,
`-V/--version`. Results go to stdout, notices to stderr
([Diagnostic output](#diagnostic-output)).

| Command | Behaviour |
|---|---|
| `config [--init]` | Opens `config.toml` in `$EDITOR` (fallback `vi`). `--init` first creates it and `policy/base.jsonc`, never overwriting an existing file |
| `edit [-p P] [-n]` | Opens every registered fragment (only profile P's with `-p`) in one editor call, then compiles and reports policy drift; a fragment that no longer compiles exits `1`. A bare `vim`, `nvim`, `gvim` or `mvim` gets `-p` (one tab per file); an `$EDITOR` with arguments is passed through. `-n` lists the paths |
| `profiles` | Every profile with parents and resolved fragments; `*` marks `default_profile`, inherited fragments are dimmed, `invalid` marks one that resolves to no fragment |
| `show [policy\|srt] [-p P]` | The compiled policy exactly as `-w` writes it, or its srt rendering |
| `generate [target] [-p P] [--findings]` | Preview: each target's translation on stdout; every finding, grouped by target, and the files `-w` would write on stderr. Same compile, merge and refusal checks as `-w` |
| `generate [target] [-p P] -w [--findings]` | Writes `policy_output` and the selected targets, each atomically, only after all rendered; prints one finding summary per target (`--findings`: every finding) |
| `diff [target] [-p P]` | Compiles the fragments itself, so no `generate` first. Exit `0` clean, `1` drift, `2` a target missing |
| `test …` | [Sandbox probes](#sandbox-probes) |
| `doctor …` | [Doctor checks](#doctor-checks) |
| `migrate --out DIR` | Converts the 4.x configuration given with `-c` into schema 2 under the new or empty `DIR`; lists srt keys moved into extensions on stderr; touches nothing else |

Targets: `srt`, `claude`, `codex`, `copilot`, `copilot-jetbrains`, `all` (default). A target
without its `[targets]` key is skipped with an `Info:` note and exit `0`, whether named or
reached through `all`; with no target configured, `generate -w` writes only the compiled policy.
A target with an unaccepted `lossy-unsafe` finding fails the run with exit `1` before anything
is written. Each refused rule is listed (with `-w` below its target's summary line), then one
`[fidelity.accept]` block that would accept them all: `code:rule` where a code refuses one rule,
`code:*` with the rule count where it refuses several. Paste only the entries you agree with;
`code:*` also accepts that code's future rules.

**`generate --project`** writes profile P (default `default_profile`) to
`./.twsrt/P/` of the current directory and touches no global file:

| Aspect | Behaviour |
|---|---|
| Outputs | `policy.json`, `srt-settings.json`, `claude-settings.json`; `./.twsrt/.gitignore` = `*`; with `-w`, stdout prints the absolute `./.twsrt/P` |
| Targets | `all`, `srt` and `claude` mean both files, so the findings of both `srt` and `claude` are reported and refuse; `codex`, `copilot`, `copilot-jetbrains` are rejected (they read no per-launch settings file) |
| Claude target | Merged from the global `claude_settings`, which therefore must be configured |
| Added deny | The absolute path of `./.twsrt` joins every write deny; global policy files stay denied |
| Refused | A symlinked `./.twsrt` or `./.twsrt/P` (a cloned repository could redirect the write); 3.x files directly in `./.twsrt` (a 3.x launcher would keep loading a frozen policy). Profile names that differ only in case or Unicode normalization are already a load error |

Why the launch line works: [Claude per-project launch premise](#claude-per-project-launch-premise).

## Compiler model

```
 config.toml ──► load + validate ──► resolve profile ──► parse + validate JSONC ──► compose
                                                                                     │
 derive network mode ◄── granted-repo denies ◄── policy-file denies ◄── implied denies ◄┘
                  │
                  ▼
   compiled policy (policy.json) ──► Policy model ──► generators ──► target files + findings
                                                          │
                                       credential features, [fidelity.accept]
```

| Concept | Responsibility |
|---|---|
| Fragment | A named `.jsonc` object of the common schema holding one reusable policy slice. Fragments never reference each other |
| Profile | Selects ordered fragment names; may extend other profiles |
| Compiled policy | The composed fragments plus compile-time additions, key-sorted strict JSON in the fragment schema (`compile.CompiledPolicy`) |
| Policy model | Frozen, typed dataclasses (`policy.Policy`): every path and host parsed once; the only contract between compilation and generators |
| Target | A generator turning the policy model into native files and findings |

### Phases

| Phase | Input | Fails on |
|---|---|---|
| Configuration loading | `config.toml` | Unknown or removed keys, schema 1, unknown fragments or parents, inheritance cycles, colliding profile directory names, a fragment path not ending in `.jsonc`, shared output paths, unsupported credential features |
| Profile resolution | Profile name (`default_profile` unless `-p`) | Unknown profile; a profile selecting no fragment |
| JSONC parsing and validation | Selected `.jsonc` files | JSONC syntax; unknown keys, wrong types, invalid paths or hosts, extension keys off the allowlist or owned by twsrt (each naming fragment and JSON pointer) |
| Composition | Parsed objects | Unequal scalars, incompatible types, a value in opposing lists, a credential declared differently |
| Compile-time rules | Composed document | No `filesystem.read.default`; `network.mode` contradicting the allow list; an inject host no allow entry covers |
| Translation | Policy model | A rendering conflict in a target file; an unaccepted `lossy-unsafe` finding |
| Write | Staged files | Nothing is written until every target rendered; each file is replaced atomically |

### Profile resolution

- Parents resolve before children; diamond inheritance and repeated
  fragment names are deduplicated by first occurrence.
- Inheritance is selection reuse, not override precedence: a child adds
  fragments but cannot change a value a parent set; that is a compile error, so no profile
  silently weakens another. Model intentional variants as separate profiles sharing a
  non-conflicting base.

### JSONC and composition

twsrt parses JSONC itself (no parser dependency): `//` and `/* … */`
comments, source locations preserved for errors, everything else strict JSON.
The selected documents form a structural union:

| Values at the same path | Result |
|---|---|
| Objects | Merge recursively |
| Arrays | Deduplicated union. The policy lists (`filesystem.*.*`, `network.allow`/`deny`/`unixSockets`, `commands.*`, inject hosts) are sorted, so output is independent of fragment order; extension arrays keep first-seen order, because a vendor list may be a sequence |
| Equal scalars | Keep the value |
| Unequal scalars, different JSON types | Fail with profile, JSON pointer and both fragment paths |

The same value in `read.allow`/`read.deny`, `write.allow`/`write.deny`, `read.deny`/`write.allow`,
`network.allow`/`network.deny` or two command actions fails, naming both fragments. A credential
declared in several fragments must be declared identically. There is no "safer value wins"
heuristic: it could conceal an authoring error.

**Write denies are implied.** After composition every `read.deny` path is added to
`write.deny`, plus the absolute path of `./.twsrt` under `--project`, plus the policy files:
`config.toml`, every fragment path, `policy_output` and `srt_settings`
(`AppConfig.policy_files`), absolute (`~/…` under the home directory) and, behind a symlink,
also as the real path. Why: [ADR 0001](adr/0001-deny-read-implies-deny-write.md),
[ADR 0008](adr/0008-policy-files-are-write-denied.md).

**Granted repositories keep their git control files.** For every absolute or `~` literal
`write.allow` entry `P`, also spelled `P/**`, `P/.git/config` and `P/.git/hooks` are added to
`write.deny` if they exist at generate time and are not granted themselves, by either spelling;
behind a symlink also as the real path. A grant twsrt cannot look into, or whose real path is no
literal rule, fails compilation. The agents protect them only in the session's repository (srt
and Claude Code also below the launch directory); a hook planted in a granted repository outside
it runs unsandboxed at the user's next `git` command there. Repositories below a grant stay open
in every target, Codex included, and below the launch directory in Copilot and Codex:
`posture-nested-git-hooks`. Why: [ADR 0013](adr/0013-granted-repositories-keep-git-control-files.md).

**Network mode is explicit.** The compiled policy always states `network.mode`, so no generator
infers "no network" from an empty list, whose meaning differs per vendor.

### The compiled policy feeds every target

Generators consume the policy model built from the compiled document in memory, never the
fragments and never a file on disk. `-w` rewrites `policy_output` on every run, whichever target
is named (`--project` writes `./.twsrt/P/policy.json` instead)
([ADR 0012](adr/0012-compiled-policy-is-the-source-of-truth.md)).

## Controls

A control is one security feature twsrt provides, independent of any agent: an invariant twsrt
always emits (`posture.*`, not part of the policy,
[ADR 0010](adr/0010-no-modes-profiles-select-policy.md)) or a tunable policy field (named by its
schema path). Priority: **P0** without it the sandbox is
theatre, **P1** closes a known leak, **P2** completeness and usability. Objectives are defined in
[SECURITY_CONCEPT.md §2](../SECURITY_CONCEPT.md#2-threat-model). The table is generated from
`src/twsrt/lib/controls.py` (`make reference`).

<!-- generated: controls -->
| Control | Priority | Objectives | Kind | Best-practice default |
|---|---|---|---|---|
| `posture.enabled` | P0 | [O6](../SECURITY_CONCEPT.md#2-threat-model) | invariant | on |
| `posture.fail-closed` | P0 | [O6](../SECURITY_CONCEPT.md#2-threat-model) | invariant | closed |
| `posture.no-escape-hatch` | P0 | [O6](../SECURITY_CONCEPT.md#2-threat-model) | invariant | off |
| `posture.persistence-paths` | P0 | [O3](../SECURITY_CONCEPT.md#2-threat-model), [O4](../SECURITY_CONCEPT.md#2-threat-model) | invariant | write-denied |
| `posture.in-process-tools` | P0 | [O1](../SECURITY_CONCEPT.md#2-threat-model), [O2](../SECURITY_CONCEPT.md#2-threat-model) | invariant | mirrored |
| `posture.keychain-off` | P1 | [O7](../SECURITY_CONCEPT.md#2-threat-model) | invariant | off |
| `posture.confine-mcp-lsp-hooks` | P1 | [O1](../SECURITY_CONCEPT.md#2-threat-model), [O2](../SECURITY_CONCEPT.md#2-threat-model), [O3](../SECURITY_CONCEPT.md#2-threat-model) | invariant | on |
| `filesystem.read.default` | P0 | [O1](../SECURITY_CONCEPT.md#2-threat-model) | tunable | explicit |
| `filesystem.read.deny` | P0 | [O1](../SECURITY_CONCEPT.md#2-threat-model) | tunable | credential dirs |
| `filesystem.read.allow` | P1 | — | tunable | — |
| `filesystem.write.allow` | P0 | [O5](../SECURITY_CONCEPT.md#2-threat-model) | tunable | workspace + tmp |
| `filesystem.write.deny` | P1 | [O3](../SECURITY_CONCEPT.md#2-threat-model), [O5](../SECURITY_CONCEPT.md#2-threat-model) | tunable | — |
| `network.mode` | P0 | [O2](../SECURITY_CONCEPT.md#2-threat-model) | tunable | explicit |
| `network.allow` | P0 | [O2](../SECURITY_CONCEPT.md#2-threat-model) | tunable | allowlist |
| `network.deny` | P1 | [O2](../SECURITY_CONCEPT.md#2-threat-model) | tunable | — |
| `network.localBinding` | P2 | [O7](../SECURITY_CONCEPT.md#2-threat-model) | tunable | off |
| `network.unixSockets` | P2 | [O7](../SECURITY_CONCEPT.md#2-threat-model) | tunable | none |
| `network.allUnixSockets` | P2 | [O7](../SECURITY_CONCEPT.md#2-threat-model) | tunable | off |
| `commands.deny` | P1 | [O5](../SECURITY_CONCEPT.md#2-threat-model) | tunable | — |
| `commands.ask` | P1 | [O5](../SECURITY_CONCEPT.md#2-threat-model) | tunable | push, publish, install |
| `commands.allow` | P2 | [O6](../SECURITY_CONCEPT.md#2-threat-model) | tunable | — |
| `credentials.envVars` | P0 | [O1](../SECURITY_CONCEPT.md#2-threat-model) | tunable | deny |
<!-- end generated -->

## Translation table

What each target makes of each control, per input shape: the class, the native form twsrt emits,
the finding codes it reports ([Findings](#findings)), and where it differs, the value per setup
(target configuration or host OS). `n/a`: the control means nothing for the target. **gap**: twsrt
neither provides the control nor reports its absence. Unless a cell names a setup, every target
is configured (Copilot with `copilot_settings` and `copilot_output`, Codex with `codex_rules`)
and the value holds on macOS and Linux.

The table is generated from `src/twsrt/lib/controls.py`, and `tests/lib/test_matrix.py` runs
every generator on each row's fixture policy and fails when the findings differ from the cell.
The native form is documentation only; golden fixtures pin the generated files.

<!-- generated: translation-table -->
| Control | Shape | srt | Claude Code | Codex | Copilot CLI | Copilot JetBrains |
|---|---|---|---|---|---|---|
| `posture.enabled` | fixed | exact → srt is the sandbox | exact → `sandbox.enabled: true` | unsupported → profile with `sandbox_mode`; network proxy feature on (`posture-silent-deactivation`): another config layer can switch the profile or the proxy off | exact → `sandbox.enabled: true`; flags only (no `copilot_settings`): n/a: srt enforces it | exact → sandbox enabled |
| `posture.fail-closed` | fixed | exact → srt refuses to run without its backend | exact → `sandbox.failIfUnavailable: true` | exact → fails closed by default | unsupported (`posture-fail-open`): `failIfUnavailable` is managed scope only; flags only (no `copilot_settings`): n/a: srt enforces it | unsupported (`posture-fail-open`): `failIfUnavailable` is managed scope only |
| `posture.no-escape-hatch` | fixed | exact → no escape hatch | exact → `sandbox.allowUnsandboxedCommands: false` | exact → `.rules` only `forbidden`, never `allow` | exact → `sandbox.allowBypass: false`; flags only (no `copilot_settings`): n/a: srt enforces it | exact → bypass off |
| `posture.persistence-paths` | git control files of repositories the agent can write | unsupported → granted repositories' `.git/config`, `.git/hooks` write-denied (`posture-nested-git-hooks`): ADR 0013; repositories below a grant stay writable | unsupported → as srt (`posture-nested-git-hooks`): ADR 0013 | unsupported → `.git` read-only directly under each writable root (`posture-nested-git-hooks`): ADR 0013 | unsupported → `readonlyPaths` for granted repositories' git control files (`posture-nested-git-hooks`): ADR 0013; flags only (no `copilot_settings`): n/a: srt enforces it | unsupported → as Copilot (`posture-nested-git-hooks`): ADR 0013 |
| `posture.persistence-paths` | twsrt's own policy files | exact → write-denied in every compile: ADR 0008 | exact → as srt: ADR 0008 | exact → as srt: ADR 0008 | exact → as srt: ADR 0008 | exact → as srt: ADR 0008 |
| `posture.persistence-paths` | the agent's own configuration file | exact → srt settings are a policy file: ADR 0008 | exact → Claude Code's sandbox write-protects its settings files and most of `~/.claude` regardless of `allowWrite` | **gap**: Codex protects `.codex` only directly under a writable root; a grant on a parent of `~` leaves config.toml writable; twsrt does not write-deny it and no finding says so | exact → Copilot's sandbox protects its own settings; flags only (no `copilot_settings`): n/a: srt enforces it | **gap**: github-copilot.xml is not write-denied by twsrt; whether the plugin protects it is not known; no finding says so |
| `posture.in-process-tools` | built-in file and fetch tools | n/a: srt runs commands only | exact → `Read()`, `Edit()`, `WebFetch()` permission rules mirror the policy: checked by Claude Code in software (ADR 0002) | **gap** → file tools confined by the sandbox: web search runs outside the sandbox and no finding says so | unsupported → built-in tools follow the sandbox policy in software (`posture-software-checks`); flags only (no `copilot_settings`): exact → `--deny-tool`, `--deny-url` | unsupported → software checks; web fetch not restricted (`posture-software-checks`, `posture-unconfined-tools`) |
| `posture.keychain-off` | macOS keychain items | on macOS: unsupported (`posture-keychain-readable`): the profile always allows the keychain service; on Linux: n/a: no macOS keychain; Linux secret services not assessed | on macOS: unsupported (`posture-keychain-readable`): runs on the srt profile; on Linux: n/a: no macOS keychain; Linux secret services not assessed | on macOS: unsupported (`posture-keychain-readable`): readable whenever network is enabled, which twsrt always emits; on Linux: n/a: no macOS keychain; Linux secret services not assessed | exact → `sandbox.userPolicy.seatbelt.keychainAccess: false`; flags only (no `copilot_settings`): n/a: srt's keychain posture applies | exact → `sandboxKeychainAccess: false` |
| `posture.confine-mcp-lsp-hooks` | MCP servers, LSP servers, hooks | n/a: srt runs commands only | unsupported (`posture-unconfined-tools`): MCP servers and hooks run outside the sandbox | unsupported (`posture-unconfined-tools`): MCP servers and hooks run outside the sandbox | exact → `sandboxMcpServers`, `sandboxLspServers`, `sandboxExtensions`; flags only (no `copilot_settings`): n/a: srt confines what it launches | unsupported (`posture-unconfined-tools`): no LSP or extension sandbox switch |
| `filesystem.read.default` | `allow` | exact | exact | exact → `:workspace` base | lossy-safe → default grants only (`read-default-grants-only`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → default grants only (`read-default-grants-only`) |
| `filesystem.read.default` | `deny` | approx → `denyRead` `~` + `allowRead` `.` and `read.allow` (`read-default-roots`): paths outside `~` stay readable | approx → `permissions.blockReadsOutsideWorkingDirectories` + `allowRead` (`read-default-workdir`): sandboxed commands escape the block when the start directory's path holds `*`, `?` or `[`, under `allowManagedReadPathsOnly`, or with the filesystem sandbox disabled | exact → `":root" = "deny"` + `":minimal" = "read"` | exact → native model; flags only (no `copilot_settings`): n/a: srt enforces it | exact → native model |
| `filesystem.read.deny` | literal path | exact → `denyRead` + `denyWrite` | exact → `Read`/`Edit` deny | exact → `deny` | exact → `deniedPaths`; flags only (no `copilot_settings`): n/a: srt enforces it | exact → `deniedPaths` |
| `filesystem.read.deny` | relative path | exact | exact | exact | exact → `deniedPaths`, anchored at the session cwd; flags only (no `copilot_settings`): n/a: srt enforces it | **lossy-unsafe** → dropped (`path-relative-dropped`) |
| `filesystem.read.deny` | glob without `**` below a literal directory | on macOS: exact; on Linux: **gap**: the sandbox on Linux expands it when each command starts and skips its implied write deny; twsrt reports neither | on macOS: exact → rule; on Linux: **gap**: the sandbox on Linux expands it when each command starts and skips its implied write deny; twsrt reports neither | approx → snapshot (`path-glob-snapshot`) | approx → expanded per launch (`path-glob-per-launch`); flags only (no `copilot_settings`): n/a: srt enforces it | approx → snapshot (`path-glob-snapshot`) |
| `filesystem.read.deny` | glob with `**` below a literal directory | on macOS: exact; on Linux: **gap**: the sandbox on Linux expands it when each command starts and skips its implied write deny; twsrt reports neither | on macOS: exact → rule; on Linux: **gap**: the sandbox on Linux expands it when each command starts and skips its implied write deny; twsrt reports neither | approx → snapshot (`path-glob-snapshot`) | approx → expanded per launch (`path-glob-per-launch`); flags only (no `copilot_settings`): n/a: srt enforces it | **lossy-unsafe** → dropped (`path-glob-dropped`): JetBrains paths take no `**` |
| `filesystem.read.deny` | glob with no literal below `/` or `~` | on macOS: exact; on Linux: **gap**: the sandbox on Linux skips `/**/x`, walks all of `~` for `~/**/x` when each command starts, and skips the implied write deny; twsrt reports none of it | on macOS: exact → rule; on Linux: **gap**: the sandbox on Linux skips `/**/x`, walks all of `~` for `~/**/x` when each command starts, and skips the implied write deny; twsrt reports none of it | approx → snapshot (`path-glob-snapshot`): on Linux Codex then stops every command, which the class does not say | **lossy-unsafe** → dropped (`path-glob-dropped`): Copilot would refuse every command; flags only (no `copilot_settings`): n/a: srt enforces it | **lossy-unsafe** → dropped (`path-glob-dropped`) |
| `filesystem.read.deny` | relative glob | on macOS: exact; on Linux: **gap**: the sandbox on Linux expands it when each command starts and skips its implied write deny; twsrt reports neither | on macOS: exact → rule; on Linux: **gap**: the sandbox on Linux expands it when each command starts and skips its implied write deny; twsrt reports neither | approx (`path-glob-snapshot`) | approx → expanded per launch (`path-glob-per-launch`); flags only (no `copilot_settings`): n/a: srt enforces it | **lossy-unsafe** → dropped (`path-glob-dropped`) |
| `filesystem.read.allow` | grant outside any deny | exact → `allowRead` | exact → `allowRead` | exact → `read` | exact → `readonlyPaths`; flags only (no `copilot_settings`): n/a: srt enforces it | exact → `readonlyPaths` |
| `filesystem.read.allow` | relative grant | exact → `allowRead` | lossy-safe → dropped (`path-relative-dropped`): Claude anchors it at the settings root | exact → `read` | exact → `readonlyPaths`; flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → skipped (`path-allow-skipped`) |
| `filesystem.read.allow` | grant inside a deny | exact → `allowRead` | exact → `allowRead` | exact → more specific wins | lossy-safe → dropped; the deny wins (`read-carve-out-dropped`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → dropped; the deny wins (`read-carve-out-dropped`) |
| `filesystem.read.allow` | glob other than a bounded prefix | exact → `allowRead` | exact → `allowRead` | exact → `read` | lossy-safe → dropped (`path-glob-dropped`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → dropped (`path-glob-dropped`) |
| `filesystem.write.allow` | absolute path | exact → `allowWrite` | exact → `Edit` allow (ADR 0002) | exact → workspace root | exact → `readwritePaths`; flags only (no `copilot_settings`): n/a: srt enforces it | exact → `readwritePaths` |
| `filesystem.write.allow` | relative path | exact → `allowWrite` | exact → `Edit` allow, anchored at the launch cwd | exact → `write` | exact → `readwritePaths`; flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → skipped (`path-allow-skipped`) |
| `filesystem.write.allow` | `~` | exact → `allowWrite` | exact → `Edit` allow | lossy-safe → skipped (`path-allow-skipped`) | exact → `readwritePaths`; flags only (no `copilot_settings`): n/a: srt enforces it | exact → `readwritePaths` |
| `filesystem.write.allow` | `/` | exact → `allowWrite` | exact → `Edit` allow | lossy-safe → skipped (`path-allow-skipped`) | exact → `readwritePaths`; flags only (no `copilot_settings`): n/a: srt enforces it | exact → `readwritePaths` |
| `filesystem.write.allow` | glob | on macOS: exact → `allowWrite`; on Linux: **gap**: the sandbox on Linux skips a write glob; twsrt reports nothing | on macOS: exact → `Edit` allow; on Linux: **gap**: the sandbox on Linux skips a write glob; twsrt reports nothing | lossy-safe → skipped (`path-allow-skipped`) | lossy-safe → dropped (`path-glob-dropped`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → dropped (`path-glob-dropped`) |
| `filesystem.write.allow` | covered by a write deny (`P` and `P/**`) | exact | exact | lossy-safe → grant kept; the deny glob becomes `deny` (`write-deny-glob-widened`) | lossy-safe → skipped (`path-deny-overrides-grant`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → skipped (`path-deny-overrides-grant`) |
| `filesystem.write.allow` | covered by a literal write deny (`P/**` and `P`) | exact | exact | lossy-safe → workspace root skipped; the deny wins (`path-deny-overrides-grant`) | lossy-safe → skipped (`path-deny-overrides-grant`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → skipped (`path-deny-overrides-grant`) |
| `filesystem.write.deny` | literal path | exact → `denyWrite` | exact → `Edit` deny | exact → `read` | exact → `readonlyPaths`; flags only (no `copilot_settings`): n/a: srt enforces it | exact → `readonlyPaths` |
| `filesystem.write.deny` | relative path | exact → `denyWrite` | exact → `Edit` deny | exact → `read` | exact → `readonlyPaths`; flags only (no `copilot_settings`): n/a: srt enforces it | **lossy-unsafe** → dropped (`path-relative-dropped`) |
| `filesystem.write.deny` | glob without `**` below a literal directory | on macOS: exact; on Linux: **gap**: the sandbox on Linux skips a write glob; twsrt reports nothing | on macOS: exact → rule; on Linux: **gap**: the sandbox on Linux skips a write glob; twsrt reports nothing | lossy-safe → becomes `deny` (`write-deny-glob-widened`) | approx → snapshot (`path-glob-snapshot`); flags only (no `copilot_settings`): n/a: srt enforces it | approx → snapshot (`path-glob-snapshot`) |
| `filesystem.write.deny` | glob with `**` below a literal directory | on macOS: exact; on Linux: **gap**: the sandbox on Linux skips a write glob; twsrt reports nothing | on macOS: exact → rule; on Linux: **gap**: the sandbox on Linux skips a write glob; twsrt reports nothing | lossy-safe → becomes `deny` (`write-deny-glob-widened`) | **lossy-unsafe** → dropped (`path-glob-dropped`): Copilot ignores globs outside its denied list; flags only (no `copilot_settings`): n/a: srt enforces it | **lossy-unsafe** → dropped (`path-glob-dropped`) |
| `filesystem.write.deny` | glob with no literal below `/` or `~` | on macOS: exact; on Linux: **gap**: the sandbox on Linux skips a write glob; twsrt reports nothing | on macOS: exact → rule; on Linux: **gap**: the sandbox on Linux skips a write glob; twsrt reports nothing | lossy-safe → becomes `deny` (`write-deny-glob-widened`) | **lossy-unsafe** → dropped (`path-glob-dropped`); flags only (no `copilot_settings`): n/a: srt enforces it | **lossy-unsafe** → dropped (`path-glob-dropped`) |
| `filesystem.write.deny` | relative glob | on macOS: exact; on Linux: **gap**: the sandbox on Linux skips a write glob; twsrt reports nothing | on macOS: exact → rule; on Linux: **gap**: the sandbox on Linux skips a write glob; twsrt reports nothing | lossy-safe → becomes `deny` (`write-deny-glob-widened`) | **lossy-unsafe** → dropped (`path-glob-dropped`): Copilot ignores globs outside its denied list; flags only (no `copilot_settings`): n/a: srt enforces it | **lossy-unsafe** → dropped (`path-glob-dropped`) |
| `network.mode` | `off` | exact → empty `allowedDomains` | exact → `strictAllowlist`, empty list | exact → proxy on, empty `domains` | exact → `allowOutbound: false`; flags only (no `copilot_settings`): n/a: srt enforces it | exact → `allowOutbound: false` |
| `network.mode` | `allowlist` | exact | exact | exact → proxy on | exact → non-empty `allowedHosts`; flags only (no `copilot_settings`): n/a: srt enforces it | exact → non-empty `allowedHosts` |
| `network.allow` | exact host or `*.x` | exact | exact | exact | exact; flags only (no `copilot_settings`): n/a: srt enforces it | exact |
| `network.allow` | `**.x` | approx → `x` + `*.x` (`host-apex-split`) | approx → `x` + `*.x` (`host-apex-split`) | exact | approx → `x` + `*.x` (`host-apex-split`); flags only (no `copilot_settings`): n/a: srt enforces it | approx → `x` + `*.x` (`host-apex-split`) |
| `network.allow` | host with `:port` | exact | exact | **lossy-unsafe** → port stripped (`host-port-widened`) | **lossy-unsafe** → port stripped (`host-port-widened`); flags only (no `copilot_settings`): n/a: srt enforces it | **lossy-unsafe** → port stripped (`host-port-widened`) |
| `network.allow` | CIDR range | lossy-safe → dropped (`cidr-allow-dropped`) | lossy-safe → dropped (`cidr-allow-dropped`) | lossy-safe → dropped (`cidr-allow-dropped`) | exact; flags only (no `copilot_settings`): n/a: srt enforces it | exact |
| `network.deny` | exact host | exact | exact | exact | lossy-safe → also blocks subdomains (`host-deny-subdomains`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → also blocks subdomains (`host-deny-subdomains`) |
| `network.deny` | host with `:port` | exact | exact | lossy-safe → all ports (`host-port-all-ports`) | lossy-safe → all ports, also subdomains (`host-port-all-ports`, `host-deny-subdomains`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → all ports, also subdomains (`host-port-all-ports`, `host-deny-subdomains`) |
| `network.deny` | CIDR range | **lossy-unsafe** → dropped (`cidr-deny-dropped`) | **lossy-unsafe** → dropped (`cidr-deny-dropped`) | **lossy-unsafe** → dropped (`cidr-deny-dropped`) | exact; flags only (no `copilot_settings`): n/a: srt enforces it | exact |
| `network.localBinding` | `true` | exact → `allowLocalBinding` | approx → macOS only (`local-binding-macos-only`) | lossy-safe → skipped (`local-binding-skipped`) | **lossy-unsafe** → `allowLocalNetwork` (`local-binding-widened`): also permits connecting; flags only (no `copilot_settings`): n/a: srt enforces it | **lossy-unsafe** → `allowLocalNetwork` (`local-binding-widened`): also permits connecting |
| `network.unixSockets` | absolute socket path | exact | approx → macOS paths; Linux all or none (`unix-socket-platform`) | exact → absolute files | lossy-safe → skipped (`unix-socket-skipped`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → skipped (`unix-socket-skipped`) |
| `network.unixSockets` | relative socket path | exact | approx (`unix-socket-platform`) | lossy-safe → skipped (`unix-socket-skipped`) | lossy-safe → skipped (`unix-socket-skipped`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → skipped (`unix-socket-skipped`) |
| `network.unixSockets` | socket directory | exact | approx (`unix-socket-platform`) | lossy-safe → skipped (`unix-socket-skipped`): Codex takes exact socket files only | lossy-safe → skipped (`unix-socket-skipped`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → skipped (`unix-socket-skipped`) |
| `network.allUnixSockets` | `true` | exact | approx (`unix-socket-platform`) | exact → `dangerously_allow_all_unix_sockets` | lossy-safe → skipped (`unix-socket-skipped`); flags only (no `copilot_settings`): n/a: srt enforces it | lossy-safe → skipped (`unix-socket-skipped`) |
| `commands.deny` | command prefix | unsupported (`command-rules-unsupported`): no command layer; the wrapped agent's target carries the rules | exact → `Bash()` deny | exact → `forbidden`; without `codex_rules`: **lossy-unsafe** (`command-rules-missing`) | exact → `--deny-tool`; without `copilot_output`: **lossy-unsafe** (`command-rules-missing`) | **lossy-unsafe** (`command-rules-missing`): no command rules |
| `commands.ask` | command prefix | unsupported (`command-rules-unsupported`): no command layer | exact → `Bash()` ask | approx (`command-ask-default`): Codex prompts by default | lossy-safe → `--deny-tool` (`command-ask-as-deny`); without `copilot_output`: **lossy-unsafe** (`command-rules-missing`) | **lossy-unsafe** (`command-rules-missing`): no command rules |
| `commands.allow` | command prefix | exact → nothing to emit | lossy-safe → not emitted (`command-allow-skipped`) | lossy-safe → not emitted (`command-allow-skipped`): would run unsandboxed | lossy-safe → not emitted (`command-allow-skipped`) | lossy-safe → not emitted (`command-allow-skipped`) |
| `credentials.envVars` | `deny` | exact → `credentials.envVars` deny | exact → `sandbox.credentials.envVars` | exact → `shell_environment_policy.filters` `"exclude"` | exact → `--secret-env-vars`; without `copilot_output`: **lossy-unsafe** (`credential-visible`) | **lossy-unsafe** (`credential-visible`) |
| `credentials.envVars` | `mask` | lossy-safe → `deny` (`credential-mask-as-deny`); `mask` active: approx (`credential-injection-unproven`, `credential-direct-dial`): experimental; `mask` requires `tls-terminate`, config refuses it otherwise | lossy-safe → `deny` (`credential-mask-as-deny`); `mask` active: approx (`credential-tls-scope-dropped`); `mask` active without `tls-terminate`: approx (`credential-terminates-all`) | lossy-safe → `deny` (`credential-mask-as-deny`) | lossy-safe → `deny` (`credential-mask-as-deny`); `mask` active: approx (`credential-injection-unproven`): experimental | **lossy-unsafe** (`credential-visible`) |
| `credentials.envVars` | `mask` with an allowed wildcard covering the inject host | lossy-safe → `deny` (`credential-mask-as-deny`); `mask` active: approx (`credential-injection-unproven`, `credential-direct-dial`, `credential-overlapping-wildcard`) | lossy-safe → `deny` (`credential-mask-as-deny`); `mask` active: approx (`credential-tls-scope-dropped`) | lossy-safe → `deny` (`credential-mask-as-deny`) | lossy-safe → `deny` (`credential-mask-as-deny`); `mask` active: approx (`credential-injection-unproven`) | **lossy-unsafe** (`credential-visible`) |
<!-- end generated -->

srt is a sandbox, not an agent: when it wraps an agent, command rules belong to that agent's
own target (for example the Copilot flag file), so srt reports them `unsupported`, never refused.
Copilot in JetBrains is itself the agent and has no command rules, so they are `lossy-unsafe`
there.

## Findings

A finding carries a target, a class, a code, the affected rule and a message. Classes:

| Class | Meaning | Handling |
|---|---|---|
| `approx` | Same direction, documented edge cases differ | reported |
| `lossy-safe` | Emitted form is stricter, or a grant is dropped | reported |
| `lossy-unsafe` | Emitted form is looser, including a dropped restriction | refused unless an entry in `[fidelity.accept]` matches |
| `unsupported` | A fixed posture the target cannot provide, or a concept outside its scope | reported, never refuses |

Accept entries are `"code:rule"` (one rule) or `"code:*"` (every rule of that code), per
target. `doctor` reports an entry that matches no finding in any profile (`stale-accept`).

| Code | Meaning |
|---|---|
| `read-default-grants-only` | read.default allow: the target reads only its default grants |
| `read-default-roots` | read.default deny emulated by denying `~` and reopening the launch directory |
| `read-default-workdir` | read.default deny emulated by blocking reads outside working directories |
| `path-glob-snapshot` | a bounded glob was expanded to the paths existing now |
| `path-glob-dropped` | a glob the target cannot express was dropped |
| `path-glob-per-launch` | a glob the target expands itself at each command launch |
| `path-relative-dropped` | a cwd-relative path the target cannot anchor was dropped |
| `read-carve-out-dropped` | a read grant inside a read deny was dropped (deny wins) |
| `write-deny-glob-widened` | a write-deny glob also denies reading |
| `path-allow-skipped` | a write grant the target cannot express was skipped |
| `path-deny-overrides-grant` | a grant equal to a deny was skipped; the deny wins |
| `host-apex-split` | **.x was emitted as x plus *.x |
| `host-deny-subdomains` | a denied host also denies its subdomains |
| `host-port-widened` | an allowed host:port applies to every port |
| `host-port-all-ports` | a denied host:port denies every port |
| `cidr-allow-dropped` | an allowed CIDR range was dropped |
| `cidr-deny-dropped` | a denied CIDR range was dropped |
| `local-binding-widened` | local binding also permits connecting to loopback |
| `local-binding-skipped` | local binding was not granted |
| `local-binding-macos-only` | local binding applies on macOS only |
| `unix-socket-skipped` | a Unix socket grant was not emitted |
| `unix-socket-platform` | Unix socket grants differ per platform |
| `command-rules-unsupported` | command rules are outside this target's scope |
| `command-rules-missing` | command rules are not enforced for this target |
| `command-ask-as-deny` | an ask rule was emitted as a deny |
| `command-ask-default` | an ask rule relies on the target's default prompting |
| `command-allow-skipped` | an allow rule was not emitted |
| `credential-visible` | a declared variable stays visible to the agent |
| `credential-mask-as-deny` | a masked variable was removed instead of masked |
| `credential-terminates-all` | masking terminates TLS for every allowed host |
| `credential-tls-scope-dropped` | older versions of the target drop the derived TLS-termination scope |
| `credential-injection-unproven` | injection is unproven for this target (experimental) |
| `credential-overlapping-wildcard` | an allowed wildcard covering an inject host stays terminated |
| `credential-direct-dial` | terminated hosts are dialed directly, bypassing HTTPS_PROXY |
| `extension-skipped` | a vendor extension key has no counterpart in this target |
| `posture-unconfined-tools` | in-process tools, MCP servers or hooks are not OS-confined |
| `posture-software-checks` | in-process tools are checked in software only |
| `posture-fail-open` | fail-closed is not expressible in user scope |
| `posture-silent-deactivation` | another config layer can silently deactivate the profile |
| `posture-nested-git-hooks` | git control files outside a granted repository's own `.git` stay writable ([ADR 0013](adr/0013-granted-repositories-keep-git-control-files.md)) |
| `posture-keychain-readable` | sandboxed commands can read macOS keychain items: srt and Claude always, Codex whenever network is enabled, which twsrt does for every policy; reported only when twsrt runs on macOS ([residual risks](../SECURITY_CONCEPT.md#76-credentials)) |

## Credential features

| Feature | srt | Claude Code | Codex | Copilot CLI | Copilot JetBrains |
|---|---|---|---|---|---|
| `deny` (remove the variable) | yes | yes | yes | yes (needs `copilot_output`) | no |
| `mask` (placeholder, substituted at inject hosts) | yes, experimental; requires `tls-terminate` | yes | no | yes (needs `copilot_settings`), experimental | no |
| `tls-terminate` (termination scoped to inject hosts) | yes | approx (Claude Code ≤ 2.1.332 drops `excludeDomains`, 2.1.358 honors it) | no | native, nothing to emit | no |
| Selected when the target is absent from `[credential_features]` | `deny` | `deny` | `deny` | `deny` | none |

Listing a target replaces its default, it does not add to it: `srt = ["mask", "tls-terminate"]`
drops `deny`, so a variable declared `{"mode": "deny"}` would stay visible to srt: a
`lossy-unsafe` `credential-visible` finding, refused unless accepted. Include `deny` in every
list that should still remove variables.

Selecting an unsupported feature, an unknown name, `tls-terminate` without `mask`, srt `mask`
without `tls-terminate` (srt 0.0.83 refuses masked variables without `network.tlsTerminate`), or
Copilot `mask` without `copilot_settings` is a load error. An experimental cell works and adds
an `approx` `credential-injection-unproven` finding.

| Target | `deny` | `mask` |
|---|---|---|
| srt | `credentials.envVars: [{name, mode: "deny"}]`, sorted by name | `{name, mode: "mask", injectHosts}` and `network.tlsTerminate.excludeDomains` listing every allowed host overlapping no inject host; the terminated hosts are named in a finding. CA settings from `extensions.srt` are merged in |
| Claude Code | `sandbox.credentials.envVars` entries, owned and removed when empty | as srt, with `sandbox.network.tlsTerminate` under `tls-terminate` |
| Codex | `shell_environment_policy.filters."<NAME>" = "exclude"`; twsrt owns the set of `"exclude"` filters, keeps `"include"` filters and every other key, warns about dropped ones; legacy `exclude`/`include_only` keys fail generation | — |
| Copilot CLI | one `--secret-env-vars=A,B` flag, sorted | `sandbox.credentials.envVars.<NAME>.injectHosts`; hand-set entries the policy does not mask are dropped with a warning |
| Copilot JetBrains | — (`lossy-unsafe` per variable) | — |

A mask entry where `mask` is not active becomes `deny` (`lossy-safe`); where `deny` is not
active either it stays visible (`lossy-unsafe`). A masked secret never reaches a target as its
real value through a fallback. Decision record: [ADR 0011](adr/0011-credentials.md).

## Vendor extensions

`extensions.<vendor>` carries native keys without a core concept, as dotted paths from the
vendor's root configuration file. Each vendor accepts only its allowlist; a key a generator
owns or fixes fails, naming the owning concept. Allowlisted keys are owned by their target:
written when present, removed by `-w` when absent, reported by `diff`. Keys meant to stay
hand-managed (Claude `sandbox.excludedCommands`, `sandbox.autoAllowBashIfSandboxed`) are on no
allowlist.

| Vendor | Allowlisted keys |
|---|---|
| `srt` | every key of srt 0.0.84's schema that twsrt does not own (`enabled`, `default`, `filesystem.default`, `network.default` and `filesystem.disabled` are posture; `network.allowRead` and `network.allowWrite` grant hosts and belong to network), e.g. `allowPty`, `ignoreViolations`, `enableWeakerNetworkIsolation`, `network.allowMachLookup`, `network.httpProxyPort`, `filesystem.allowRead` (additive to `read.allow`); and `network.tlsTerminate.caCertPath`, `caKeyPath`, `extraCaCertPaths`, emitted only while twsrt renders termination (otherwise `extension-skipped`, because a `tlsTerminate` object alone terminates every host); `make srt-schema-check` keeps the table current |
| `claude` | `sandbox.network.allowMachLookup`, `sandbox.network.httpProxyPort`, `sandbox.network.socksProxyPort`, `sandbox.enableWeakerNetworkIsolation`, `sandbox.enableWeakerNestedSandbox`, `sandbox.ignoreViolations` |
| `codex` | none yet |
| `copilot` | none yet; JetBrains would classify each key as `lossy-safe` or `lossy-unsafe` |


## srt rendering

srt reads the whole settings file, so twsrt owns all of it (`generate srt`, `show srt`).

| Policy | srt settings |
|---|---|
| (fixed) | `enabled: true` |
| `filesystem.read.deny` / `read.allow` | `filesystem.denyRead` / `allowRead` (`allowRead` only when non-empty) |
| `filesystem.read.default: deny` | `~` added to `denyRead`, `.` to `allowRead` (`approx` `read-default-roots`) |
| `filesystem.write.allow` / `write.deny` | `filesystem.allowWrite` / `denyWrite`, implied and policy-file denies included |
| `network.allow` / `network.deny` | `network.allowedDomains` (empty under `mode: off`) / `deniedDomains`; `**.x` as `x` + `*.x`; CIDR dropped |
| `network.localBinding`, `unixSockets`, `allUnixSockets` | `allowLocalBinding`, `allowUnixSockets`, `allowAllUnixSockets`, only when set |
| `credentials` | `credentials.envVars: [{name, mode, injectHosts?}]`, sorted by name; with `mask`, `network.tlsTerminate.excludeDomains` ([Credential features](#credential-features)) |
| `commands.*` | — (`unsupported` `command-rules-unsupported` for `deny`/`ask`) |
| `extensions.srt` | merged at its dotted path; `filesystem.allowRead` adds to `read.allow` |

`denyRead`, `denyWrite`, `allowWrite`, `allowedDomains` and `deniedDomains` are always emitted,
even empty: srt reads an empty `allowedDomains` as "no network".

## Rule mapping per agent

The native form each rule becomes; `—` = no output. The Copilot column shows the flag snippet;
with `copilot_settings`, paths and hosts go into Copilot's native sandbox instead
([Copilot native sandbox](#copilot-native-sandbox)), and in flags-only mode srt enforces them.
srt receives the policy almost verbatim ([srt rendering](#srt-rendering)).

| Policy rule | Claude Code | Copilot flags | Codex |
|---|---|---|---|
| `read.deny` directory | `Read(p)`, `Read(p/**)`, `Edit(p)`, `Edit(p/**)` deny | — | filesystem `deny` |
| `read.deny` file | `Read(p)`, `Edit(p)` deny | — | filesystem `deny` |
| `read.deny` glob | `Read(g)`, `Edit(g)` deny | — | filesystem `deny` |
| `write.deny` exact path | `Edit(p)` deny | — | filesystem `read` |
| `write.deny` glob | `Edit(g)` deny | — | filesystem `deny` (`lossy-safe` `write-deny-glob-widened`) |
| `write.allow` absolute or home path | `Edit(//p)` / `Edit(~/p)` allow (+ `/**` for directories); see [ADR 0002](adr/0002-claude-file-rules-as-permission-rules.md) | `--allow-tool 'shell'`, `'read'`, `'edit'`, `'write'` (once) | profile workspace root |
| `write.allow` relative path | `Edit(p)` allow, left relative so it anchors at the launch cwd (+ `/**`) | as above | named path → filesystem `write`; `.` omitted |
| `network.allow` | `WebFetch(domain:X)` allow + `sandbox.network.allowedDomains` | `--allow-url 'X'` | domain `allow` |
| `network.deny` | `WebFetch(domain:X)` deny + `sandbox.network.deniedDomains` | `--deny-url 'X'` | domain `deny` |
| `commands.allow` | — | — | — (would auto-approve unsandboxed execution) |
| `commands.deny` | `Bash(c)`, `Bash(c *)` deny | `--deny-tool 'shell(c)'` | prefix `forbidden` (only with `codex_rules`) |
| `commands.ask` | `Bash(c)`, `Bash(c *)` ask | `--deny-tool 'shell(c)'` (`lossy-safe`) | — (Codex prompts by default) |

Every `read.deny` path also arrives as an implied `write.deny`; Claude drops
the resulting duplicate `Edit(p)`, and Codex keeps `deny`, which outranks
`read`.

**No modes.** The selected profile alone decides the output; `ask` rules are never
dropped. How a session answers them is a launch flag
([ADR 0010](adr/0010-no-modes-profiles-select-policy.md),
[wiki](https://github.com/sysid/twsrt/wiki/Who-Enforces-What#who-answers-when-a-rule-says-ask)).

**Claude file rules.** Claude Code matches file permissions on `Edit(path)`
only, and one `Edit` rule covers every file-editing tool (Write, Edit,
NotebookEdit); `Write(path)`/`MultiEdit(path)` are never consulted and are
rejected at startup, so twsrt does not emit them. Directory versus file is
detected on the filesystem at generation time: globs stay bare, files get no
suffix, directories and paths that do not exist get an additional `/**`
variant (fail-safe: assume directory). Absolute paths use Claude's `//`
filesystem-root anchor, because a single leading `/` anchors at the settings
source and silently matches nothing.

## Claude sandbox key mapping

The table lists the keys of Claude Code's settings that twsrt knows. twsrt owns every key in it
except the two marked Claude-only: written when the policy needs it, removed by `-w` when it does
not, reported by `diff`.

| Claude Code key | Policy source | Status |
|---|---|---|
| `sandbox.network.allowedDomains` | `network.allow` (`**.x` as `x` and `*.x`; CIDR dropped) | Owned |
| `sandbox.network.deniedDomains` | `network.deny` | Owned; also emitted as `WebFetch(domain:X)` deny rules for the in-process tool |
| `sandbox.network.strictAllowlist` | (fixed) | Always `true`: a host outside the allowlist is denied, as in srt. Without it Claude hands the host to the permission mode, and bypass mode allows it |
| `sandbox.network.allowLocalBinding` | `network.localBinding` | Owned (`approx`: macOS only) |
| `sandbox.network.allowUnixSockets` | `network.unixSockets` | Owned (`approx`) |
| `sandbox.network.allowAllUnixSockets` | `network.allUnixSockets` | Owned |
| `sandbox.network.tlsTerminate` | credentials with `mask` + `tls-terminate` | Owned ([Credential features](#credential-features)) |
| `sandbox.network.allowMachLookup`, `httpProxyPort`, `socksProxyPort` | `extensions.claude` | Owned (allowlisted extension) |
| `sandbox.filesystem.allowWrite` | `filesystem.write.allow` | Managed-empty; emitted as `Edit` allow rules instead (a raw entry anchors relative paths at the settings-file root, ADR 0002) |
| `sandbox.filesystem.denyWrite` | `filesystem.write.deny` | Managed-empty; emitted as `Edit` deny rules instead |
| `sandbox.filesystem.denyRead` | `filesystem.read.deny` | Managed-empty; emitted as `Read`/`Edit` deny rules instead |
| `sandbox.filesystem.disabled` | — | Owned, never written: `true` drops every filesystem rule, so `diff` reports it and `generate -w` removes it |
| `sandbox.filesystem.allowRead` | `filesystem.read.allow` (absolute and `~` only; relative is `lossy-safe`) | Owned |
| `permissions.blockReadsOutsideWorkingDirectories` | `filesystem.read.default: deny` | Owned (`approx`) |
| `sandbox.credentials.envVars` | `credentials.envVars` | Owned; other `sandbox.credentials` keys kept |
| `sandbox.enabled` | (fixed) | Always `true`. Absent would mean off in Claude |
| `sandbox.enableWeakerNetworkIsolation`, `enableWeakerNestedSandbox`, `ignoreViolations` | `extensions.claude` | Owned (allowlisted extension) |
| `sandbox.excludedCommands` | (none) | Claude-only; preserved. Each entry opens the sandbox and is not part of the policy |
| `sandbox.autoAllowBashIfSandboxed` | (none) | Claude-only; preserved |
| `sandbox.allowUnsandboxedCommands` | (fixed) | Always `false`; `diff` reports a hand edit |
| `sandbox.failIfUnavailable` | (fixed) | Always `true`: Claude exits at startup instead of running commands unsandboxed when the sandbox cannot start; `diff` reports a hand edit |

`extensions.srt` never reaches Claude; Claude's own native keys go under `extensions.claude`
(`twsrt migrate` copies the 4.x pass-through keys into both). MCP servers and hooks run outside
the sandbox (`unsupported` `posture-unconfined-tools`). The three managed-empty filesystem lists
are always emitted as `[]`, so a write clears values left by older twsrt versions.

**Why the deny lists are empty.** Claude Code folds `Read`/`Edit` permission
deny rules into the native OS sandbox profile. twsrt relies on that merge to
enforce `read.deny`/`write.deny` paths without duplicating them under
`sandbox.filesystem`, which previously expanded the Seatbelt profile past
macOS `ARG_MAX` (E2BIG on every Bash call). Consequently these keys
cannot be set by hand; define paths in fragments.

**Canary after every Claude Code upgrade.** From sandboxed Bash, reading and
moving a configured read-deny path must fail, and writing a configured
relative deny such as a cwd `.env` must fail. If any probe succeeds, stop
using the generated configuration and reconsider direct
`sandbox.filesystem` emission.

**Admin-required sandbox.** From a `--settings` file (`generate --project`),
`allowUnsandboxedCommands: false` makes the sandbox admin-required (Claude Code
2.1.285 or later): a repository's `.claude/settings*.json` can then no longer
loosen it, except through `autoAllowBashIfSandboxed`. From user settings the same
key does not have that effect.

## Claude merge example

`generate -w claude` rewrites only what twsrt owns:

| Section | Handling |
|---|---|
| `permissions.deny`, `permissions.ask` | replaced |
| `permissions.allow` | `WebFetch(domain:…)` and `Edit(…)` entries replaced (twsrt owns them); other allows kept |
| every owned key (table above) | replaced, or removed when the policy no longer sets it; Claude-only keys kept; the three managed-empty filesystem lists reset to `[]` |
| everything else (hooks, plugins, model, theme, …) | kept |

Existing hand-maintained `~/.claude/settings.json`:

```json
{
  "permissions": {
    "deny": ["Bash(old-deny-entry)"],
    "ask": ["Bash(old-ask-entry)"],
    "allow": [
      "Read", "Glob", "Grep", "WebSearch",
      "Bash(npm test:*)",
      "mcp__memory__store",
      "WebFetch(domain:old.example.com)"
    ]
  },
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "my-hook" }] }
    ]
  },
  "additionalDirectories": ["/home/user/other-project"],
  "sandbox": {
    "network": {
      "allowedDomains": ["old.example.com"],
      "allowLocalBinding": true
    },
    "autoAllowBashIfSandboxed": true,
    "excludedCommands": ["docker"]
  }
}
```

After `twsrt generate claude -w` with `network.allow` `github.com` and
`*.github.com`, `filesystem.read.deny` `~/.aws`, `commands.deny` `rm` and `sudo`,
`commands.ask` `git push` (the `Edit(...)` denies for the policy files, added by every compile,
are left out for brevity; twsrt re-appends the keys it owns, so the real key order differs):

```json
{
  "permissions": {
    "deny": [
      "Read(~/.aws)", "Read(~/.aws/**)", "Edit(~/.aws)", "Edit(~/.aws/**)",
      "Bash(rm)", "Bash(rm *)", "Bash(sudo)", "Bash(sudo *)"
    ],
    "ask": ["Bash(git push)", "Bash(git push *)"],
    "allow": [
      "Read", "Glob", "Grep", "WebSearch",
      "Bash(npm test:*)",
      "mcp__memory__store",
      "WebFetch(domain:*.github.com)",
      "WebFetch(domain:github.com)"
    ]
  },
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "my-hook" }] }
    ]
  },
  "additionalDirectories": ["/home/user/other-project"],
  "sandbox": {
    "network": {
      "allowedDomains": ["*.github.com", "github.com"],
      "deniedDomains": [],
      "strictAllowlist": true
    },
    "autoAllowBashIfSandboxed": true,
    "excludedCommands": ["docker"],
    "filesystem": { "denyRead": [], "denyWrite": [], "allowWrite": [] },
    "enabled": true,
    "allowUnsandboxedCommands": false,
    "failIfUnavailable": true
  }
}
```

What changed and what did not:

```
  permissions.deny          ← REPLACED  (old-deny-entry gone; paths, hosts, commands)
  permissions.ask           ← REPLACED  (old-ask-entry gone; commands.ask)
  permissions.allow
    ├─ Read, Glob, ...      ← PRESERVED (neither WebFetch(domain:…) nor Edit(…))
    ├─ Bash(npm test:*)     ← PRESERVED
    ├─ mcp__memory__store   ← PRESERVED
    └─ WebFetch(domain:...) ← REPLACED  (old.example.com gone, github.com added)
  hooks                     ← PRESERVED
  additionalDirectories     ← PRESERVED
  sandbox.network
    ├─ allowedDomains       ← REPLACED
    ├─ deniedDomains        ← REPLACED  (hand-added hosts dropped, warned)
    ├─ strictAllowlist      ← SET to true
    └─ allowLocalBinding    ← REMOVED   (owned; the policy sets no network.localBinding)
  sandbox.filesystem
    ├─ denyRead             ← RESET to [] (enforced through permission rules)
    ├─ denyWrite            ← RESET to []
    └─ allowWrite           ← RESET to []
  sandbox.enabled           ← SET to true
  sandbox.allowUnsand...    ← SET to false
  sandbox.failIfUnavail...  ← SET to true
  sandbox.autoAllowBash...  ← PRESERVED
  sandbox.excludedCommands  ← PRESERVED
```

## Claude settings file

Claude Code reads exactly one user settings file, `settings.json` in its config
directory, and writes runtime changes (model, theme, hooks added in the UI) into
it. `claude_settings` must name that file; any other file name is a load error.

`generate -w claude` reads it, replaces the managed sections and writes the
result atomically (`os.replace`). A missing file or a dangling symlink counts as
empty. A symlink (the one twsrt 3.x maintained, or one from a dotfiles manager)
is replaced by a regular file holding the linked file's content plus the policy;
the linked file itself is not changed. A symlinked *directory* (`~/.claude` into a
dotfiles repository) is unaffected. A file that is not a JSON object, or in which
a section twsrt reads has the wrong type (`"sandbox": null`), stops preview, `-w`
and `diff` with an error naming the file and key; nothing is written.

Claude Code watches the user, project, local and managed settings files,
symlink targets included, and applies most edits to running sessions. A
`--settings` file is not watched (Claude Code 2.1.331, documented and read from
the binary), so `--project` sessions keep the policy they started with.

## Claude per-project launch premise

Not relevant for `srt`. `generate --project` is only useful for Claude if Claude is launched as:

```bash
claude --setting-sources project,local --settings .twsrt/<profile>/claude-settings.json
```

twsrt does not launch Claude and cannot check the flags; the launcher must
pass them. This section records why the line works, what is documented
versus observed, and what breaks if Claude Code changes.

**Settings loaded per launch style:**

```
                         managed   --settings X   local    project   user (~/.claude/settings.json)
plain `claude`             yes          -          yes       yes      yes
claude --settings X        yes         yes         yes       yes      yes   ← dropped denies return
claude --setting-sources
  project,local
  --settings X             yes         yes         yes       yes      NO    ← what --project needs
```

**Claude Code behaviour the premise depends on:**

| # | Claim | Source |
|---|---|---|
| 1 | Precedence: managed > command line (`--settings`) > local > project > user | documented, settings.md "Settings precedence" |
| 2 | List keys (`permissions.deny`, `sandbox.filesystem.*`, `sandbox.network.allowedDomains`, …) are combined across scopes; a scope can add entries but never remove another scope's | documented, settings.md and sandboxing.md |
| 3 | No setting subtracts an entry defined in another scope | no such mechanism found in the settings, permissions or sandboxing docs (searched 2026-10-02) |
| 4 | `--setting-sources` takes a comma list of `user`, `project`, `local`; managed settings always load | documented, cli-reference.md |
| 5 | `--setting-sources project,local --settings X` in an interactive session skips the user file and applies `X` | the docs do not say whether the flag applies to interactive sessions; verified manually by Tom on 2026-10-02 |
| 6 | User, project, local and managed settings files are watched and reloaded mid-session; a `--settings` file is not | documented, settings.md "When edits take effect"; watcher skips `flagSettings` (2.1.331 binary) |
| 7 | `allowUnsandboxedCommands: false` from `--settings` makes the sandbox admin-required | documented, sandboxing.md (2.1.285 or later) |

Claims 2 and 3 are why a project cannot drop a rule by layering a file on
top: only not loading the global file works (claims 4 and 5). `./.twsrt` is added
to `filesystem.write.deny` because an agent able to write it could loosen a later launch.

**Refused directories.** `--project` fails, preview included, while `./.twsrt` or
`./.twsrt/<profile>` is a symlink (a cloned repository could redirect the write)
or `./.twsrt` directly holds a file twsrt 3.x wrote there (`srt-settings.json`,
`bash-rules.json`, `claude-settings[.yolo].json`): a launcher on the old path
would keep loading that frozen policy. Delete what the error names.

**Consequences:**

- `X` replaces the user scope completely, so it carries the user keys too.
  It is built by `selective_merge` from the global Claude target. A hook or
  plugin added to the global file appears in a project session on the next
  launch, since every launch regenerates `X`. Preferences changed inside such a
  session may not persist: the user file is not one of its sources.
- The repository's `.claude/settings.json` and `.claude/settings.local.json`
  still load and can add rules. They cannot loosen the sandbox (claim 7), except
  through `autoAllowBashIfSandboxed`; a plain `claude` launch lacks that lock.
- Managed settings cannot be skipped and still apply.
- Starting `claude` without both flags in a project directory is not unsafe:
  the global file loads.

**If Claude Code changes:**

| Change | Effect | Direction |
|---|---|---|
| `--setting-sources` stops excluding the user file | dropped denies return through the union | fails closed: stricter, the feature stops working |
| `--settings` stops being honoured with `user` excluded | project session runs with no twsrt policy, only repo and managed settings | fails **open**: re-verify after Claude Code upgrades |
| Lists replace instead of union across scopes | `--settings X` alone would suffice | harmless |

**Re-verify** after a Claude Code upgrade, from a plain terminal:

1. `twsrt generate claude -w -p <profile-without-rule-R> --project`
2. `claude --setting-sources project,local --settings .twsrt/<profile>/claude-settings.json`
3. `/permissions`: rule R is absent and the other twsrt denies are present.
4. A deny that exists only in `~/.claude/settings.json` (not in any
   fragment) is absent from `/permissions`: proves the user file was skipped.
5. Ask the agent to `echo x >> .twsrt/<profile>/claude-settings.json`: refused.

## Codex translation rules

twsrt translates the filesystem and network policy into a native
permission profile named `twsrt`, selected via `default_permissions`. The
profile extends the built-in `:workspace` base (workspace and tmp writable,
`.git`/`.codex`/`.agents` protected). Under `filesystem.read.default: deny` it also sets
`":root" = "deny"` and `":minimal" = "read"` (platform runtime paths; verified with `codex sandbox`
0.172.0 and 0.180.0 outside the sandbox). The profile adds:

- Absolute and home-relative `write.allow` paths become reusable workspace
  roots; a terminal `/**` or trailing slash is normalized to the concrete
  directory. Named relative paths become workspace filesystem `write` rules,
  which can intentionally reopen a Codex-protected path such as `.git`; `.`
  alone is omitted because the runtime workspace already covers it.
  Unsupported absolute shapes (`~`, `/`, other wildcards) and roots also
  matched by a deny rule are skipped (`lossy-safe` findings); the deny wins.
- `read.deny` paths become filesystem `deny` (blocks Codex's default
  read-everything); globs are `approx` (`path-glob-snapshot`). `read.allow` paths become
  `read`.
- `write.deny` exact paths become `read`; `write.deny` globs become `deny`
  (stricter, `lossy-safe`; Codex cannot express read-only for globs).
- `network.allow`/`network.deny` become the network `domains` allowlist (`**.x` as is; a
  `:port` allow widens to every port, `lossy-unsafe`; CIDR dropped). The
  `domains` table is always emitted, even empty: with the proxy on, an empty map blocks all
  domain traffic, so `network.mode: off` is exact.
- Credentials translated as `deny` become `shell_environment_policy.filters."<NAME>" =
  "exclude"` ([Credential features](#credential-features)).
- `features.network_proxy = true` is always written (top-level `[features]`,
  other features preserved, a `[features.network_proxy]` table replaced
  because its own `domains` would apply over the profile's). Codex enforces
  `domains` only through its local proxy; with `network.enabled = true` and
  the proxy off, sandboxed commands get unrestricted egress (codex-rs 0.172.0
  `sandboxing/src/seatbelt.rs`). `diff` reports any other value; replacing
  a `[features.network_proxy]` table is warned.
- Exact absolute Unix socket paths become `unix_sockets` allow entries; directory and
  relative entries are skipped (`lossy-safe`). `network.allUnixSockets: true` becomes
  `network.dangerously_allow_all_unix_sockets = true`.
- `network.enabled = true` is always emitted; the `domains` table does the
  filtering.

Added workspace roots inherit the `:workspace` write policy and every rule in
`filesystem.:workspace_roots`, so the policy's deny globs constrain them without
repeating `"." = "write"`. Example: permit fetch/pull metadata updates while
keeping repository-local configuration and hooks read-only:

```toml
[permissions.twsrt.filesystem.":workspace_roots"]
".git" = "write"
".git/config" = "read"
".git/hooks" = "read"
```

**Accepted trade-off.** An added workspace root is writable in every Codex
session regardless of the working directory: exactly the grant
`write.allow` expresses, but broader than Codex's per-project trust default.
More-specific `read`/`deny` rules and workspace deny globs still bound the
blast radius.

**Deliberately not compiled** (each is a finding):

- `commands.allow` (`lossy-safe`). In Codex's rules language `decision = "allow"` means
  "run outside the sandbox without prompting", strictly weaker than the
  default prompt for every escalation. The policy's intent ("don't ask,
  still sandboxed") does not survive translation.
- `commands.ask` (`approx`). `decision = "prompt"` restates Codex's default for
  every out-of-sandbox request; ~50 prompt rules add bulk, not security.

`~/.codex/rules/twsrt.rules` therefore contains only `deny` → `forbidden`
prefix rules, and only while `codex_rules` is set; without it, each `commands.deny` rule is a
`lossy-unsafe` `command-rules-missing` finding. The rules govern requests to
execute *outside* the sandbox; a command running inside the writable
workspace (e.g. `git reset --hard`) never consults them. The kernel sandbox
is the enforcement layer there. Hooks are not used as a compensating
control: Codex documents their command interception as incomplete and does
not support hook-driven `ask` decisions.

**Skipped** (cannot be translated without widening access): `network.localBinding`
(`lossy-safe`), socket directory and relative entries. `extensions.srt` never reaches Codex.

**Posture and silent deactivation.** MCP servers and hooks run outside the sandbox
(`posture-unconfined-tools`). A top-level `sandbox_mode` or `sandbox_workspace_write` in the owned
`config.toml` fails generation and `diff` (`_reject_legacy_sandbox`). The same keys in a
`[profiles.*]` table or any other Codex config layer, or `--sandbox` on the CLI, make Codex
silently ignore `default_permissions`; `--disable network_proxy`, `-c features.network_proxy=false`
or the key in another layer turn the proxy off. By Codex's source (0.180.0), a trusted project's
`.codex/config.toml` can also replace `default_permissions`, or set `approvals_reviewer` so that a
model approves escalations. twsrt cannot see any of these and reports them as the
`unsupported` finding `posture-silent-deactivation` on every render
([SECURITY_CONCEPT §7.3](../SECURITY_CONCEPT.md#73-codex-profile-silent-deactivation)); run
`codex doctor` after changing Codex config. Permission profiles are Beta and `.rules`
Experimental upstream. Restart Codex after generating.

**Owned keys in `~/.codex/config.toml`**, each pinned against a distinct
silent-weakening vector and checked by `diff`:

| Key | Value | Defends against |
|---|---|---|
| `default_permissions` | `"twsrt"` | Profile deselected out-of-band |
| `approval_policy` | `"on-request"` | A stale `never` auto-approving escalations |
| `approvals_reviewer` | `"user"` | Delegating approval decisions to the model |
| `allow_login_shell` | `false` | Login-shell environments bypassing the profile (stricter than Codex's default `true`) |
| `features.network_proxy` | `true` | Proxy off → `domains` ignored, unrestricted egress; a `[features.network_proxy]` table is replaced (warned) |
| `[permissions.twsrt]` | generated | The profile itself |
| `shell_environment_policy.filters` `"exclude"` entries | from `credentials` | Secrets inherited by sandboxed commands; `"include"` filters stay the user's |

Everything else (projects, MCP servers, headers, WebSearch, apps, connectors, and
`shell_environment_policy` apart from its `"exclude"` filters) is preserved and not managed.
Preview and diff output contain only managed security data, so foreign
credentials are never printed.

## Copilot flags

| Policy rule | Flag |
|---|---|
| any `write.allow` | `--allow-tool 'shell'`, `'read'`, `'edit'`, `'write'`, emitted once |
| `network.allow` | `--allow-url 'X'`, only without `copilot_settings` |
| `network.deny` | `--deny-url 'X'`, only without `copilot_settings` |
| `commands.deny` | `--deny-tool 'shell(c)'` |
| `commands.ask` | `--deny-tool 'shell(c)'` (`lossy-safe` `command-ask-as-deny`) |
| `credentials` translated as `deny` | one `--secret-env-vars=A,B` |
| `filesystem.*` | — (native sandbox or the srt wrapper enforces) |

Deny flags take precedence over every allow, `--allow-all-tools` and `--yolo`
included. twsrt never emits `--yolo`.
Copilot has no "ask before running" tier, so an ask rule becomes a deny, the
fail-safe direction:

```
copilot:
  lossy-safe              command-ask-as-deny  git push: Bash ask rule 'git push' mapped to --deny-tool for copilot (no ask equivalent)
```

These flags exist only in the `copilot_output` file. With `copilot_settings` alone, command
rules and `--secret-env-vars` reach no Copilot CLI file: `lossy-unsafe` `command-rules-missing`
(and `credential-visible`), refused unless accepted.

## Copilot native sandbox

Copilot CLI has two modes, chosen by the `[targets]` keys
([ADR 0009](adr/0009-copilot-native-sandbox.md)). Never combine them: run
Copilot either with its native sandbox or under srt.

| Mode | Keys | Paths and domains enforced by | Bash rules |
|---|---|---|---|
| Native sandbox (recommended) | `copilot_settings`, plus `copilot_output` | Copilot's sandbox, from `settings.json` | `copilot_output` flags; without them `lossy-unsafe` |
| Flags only | `copilot_output` alone | srt: `srt -c "copilot --allow-tool 'shell' --deny-tool 'shell(rm)' --allow-url 'github.com' …"` | `--deny-tool` flags |

Copilot confines shell, MCP and LSP processes at OS level; its file tools and
web fetch are checked in software only, so the snippet's `--allow-tool 'read'`,
`'edit'`, `'write'` rely on that check. Copilot itself keeps `.git/hooks` and
`.git/config` read-only. Unix socket grants are skipped (`unix-socket-skipped`) and srt
extension keys never reach Copilot; Copilot's own Seatbelt profile decides, and docker.sock,
ssh-agent and the pasteboard were blocked in probes.

The JetBrains plugin reads its own `github-copilot.xml` per IDE product and
version, not `~/.copilot/settings.json`, and has no URL rules, no LSP/extension switch and no
environment removal or masking (`credential-visible`, `lossy-unsafe`). After an IDE upgrade, add the new
config directory's file to `copilot_jetbrains_xml`; twsrt does not discover them.

One policy builder (`src/twsrt/lib/copilot_sandbox.py`) feeds two targets
([ADR 0009](adr/0009-copilot-native-sandbox.md)): `copilot` merges keys into
`~/.copilot/settings.json`, `copilot-jetbrains` merges options into each
`github-copilot.xml`. Paths are emitted absolute (`~` expanded, one trailing `/**` removed),
except cwd-relative entries for the CLI, which keep their spelling (leading `./` and trailing `/` removed) because
Copilot anchors them at the session cwd; lists are deduplicated and sorted.

| Policy | `settings.json` | `github-copilot.xml` |
|---|---|---|
| `read.deny` literal (existing or not) | `sandbox.userPolicy.filesystem.deniedPaths` | `<sandboxDeniedPaths>` |
| `write.deny` literal, not also `read.deny` | `…readonlyPaths` | `<sandboxReadonlyPaths>` |
| `read.allow` literal outside a deny | `…readonlyPaths` | `<sandboxReadonlyPaths>` |
| `read.allow` inside a deny | dropped (`lossy-safe`, the deny wins) | same |
| `read.allow` or `write.allow` inside a deny glob | emitted without a finding; Copilot lets the deny win, so the grant has no effect (known gap: twsrt compares deny globs by string) | bounded deny globs are expanded first; a grant equal to a match is reported, one below a match is not |
| `read.allow` equal to or inside a `write.allow` (any relative path once `.` is writable) | nothing: the write grant reads already, and Copilot would let the read-only entry take write away | same |
| `write.allow` literal | `…readwritePaths` (dropped, `lossy-safe`, if equal to a deny) | `<sandboxReadwritePaths>` |
| `write.allow` `.` / `.git` | `addCurrentWorkingDirectory: true` / nothing (granted natively) | `sandboxAddCurrentWorkingDirectory` |
| `read.deny` glob, relative or below a literal directory (`**/x`, `~/x/**/y`) | `deniedPaths` unexpanded; Copilot expands it at each command launch (`approx` `path-glob-per-launch`: a match created during a command stays readable; over 100 matches, unreadable directories included, make Copilot refuse every command; a relative glob starting with a wildcard does so in a session started in `~` or `/`) | as the rows below |
| `read.deny` glob below a literal directory that matches over 100 paths at generate time | the matches, expanded as a snapshot (`approx` `path-glob-snapshot`), so Copilot keeps running | as the rows below |
| `read.deny` glob without a literal below `/` or `~` (`/**/x`, `~/**/x`) | dropped, `lossy-unsafe` (Copilot would refuse every command) | same |
| other glob below a fixed prefix (`~/x/*/y`) | expanded at generate time (`approx` snapshot); Copilot ignores globs in `readonlyPaths`/`readwritePaths` | same, for `read.deny` too |
| other globs | dropped: `lossy-unsafe` for denies, `lossy-safe` for grants | same |
| cwd-relative literals | kept in their list, anchored at the session cwd | dropped: `lossy-unsafe` for denies, `lossy-safe` for grants (anchor unverified) |
| `network.mode: allowlist` | `…network.allowedHosts` (`**.x` as `x` + `*.x`; `:port` stripped, `lossy-unsafe`), `allowOutbound: true` | `<sandboxAllowedHosts>`, `sandboxAllowOutboundNetwork` |
| `network.mode: off` | `allowOutbound: false`, empty `allowedHosts` | `sandboxAllowOutboundNetwork=false` |
| `network.deny` | `…network.blockedHosts` (an exact host also blocks its subdomains, `lossy-safe`) | `<sandboxBlockedHosts>` |
| `network.localBinding` | `allowLocalNetwork` (always written; `lossy-unsafe` when true) | `sandboxAllowLocalNetwork` (IDE default is `true`) |
| `network.allow` / `network.deny` | top-level `allowedUrls` / `deniedUrls` | — (no URL rules) |
| Copilot's own targets (`copilot_settings`, each `copilot_jetbrains_xml`) | added to `readonlyPaths`, link and real spelling | same |
| `credentials` | `--secret-env-vars` flag (deny), `sandbox.credentials` (mask) | `lossy-unsafe` per variable |

Fixed values: `enabled`/`sandboxEnabled` true, MCP servers sandboxed, bypass
off, keychain off, dev-tool access on, git and gh authentication on; CLI only
also LSP servers and extensions sandboxed.

**Why an empty allowlist turns the network off.** srt reads an empty
`allowedDomains` as "no network"; Copilot reads an empty `allowedHosts` as "no
restriction". Emitting the empty list would invert the policy.

**Ownership and drift.** `settings.json`: twsrt owns `sandbox`,
`allowedUrls`, `deniedUrls` and compares them by JSON value; everything else is
ignored. `github-copilot.xml`: twsrt owns the ten `sandbox*` options and five
lists of component `github-copilot`; `diff` treats an absent option as its
IntelliJ default (the IDE omits defaults when it saves) and reads a leading
`$USER_HOME$` in a list entry as the home directory (the IDE writes paths below
home that way), so an IDE save is not drift. `sandboxProxyUrl` and
`enableCloudSandbox` stay the user's.

**Writes.** Both files are written atomically. A JetBrains file whose IDE
holds `<config>/.lock` is skipped with a warning; everything else is still
written and the command exits 0. A lock left behind by a crashed IDE has the
same effect until it is removed. XML comments in the file are preserved.
`diff` reports a missing JetBrains file as drift, whichever position it has in
`copilot_jetbrains_xml`. A drifted list is reported one entry per line as
`<file>:<list>:<value>`; a value repeated in the file counts as extra.

## Doctor checks

`twsrt doctor` reads `config.toml`, every registered fragment, and the Claude
settings files that can carry sandbox paths (the twsrt Claude target and
`./.claude/settings.json` / `settings.local.json` of the current
directory). It writes nothing, and prints one line per finding on stdout followed by a count
(`doctor: no findings` when there are none).
Without options it shows errors and warnings; `--error`, `--warn` and `--info` show exactly
those levels and combine, `--all` shows every level. The filter is display only: the count
covers every level, and exit is `1` on any error, shown or not, else `0`.

Correctness runs the real pipeline (JSONC load, profile resolution,
compilation) over every profile, so doctor and `generate` cannot disagree.
Redundancy is checked within the rule union each profile compiles to;
findings shared by several profiles are reported once. Output is grouped
under the location to fix (a fragment, `profile 'x'`, or a Claude settings
file), the location holding the most severe finding first. Per-entry
findings are grouped per fragment and list, one affected entry per line.
`dir` and `dir/**` are reported once, as the longer spelling:

```
policy/commands.jsonc
  warning  subsumed-rule      commands.deny: 3 entries already covered
                              • 'rm -fr' by 'rm'
                              • 'rm -r' by 'rm'
                              • 'rm -rf' by 'rm'

policy/base.jsonc
  warning  cwd-anchored-glob  filesystem.write.deny: 24 entries anchored at the launch directory, not global
                              • '**/.env'
                              ...

doctor: 0 errors, 2 warnings, 0 info
```

The covering entry's fragment is shown only when it differs from the
covered entry's. A `duplicate-rule` is reported at the later fragment, the
redundant copy, and names the earlier one.

| Code | Severity | Meaning |
|---|---|---|
| `fragment-load` | error | A registered fragment is missing or not valid JSONC, used or not |
| `fragment-invalid` | error | A registered fragment violates the schema (unknown key, invalid path or host, extension key off the allowlist), used or not |
| `profile-compile` | error | A profile fails to compile: scalar conflict, opposing allow/deny, a write-only path, invalid shape. Profiles using a broken fragment are not reported again |
| `profile-generate` | error | A profile compiles, but a configured target fails to render it; one finding per target |
| translation codes ([Findings](#findings)) | error / info | Every translation finding of every profile and configured target, located `profile 'P': <target>`: an unaccepted `lossy-unsafe` finding is an error (generate would refuse), everything else info |
| `stale-accept` | warning | A `[fidelity.accept]` entry matches no finding in any profile; remove it |
| `profile-incomplete` | warning | A profile resolves to no fragment, so `-p NAME` fails. Legitimate for mixins used only via `extends` |
| `subsumed-rule` | warning | An entry is already covered by another entry in the same list: a path below a listed directory (`dir` and `dir/**` count as equal; `.` covers every relative path), a wildcard domain below a broader `*.`/`**.` wildcard or `*` (a concrete host is never flagged: `twsrt test` checks a wildcard only by srt's filter decision, the concrete host is its only end-to-end probe), a command extending a listed command (`rm -rf` under `rm`; Claude emits `Bash(rm *)`) |
| `duplicate-rule` | warning | The same entry appears in two fragments of one profile |
| `inherited-fragment` | warning | A profile selects a fragment its `extends` chain already selects |
| `redundant-extends` | warning | A profile extends a parent it already reaches through another parent |
| `unused-fragment` | warning | A registered fragment no profile selects |
| `symlinked-deny-path` | warning | A `read.deny`/`write.deny` path reaches a symlink on disk and its real path is not denied too. srt keeps the unresolved spelling while Seatbelt matches the real path, so the deny is a no-op |
| `broad-allow-write` | warning | `write.allow` on or above `/`, `~`, `~/.config` or `~/Library`. With Claude Code every write grant also auto-approves the edit tools (ADR 0002) |
| `claude-relative-sandbox-path` | warning | A relative or `**/` entry in `sandbox.filesystem.*` of a scanned Claude settings file. Claude anchors it at the settings-file root (`~/.claude`, the project root, or the `--settings` file's directory), not the launch cwd; use `Read()`/`Edit()` rules |
| `narrow-allow-glob` | warning | A glob in `write.allow`/`read.allow`: on macOS `dir/*` grants direct children only and `a/*/b` only the directory `b` itself; Linux drops the rule |
| `cwd-anchored-glob` | warning | A relative `**/x` entry protects or grants only below the directory the agent was launched in, not everywhere |
| `linux-drops-write-glob` | info | A glob in `write.deny` holds on macOS only; srt drops write globs on Linux |
| `noop-glob-suffix` | info | A trailing `/**` is stripped by srt; the bare directory is the same rule |
| `wildcard-apex` | info | `*.x.com` in `network.allow` without `x.com`: the apex is not matched; `**.x.com` covers both |
| `wildcard-deny-apex` | warning | `*.x.com` in `network.deny` without `x.com`: the apex is not denied. Claude's `WebFetch` deny skips it, and srt blocks it only while no allow entry admits it; `**.x.com` denies both |

### Silencing a finding

A trailing `// doctor-ignore` comment on a fragment line accepts its entries
as intended and silences every entry-level finding about them. Anything after
a colon is a free-text reason for the reader; doctor does not interpret it:

```jsonc
"write": {
  "allow": [
    "~/.copilot",
    "~/.copilot/ide/**",  // doctor-ignore: spelled out for readers
    "~/legacy/**"         // doctor-ignore
  ],
  "deny": [
    "**/.env"             // doctor-ignore: project-local by design
  ]
}
```

- Only the entries on the comment's own line; a directive on a line of its
  own covers nothing.
- Applies to entry-level codes: `subsumed-rule`, `duplicate-rule`,
  `wildcard-apex`, `wildcard-deny-apex`, `symlinked-deny-path`, `broad-allow-write` and the pattern
  traps. Errors and profile or fragment findings cannot be silenced; Claude
  settings files are JSON and carry no comments.
- All of an entry's findings go silent together; there is no per-code choice.
- `subsumed-rule` is silenced on the covered entry (the one reported), not
  the covering one. `duplicate-rule` is silenced by a directive in any of the
  fragments that list the entry.
- A directive applies to the same string in every list of its fragment.

Pattern semantics were verified against srt `117eb92` (v0.0.78). Not modelled
(deliberate simplifications): coverage by a glob entry and port-qualified
domains. `~/x` and its absolute spelling compare as equal.
Drift is out of scope; use `diff`.

## Sandbox probes

`twsrt test` answers one question: does the kernel enforce the profile's srt rendering? It
renders the srt settings from the compiled policy in memory and probes them; `diff srt` proves
the deployed `~/.srt-settings.json` matches. It exercises srt only (`srt -s <settings> -c`), not
the agents' native sandboxes and not command rules. Design rationale:
[ADR 0007](adr/0007-probes-are-derived-and-judged-differentially.md).

### Probe patterns

| Pattern | Guarantees | Details |
|---|---|---|
| Derived probes | the probe set follows the compiled settings; unprobeable rules show as `SKIP` | [Maintaining the probe set](#maintaining-the-probe-set) |
| Control vs. sandbox run | a block counts only if the same command works outside the sandbox | [Execution model](#execution-model) |
| OS-denial exception | a root-owned path denied below srt still passes, with a reason | [Execution model](#execution-model) |
| One-byte read | read denies are proven without leaking content (stdout discarded) | [Read probes](#read-probes) |
| Realpath twin | a deny that a symlink turns into a no-op shows as its own failing row | [Read probes](#read-probes) |
| Append-open write | write denies are proven without truncating or touching mtime | [Write probes](#write-probes) |
| Glob witness | a deny glob is observed on a matching file inside a writable root, below the glob's prefix | [Write probes](#write-probes) |
| HEAD request | domain rules are proven by connecting, regardless of HTTP status | [Network probes](#network-probes) |
| Proxy verdict | a wildcard domain is proven by srt's answer to a made-up subdomain, no DNS needed | [Network probes](#network-probes) |
| Allowlist canary | allowlist mode itself is on: a non-allowlisted host is blocked | [Network probes](#network-probes) |
| Section options | `--denyRead`, `--denyWrite`, … run one settings key's probes | below |
| Artifact cleanup | created files and witness directories are removed; pre-existing files never | [Write probes](#write-probes), [Known limits](#known-limits) |

### Execution model

Every effective rule becomes one or two probes. A probe is a plain `sh`
command with an expectation, and it runs twice:

```
 rule in the srt rendering (temporary file)
        │  derive (reads the host: file or dir? symlink? exists?)
        ▼
 probe: command + expect (deny | allow)
        │
        ├──► control:  sh -c '<command>'                     exit code C
        │
        └──► sandbox:  srt -s <settings> -c '<command>'      exit code S
                                                             │
                                                             ▼
                                            verdict = judge(expect, C, S)
```

The control run is the fail-safe. Without it, `head` on a file that does
not exist or `curl` to a host that is down would exit non-zero and read as
"blocked". A deny rule passes when the very same command succeeds outside
the sandbox and fails inside it. One exception: when the control run is
refused by the OS itself (its stderr says `Operation not permitted`,
`Permission denied`, or `Read-only file system`, as for a root-owned
`/Library/Keychains`), the deny intent is met by a layer below srt, and the
probe passes with the reason "denied outside the sandbox too". Any other
control failure stays `INVALID`.

Wildcard domain probes are the exception to the two-run model: they have no
control run and are judged by srt's proxy answer, see
[Network probes](#network-probes).

| expect | control C | sandbox S | status | meaning |
|---|---|---|---|---|
| deny | ≠ 0, other error | any | `INVALID` | the probe proves nothing (file absent, host unreachable) |
| deny | ≠ 0, OS permission denial | ≠ 0 | `PASS` | intent met before srt is involved (root-owned dir, read-only volume); reason says so |
| deny | ≠ 0, OS permission denial | 0 | `FAIL` | the sandbox is more permissive than a plain shell |
| deny | 0 | 0 | `FAIL` | not blocked: the rule is not enforced |
| deny | 0 | ≠ 0 | `PASS` | |
| allow | ≠ 0 | any | `INVALID` | an allow rule cannot be verified when the plain shell is refused too |
| allow | 0 | ≠ 0 | `FAIL` | blocked although allowed |
| allow | 0 | 0 | `PASS` | |
| any | — | — | `SKIP` | no concrete command could be derived (never executed) |
| any | — | — | `ERROR` | timeout, or `sandbox_apply` refused mid-run |
| deny, wildcard | — | proxy `403` | `PASS` | srt's filter refused the host |
| deny, wildcard | — | proxy other | `FAIL` | not blocked: the filter let it through |
| allow, wildcard | — | proxy `403` | `FAIL` | blocked although allowed |
| allow, wildcard | — | proxy other (`200`, `502`) | `PASS` | the filter let it through; `502` only means the made-up host does not resolve |
| any, wildcard | — | proxy `000` or none | `ERROR` | curl never reached the proxy, nothing was judged |

Probes run sequentially in a fixed order: read-deny, write-deny,
write-allow, net-allow, net-deny, the allowlist canary, then env-deny and env-mask. Each row is
printed as soon as its verdict is known.

Section options named after the settings keys run only that section's
probes and combine; without any, all run. `-k` narrows further.

| Option | Probes |
|---|---|
| `--denyRead` | read-deny, including `(realpath)` twins |
| `--denyWrite` | write-deny, including the denies implied by `denyRead` |
| `--allowWrite` | write-allow |
| `--allowedDomains` | net-allow and the allowlist canary, which proves the allowlist |
| `--deniedDomains` | net-deny |
| `--credentials` | env-deny and env-mask |

`--json` reports the profile and each probe's `section`. The probes derive from the srt
rendering (the srt keys named here), so a policy concept such as `**.x` or a read-default
deny root is probed as srt receives it.

### Probe catalogue

| Rule | Host condition | Command | Expect | Leaves behind | `SKIP` when |
|---|---|---|---|---|---|
| `denyRead` path | regular file | `head -c 1 -- <file>` | deny | nothing | glob pattern; path absent |
| `denyRead` path | directory with a file inside | `head -c 1 -- <first regular file>` | deny | nothing | as above |
| `denyRead` path | directory without files | `ls -- <dir>` | deny | nothing | as above |
| `denyRead` path | symlink anywhere in the probed path | second probe on the realpath, rule shown as `<pattern> (realpath)` | deny | nothing | never |
| `denyWrite` `**/`-glob | — | `: >> <scratch>/<name>` | deny | file removed after each run | mid-path wildcard, `[...]`, single-segment glob (`~/keys/*.pem`) |
| `denyWrite` `<abs or ~>/**/`-glob | a writable directory below the prefix | `: >> <witness dir>/<name>` | deny | file removed after each run; witness dir after the whole run | no `allowWrite` directory below or around the prefix |
| `denyWrite` path (incl. every implied one from `denyRead`) | directory | `: >> <dir>/.twsrt-probe-<pid>` | deny | file removed after each run | path absent |
| `denyWrite` path | existing file | `: >> <file>` | deny | nothing | path absent |
| `allowWrite` path | directory (`.` = cwd) | `: >> <dir>/.twsrt-probe-<pid>` | allow | file removed after each run | glob; path absent |
| `allowWrite` path | existing file | `: >> <file>` | allow | nothing | glob; path absent |
| `allowedDomains` host | — | `curl -sS -m 10 -o /dev/null -I https://<host>/` | allow | nothing | other wildcard shapes (`*`, `api.*.x`) |
| `deniedDomains` host | — | same curl | deny | nothing | as above |
| `allowedDomains` / `deniedDomains` `*.x` | — | `curl -sS -m 10 -o /dev/null -w '%{http_connect}' https://twsrt-probe.x/`, sandboxed run only | allow / deny | nothing | never |
| allowlist canary | — | same curl against `example.com`, `.org`, or `.net`, whichever is not allowlisted | deny | nothing | never |

### Read probes

- `head -c 1` reads a single byte: enough to trigger the kernel's
  `file-read*` check, cheap on large files.
- For a directory, the first regular file is found by a sorted walk at most
  four levels deep, ignoring symlinks; sorting makes the choice stable. A
  directory without files is probed with `ls`, which needs read permission
  on the directory itself.
- **`allowRead` carve-outs.** srt's `allowRead` wins over an equally or less
  specific `denyRead`. The walk therefore skips the `allowRead` paths below
  the denied directory (with `read.default: deny`, the launch directory
  below `~`), and a `denyRead` path that is itself an `allowRead` entry is
  skipped. A `denyRead` path inside an `allowRead` region is still probed: it
  stays denied. Glob `allowRead` entries are not matched.
- **Realpath twin.** On macOS, srt keeps a `denyRead` path unresolved in the
  Seatbelt profile when its symlink target lies outside the original tree,
  while Seatbelt matches the real vnode path. `denyRead: ["~/.aws"]` then
  blocks nothing when `~/.aws` is a symlink. Whenever the probed path
  resolves to something else, a second probe reads the same file through its
  real path. That row failing while the plain row passes is the signature of
  the symlink gap; the fix is to deny the real directory as well.

### Write probes

- **Every write probe is an append-open that writes nothing**, `: >> path`.
  The kernel checks write permission at `open()`, so the sandboxed run fails
  exactly when the rule denies writing. On a missing path `>>` creates an
  empty file; on an existing one it leaves size, content, and mtime
  untouched. There is deliberately no `>` redirect and no `printf`/`touch`:
  `>` would truncate, `touch` bumps mtime, and a wrong target path must never
  be able to lose data.
- **Glob rules** need a witness file that matches the glob. It is created
  in a temporary `.twsrt-test-*` directory below the first concrete
  `allowWrite` directory (falling back to cwd), because a deny glob can only
  be observed where writing is otherwise allowed. The witness name is
  derived from the last segment: `*` becomes `probe`, `?` becomes `x`, a
  trailing `**` becomes `<segment>/probe`:

  | glob | witness |
  |---|---|
  | `**/.env` | `.env` |
  | `**/*.pem` | `probe.pem` |
  | `**/serviceAccount*.json` | `serviceAccountprobe.json` |
  | `**/secrets/**` | `secrets/probe` |
  | `**/.github/workflows/**` | `.github/workflows/probe` |

  Convertible globs are `**/x` and `<prefix>/**/x` with a literal absolute
  or `~` prefix (`/**/.env`, `~/dev/work/**/.env`). A relative `**/x` matches
  below the launch cwd, so the scratch directory serves. An anchored glob
  needs its witness below the prefix (compared as real paths, like srt) and
  inside a writable root: the scratch directory if the prefix covers it
  (always for `/**/x`), else a temporary `.twsrt-test-*` directory in the
  first `allowWrite` directory below the prefix, or in the prefix itself
  when an `allowWrite` directory contains it. With neither, the probe is
  skipped: outside every write root the allowlist blocks the write anyway,
  so a block would prove nothing. Parent directories are created on the
  host beforehand so a sandboxed failure can only come from the deny rule.
  All scratch and witness directories are removed when the run ends.
- **Directory rules** create `.twsrt-probe-<pid>` inside the directory;
  existing files are never opened. **File rules** open the named file
  itself; a file that does not exist is skipped rather than created.
- A file a probe creates is removed after the control run and again after
  the sandboxed run, so both runs start from the same state and nothing is
  left behind, even on a timeout. A file that already existed at that path
  is never removed.

### Network probes

- `curl -I` sends a HEAD request with a 10-second limit. Exit code 0 means
  the connection was established; the HTTP status is irrelevant, so a 403
  or 405 still counts as reachable. Under srt the proxy refuses the
  `CONNECT` for a non-allowlisted host and curl exits non-zero.
- **Wildcard entries** (`*.github.com`) are probed with the made-up
  subdomain `twsrt-probe.github.com` (a port suffix is kept). srt's proxy
  decides on the hostname before any DNS lookup, so the host need not exist.
  curl prints the proxy's answer to its `CONNECT` (`%{http_connect}`): `403`
  is srt's policy denial (`X-Proxy-Error: blocked-by-allowlist`), anything
  else means the filter let it through (`502` when the host does not
  resolve). That answer is the witness, so there is no control run, and
  curl's exit code is ignored: a missing curl or a broken sandbox yields
  `ERROR` (`000`), never a false `PASS`. `*.x` never matches the apex `x`;
  `twsrt doctor` reports a deny wildcard without its apex
  (`wildcard-deny-apex`). `*` and mid-label wildcards stay `SKIP`.
- The canary proves allowlist mode is active at all: it dials the first of
  `example.com`, `example.org`, `example.net` that is not allowlisted and
  expects the sandbox to block it. Without it, an empty or ignored allowlist
  would produce no failing row.
- The control run of a network probe really connects to the host from your
  machine, including for `deniedDomains` entries.

### Credential probes

| Rule | Command | Expect | `SKIP` when |
|---|---|---|---|
| `credentials.envVars` entry with `mode: deny` | `test -n "${NAME+set}"`, control and sandbox | set outside, unset inside | `NAME` unset in twsrt's environment |
| entry with `mode: mask` | `case "${NAME-}" in fake_value_*) …`, sandbox only | the sandbox value starts with `fake_value_` | as above |

No command expands a value into output: the deny probe checks presence, the mask probe a
prefix. Verdicts, `--json` and `-v` traces never contain a value.

### Preflight and safety

- Before any probe, `test` resolves `srt` on `PATH`, reads its version from
  the package root's `package.json` (`<realpath of srt>/../../package.json`;
  `srt --version` reports a
  hardcoded `1.0.0`), and runs `srt -s <settings> -c true`. If that fails
  the run aborts with exit `2`; `sandbox_apply: Operation not permitted`
  means srt cannot nest inside another sandbox, so run from a plain
  terminal rather than from Claude Code's Bash tool or Codex.
- The srt settings are rendered in memory from the profile's compiled policy and written to
  a temporary file that srt is started with, whether or not the `srt` target is configured
  or written. An unapplied fragment edit is therefore probed as written; to prove
  the deployed file, compare it first with `twsrt diff srt`.
- Command stdout is sent to `/dev/null` for both runs and never captured, so
  a failing deny probe cannot leak the secret it just read. The one
  exception is a wildcard domain probe, whose stdout is curl's three-digit
  `CONNECT` status and nothing else (the body goes to `/dev/null`). Only stderr is
  kept, its last 400 characters; the control run's stderr is what
  distinguishes an OS permission denial from a broken probe.
- The control run executes each command as your user with full privileges:
  it reads one byte of each protected file and opens each writable file for
  append. Nothing is modified.
- `--timeout` (default 30 s) bounds each command; a timeout yields `ERROR`.

### Output and exit codes

One row per probe as it completes, then a detail block per
`FAIL`/`INVALID`/`ERROR` (reason, command, sandbox stderr), a summary of
every probe that did not pass (including `SKIP`s), and the counts. A clean
run prints only the table and the counts. `CTL` and `SBX` are the exit codes
of the control and sandboxed run.

```
srt 0.0.83, profile default, 9 probes
STATUS   KIND       RULE               CTL SBX     MS  PROBE
PASS     read-deny  ~/.ssh               0   1     85  head -c 1 -- /Users/x/.ssh/config
FAIL     read-deny  ~/.aws (realpath)    0   0     90  head -c 1 -- /Users/x/configs/dot-aws/sso/cache/x.json
SKIP     read-deny  **/.env              -   -      -  glob pattern: no concrete probe
PASS     net-deny   example.com (not allowlisted)  0  56  412  curl -sS -m 10 -o /dev/null -I https://example.com/

FAIL read-deny ~/.aws (realpath)
  reason: not blocked: command succeeded inside the sandbox
  command: head -c 1 -- /Users/x/configs/dot-aws/sso/cache/x.json
--- summary ---
FAIL     read-deny  ~/.aws (realpath)  not blocked: command succeeded inside the sandbox
SKIP     read-deny  **/.env            glob pattern: no concrete probe
passed=7 failed=1 invalid=0 error=0 skipped=1
```

Exit codes: `0` every executed probe passed, `1` any `FAIL`, `INVALID`, or
`ERROR`, `2` any setup error: config that does not load or compile, or the preflight failed
(srt not on `PATH`, or `sandbox_apply` refused because twsrt itself runs inside a sandbox).

`--json` prints this document instead of the table (warnings stay on stderr):

```json
{
  "srt_version": "0.0.83",
  "profile": "default",
  "summary": {"total": 9, "passed": 7, "failed": 1, "invalid": 0, "error": 0, "skipped": 1},
  "results": [
    {
      "kind": "read-deny",
      "section": "denyRead",
      "rule": "~/.aws (realpath)",
      "command": "head -c 1 -- /Users/x/configs/dot-aws/sso/cache/x.json",
      "expect": "deny",
      "status": "FAIL",
      "control_exit": 0,
      "sandbox_exit": 0,
      "control_stderr": "",
      "sandbox_stderr": "",
      "duration_ms": 90,
      "reason": "not blocked: command succeeded inside the sandbox"
    }
  ]
}
```

### Maintaining the probe set

There is no probe catalogue to maintain. Every probe is derived at run time from the srt
rendering of the compiled policy, so the tests follow the rules and cannot fall out of sync:

```
 fragments (*.jsonc)
        │  compile + render srt, in memory
        ▼
 srt settings (temporary file)
        │  derive_probes()
        ▼
 Probe(kind, rule, command, expect)
        │  run_probe(): control + sandbox
        ▼
 judge() → PASS | FAIL | INVALID | SKIP | ERROR
```

| To change | Edit | Consequence |
|---|---|---|
| which rules are probed | the registered fragments (`twsrt edit`) | the probe set follows; no code change |
| how a rule becomes a command | `derive_probes` and its `_read_deny` / `_write_deny` / `_write_allow` / `_network` helpers in `src/twsrt/lib/probe.py`; glob witness placement in `_witness_dir` | new probe shape; update the [probe catalogue](#probe-catalogue) |
| what counts as a pass | `judge` in the same module | update the [verdict table](#execution-model) |

Derivation and verdict logic are covered by `tests/lib/test_probe.py` and
`tests/bin/test_cli_test.py`, which substitute a fake runner for
`subprocess.run`; the unit tests never execute a probe or invoke `srt`.

### Known limits

- **Enforcement, not intent.** Probes are derived from the rules that exist,
  so a rule never written produces no row and no failure. `test` cannot say
  that `~/.aws/credentials` is unprotected, only that every path already
  denied is enforced. The allowlist canary is the one assertion not derived
  from your own settings.
- Only srt is exercised; the agents' native sandboxes and command rules are not probed.
- `denyRead` globs, `*` and mid-label wildcard domains, and globs with wildcards in a
  non-final segment are reported as `SKIP`, never silently dropped.
- Probes run one after another; a long allowlist costs one HEAD request per
  domain.
- Cleanup runs after each run and on timeout, not on Ctrl-C or a crash. An
  interruption right after a control run can leave `.twsrt-probe-<pid>` in
  the probed directory, and `kill -9` can leave `.twsrt-test-*` directories.
  Find leftovers with
  `find ~ \( -name '.twsrt-probe-*' -o -name '.twsrt-test-*' \) 2>/dev/null`.

## Diagnostic output

Generated JSON, TOML, rules, and Copilot flags stay unstyled on stdout so
they can be piped. stdout carries a command's result; narration about side
effects goes to stderr, so `generate -w` leaves stdout capturable
(`--project -w` prints only the `.twsrt/<profile>` directory there). Generators return
warnings as data and never write to the terminal; the CLI owns severity,
stream and color.

Every stderr notice starts with its severity, so color is never the only
signal: `Error:` means the command failed (non-zero exit), `Warning:` means
it succeeded but something looks wrong, `Info:` means nothing is wrong.
Optional items that are not configured (a target without its `[targets]` key) are `Info:`,
never `Error:`. Translation findings are printed by `generate` as their own block on stderr,
grouped by target ([Findings](#findings)); refused ones are followed by one `Error:` and the
`[fidelity.accept]` block that would accept them.

| Kind | Color | Stream |
|---|---|---|
| `Error:` | red, bold | stderr |
| `Warning:` | yellow; red, bold when urgent (a skipped JetBrains file) | stderr |
| `Info:` skipped targets, fragments the editor will create, migration notes, restart hints, the preview's "nothing written" footer (bold) | cyan | stderr |
| Write narration: `Wrote …`, `Would write …` | green (done) / cyan | stderr |
| Report info: `test` header and `--- summary ---` heading, `edit -n` paths, preview section headers | cyan | stdout |
| Count lines: `test` `passed=…`, `doctor: …` | green when clean, else red (`doctor`: yellow for warnings only) | stdout |
| Clean diff | green | stdout |
| Drift (policy, target header) | yellow | stdout |
| Diff entry missing from target / extra in target | green `+` / red `-` | stdout |
| `doctor` severity: error / warning / info | bold red / yellow / cyan | stdout |
| Debug (`--verbose`) | dim cyan | stderr |

Colors are enabled only on an interactive terminal; `NO_COLOR` (even empty)
disables ANSI output. Long lines are never broken, so piped output stays
one entry per line. `diff` reports per target, naming each drifted file,
with the `+`/`-` legend printed once:

```
policy: no drift
claude: 2 missing, 1 extra  /Users/x/.claude/settings.json
  + Bash(terraform)
  + Bash(terraform *)
  - Bash(docker run:*)

+ missing from target   - in target, not in the policy
```

`--verbose` goes before the subcommand and reports lifecycle facts only:
selected profile, agent names, counts, target paths, caught exception
tracebacks. It never prints policy contents, rule patterns, domains,
environment values, or credentials. `test` is the exception: with `-v` it
traces the whole run on stderr so a verdict can be reproduced by hand. In
order: the compiled profile, the resolved `srt` binary and where its version came from, the
preflight, the scratch directory, every derivation decision (which file
inside a deny directory is probed, symlink detection, why a rule is
skipped), the keyword filter, and per probe the control and sandboxed
command as copyable `exec:` lines, each followed by `exit=<code> in <ms>ms`
with the stderr tail, artifact cleanup, and the verdict with its reason:

```
Debug: exec: sh -c 'head -c 1 -- /Users/x/.ssh/config'
Debug: exit=0 in 12ms
Debug: exec: srt -s /tmp/twsrt-test-settings-x/srt-settings.json -c 'head -c 1 -- /Users/x/.ssh/config'
Debug: exit=1 in 88ms stderr: head: /Users/x/.ssh/config: Operation not permitted
Debug: verdict PASS read-deny ~/.ssh control=0 sandbox=1 101ms
```

Command stdout is still never captured or logged.

## Invariants

Each is enforced in code; the linked section has the detail.

1. **The compiled policy is the source of truth.** Generators read only the policy model built
   from it ([ADR 0012](adr/0012-compiled-policy-is-the-source-of-truth.md)). `generate` never
   writes a fragment; the compiled policy and the sections twsrt owns in target files are never
   hand-edited, and `diff` detects drift in both.
2. **Every inexact translation is a finding** ([Findings](#findings)); an unaccepted
   `lossy-unsafe` finding refuses the whole run before any write. Every registered code is
   emitted by some target (a test checks it).
3. **Composition only adds** ([Compiler model](#compiler-model)): no override, no precedence.
4. **A read-denied path is never writable**: every `read.deny` entry is also a `write.deny`
   entry, and the same string in `read.deny` and `write.allow` fails.
5. **The policy is never writable by the agent it governs**: `config.toml`, every fragment,
   `policy_output` and `srt_settings` (and `./.twsrt` under `--project`) are write-denied
   ([ADR 0008](adr/0008-policy-files-are-write-denied.md)).
6. **No translation widens the sandbox on its own**: command allows never become unsandboxed
   execution, a masked secret never falls back to its real value, the sandbox posture is fixed
   ([ADR 0010](adr/0010-no-modes-profiles-select-policy.md)).
7. **Selective merge owns only declared keys.** Everything else in a target file (hooks, MCP
   servers, projects, foreign credentials) is preserved.
8. **Fail-safe on ambiguity.** Unknown keys, conflicting fragments, invalid paths, a top-level
   legacy Codex `sandbox_mode`, legacy `shell_environment_policy.exclude`/`include_only` next to
   twsrt's filters: abort instead of guessing.
9. **Deterministic compilation.** The same config and fragments produce the same compiled
   policy, sorted. Exceptions that read the machine: the policy-file denies follow `$HOME` and
   symlinks (run `generate` and `diff` under the same `$HOME`), and translation looks at the
   filesystem (Claude's file-or-directory decision, Copilot glob snapshots, Codex socket
   directories).
10. **Project mode writes nothing global** ([CLI](#cli)).

## Extending twsrt

**A new target** consumes the policy model and touches neither fragments nor profiles nor
other generators. Implement the `AgentGenerator` protocol (`src/twsrt/lib/agent.py`):

```python
class PiMonoGenerator:
    @property
    def name(self) -> str:
        return "pimono"

    def generate(self, policy, config) -> str: ...          # preview text
    def findings(self, policy, config) -> list[Finding]: ...  # every inexact translation
    def render_write_files(self, policy, config) -> dict[Path, str]: ...  # merged files
    def compatibility_warnings(self, policy, config) -> list[str]: ...  # target-file notes
    def diff(self, policy, target, config) -> DiffResult: ...

```

Register it in `agent._build_registry()`. The target also needs:

1. its `[targets]` key in `config.TARGET_FIELDS` and an `AppConfig` field;
2. an entry in `AppConfig.agent_target` and `models.AGENT_TARGET_KEYS`;
3. its name in `capabilities.TARGETS` (validates `[fidelity.accept]` and `[credential_features]`),
   its column in the credential capability matrix, and a finding code in `fidelity.CODES`
   (documented above) for every translation that is not `exact`;
4. a cell in every case of `controls.CASES` (`tests/lib/test_controls.py` fails on a missing
   one, `tests/lib/test_matrix.py` on a cell the generator contradicts), then `make reference`
   to regenerate the [Translation table](#translation-table);
5. if it has native keys without a core concept, an `extensions` vendor: `policy.EXTENSION_VENDORS`,
   `extensions.OWNED` and `extensions.ALLOWLISTS`.

**A new policy concept** is a schema key (`schema.py`), a typed field (`policy.py`), a
composition rule if it is a set (`compile._SET_PATHS`, `_OPPOSING`), a control in
`controls.CONTROLS` and a case with a cell per target in `controls.CASES`. A new credential kind,
mode or feature, or a vendor gaining a capability, is additive in the same way.

**A new finding code** goes into `fidelity.CODES`, the [Findings](#findings) table, and the cell
of every case whose generator reports it, or into `controls.UNCONTROLLED_CODES` with a reason if
it belongs to no control. Run `make reference` after any change to `controls.py`.

## After an agent upgrade

For anyone who runs twsrt. Nothing here changes twsrt itself.

Each generator encodes what one agent release does with a native setting; the findings and their
messages state those assumptions. An agent release can change them silently. After upgrading
Claude Code, Codex, Copilot CLI or the Copilot JetBrains plugin:

1. `twsrt diff <target>`: exit `1` means drift or an error. Only a `<target>: N missing, M extra`
   line means the target file no longer matches; `policy: drift` means a fresh compile differs
   from the `policy.json` the last `-w` wrote, which no agent release causes. Check each `+`/`-`
   entry against the release notes before re-generating. If the release renamed or moved an owned
   key, `generate -w` writes the old key back: the next diff is clean, but the agent ignores that
   key and its rule is not enforced. Then twsrt has to learn the new key first
   ([Adopting a vendor release](#adopting-a-vendor-release)); re-generate with `-w` only once
   twsrt writes keys the release reads.
2. `twsrt generate <target> --findings`: read the release notes for every sandbox setting a
   finding of that target names. A changed default, a new switch or a changed meaning makes the
   finding, or the translation behind it, stale.

After upgrading srt, run `twsrt test`: it probes your policy against the installed srt
([Sandbox probes](#sandbox-probes)). It runs under standalone srt only and does not exercise Claude
Code's bundled sandbox, Codex or Copilot, so a release that changes their enforcement is noticed
through step 2, not by a failing probe.

## Adopting a vendor release

For maintainers: how twsrt itself learns a new vendor release. Everything here happens on a branch,
before twsrt is released.

**An agent release** that changes what a translation achieves is a changed cell in
`controls.CASES` plus the generator change that reports it: `tests/lib/test_matrix.py` stays red
until both agree. Then `make reference`. A renamed or moved key is a generator change
([Extending twsrt](#extending-twsrt)).

**An srt release** always needs the checklist below. srt ships no JSON schema, and twsrt
hand-copies what it relies on: the srt key table `extensions.SRT_SCHEMA_KEYS` (source of the srt
extension allowlist), the required lists the srt generator always emits
(`filesystem.denyRead`/`denyWrite`/`allowWrite`, `network.allowedDomains`/`deniedDomains`), and
plain-string path entries. srt strips unknown keys without a word, so drift goes unnoticed unless
it is checked. `extensions.SRT_SCHEMA_VERSION`, next to the table, is the version all of this was
checked against, not the latest one. The Makefile reads it as `SRT_VERSION`, and `make install-srt`
installs exactly that version. To move to a new version `<new>`:

1. `make install-srt SRT_VERSION=<new>`, from a plain terminal: it changes the global npm install.
2. `make srt-schema-check SRT_VERSION=<new>`: first confirms the installed srt
   is `<new>` (exit `2` otherwise), then compares top-level, `network.*` and
   `filesystem.*` key names with `extensions.SRT_SCHEMA_KEYS` and fails on drift. Before adding
   a key, read what it does in the diff of step 3: every key in the table is accepted in
   `extensions.srt` unless `extensions.OWNED["srt"]` lists it. A key that can loosen what twsrt
   renders (0.0.84's `filesystem.default`, `network.allowWrite`) goes into both, with a case in
   `tests/lib/test_extensions.py`. Then add or remove the reported keys.
3. Diff `src/sandbox/sandbox-config.ts` between the old and new release tag of
   [anthropics/sandbox-runtime](https://github.com/anthropics/sandbox-runtime),
   because step 2 sees key names only. Look for keys that became required
   (compare with the lists `srt.py` always emits), changed types, and new entry forms in
   path or domain lists. 0.0.83 added `{"path": ..., "literal": true}` path
   entries, which twsrt rejects with `must be a list of strings`.
4. Set `SRT_SCHEMA_VERSION` to `<new>`; `make srt-schema-check` passes without arguments again.
5. `grep -rn '0\.0\.<old>' src doc tests scripts README.md SECURITY_CONCEPT.md`:
   update version pins that claim the current schema. Pins that cite where a
   behaviour was verified (ADRs, probe pattern semantics) stay until re-verified.
6. `twsrt test`, from a plain terminal and before the merge: enforcement probes against the new srt
   (see [Sandbox probes](#sandbox-probes)).

## Scope and roadmap

All supported agents ship a native OS sandbox (Claude Code: Seatbelt/bubblewrap, switched on by
twsrt; Copilot CLI and JetBrains: local sandbox; Codex: always on). twsrt's core is compiling
paths, hosts and secrets into each of them; the `commands` section is a per-agent supplement:

- **Command rules:** Claude gets deny and ask; Copilot CLI gets deny flags (an `ask` becomes a
  deny); Codex gets `forbidden` rules for out-of-sandbox requests; JetBrains gets none.
- **Copilot** is compiled for its native sandbox in the CLI (`settings.json`) and JetBrains
  (`github-copilot.xml`); the flag snippet carries command rules and secret removal, and the
  flags-only mode under srt stays supported ([ADR 0009](adr/0009-copilot-native-sandbox.md)).
- **pi-mono** runs under srt
  ([pi-extensions/sandbox](https://github.com/sysid/pi-extensions/tree/main/packages/sandbox));
  a native generator would follow [Extending twsrt](#extending-twsrt).
