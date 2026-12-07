<p align="left">
  <img src="doc/twsrt-logo.png" width="300" />
</p>

# Trustworthy Sandbox Rule Translator

> One policy. Many sandboxes.

![demo](./doc/demo.gif)

One security policy, compiled into the native permission and sandbox configuration of every AI
coding agent you run.

1. [Why twsrt](#why-twsrt)
2. [Concepts](#concepts)
3. [Quickstart](#quickstart)
4. [Configuration](#configuration)
5. [Credentials](#credentials)
6. [Agents](#agents)
7. [Per-project policy](#per-project-policy)
8. [Verifying the policy](#verifying-the-policy)
9. [Security gotchas](#security-gotchas)
10. [Commands](#commands)
11. [Migrating from 4.x](#migrating-from-4x)
12. [Documentation](#documentation) · [Development](#development)

## Why twsrt

Claude Code, Codex and Copilot each have their own permission model and config format. Keeping
"never read `~/.aws`, never run `sudo`, only reach `github.com`" in sync by hand drifts and
leaves gaps. twsrt keeps the policy once and compiles it into every agent:

![Policy fragments and config.toml are compiled by twsrt generate -w into policy.json, the srt settings file and the native config of Claude Code, Codex, Copilot CLI and Copilot in JetBrains](doc/diagrams/why.svg)

## Concepts

### One policy, compiled, then translated

You write the policy once, vendor-neutral, in JSONC **fragments**: paths, hosts, commands,
secrets. A **profile** selects fragments. twsrt composes them into the **compiled policy**
(`policy.json`, the source of truth) and translates it into each **target**:
[srt](https://github.com/anthropics/sandbox-runtime), Claude Code, Codex, Copilot CLI and Copilot
in JetBrains.

![Fragments are composed per profile into the compiled policy, written to policy.json and built into a typed model in memory, which per-target generators translate into target configs with findings](doc/diagrams/compile.svg)

- `generate -w` always writes `policy.json`, plus the targets you name: `generate claude -w`
  does not rewrite the srt settings. Use `generate -w` for all configured targets.
- Nothing is written unless every fragment composes and every selected target renders.
- Never hand-edit generated files: the next `generate -w` replaces the edit, and `twsrt diff`
  reports it. Edit the fragments (`twsrt edit`).

### Every compromise is made visible

No target expresses every rule exactly. For each rule a target cannot translate exactly, twsrt
reports a **finding**:

| Class | Meaning | Handling |
|---|---|---|
| `approx` | Same direction, documented edge cases differ | reported |
| `lossy-safe` | Emitted form is stricter, or a grant is dropped | reported |
| `lossy-unsafe` | Emitted form is looser, including a dropped restriction | **run refused** unless accepted in `[fidelity.accept]` |
| `unsupported` | A fixed posture the target cannot provide, or a concept outside its scope | reported (residual risk) |

So every compromise is either refused or written down in `config.toml`. Per-target detail:
[REFERENCE: Translation table](doc/REFERENCE.md#translation-table).

### Flexibility via Profiles: select fragments use-case based

A fragment is one slice of policy; a profile selects fragments and may extend other profiles.
Composition only adds:

```
 profile  │ base  cloud-creds  work  commands │ use
 ─────────┼─────────────────────────────────┼─────────────────────────
 default  │  ●        ●                ●     │ the global files
 work     │  ●        ●         ●      ●     │ extends default
 slim     │  ●                         ●     │ one repo, via --project
```

- No "last one wins": two fragments setting different values is a compile error, so no profile
  silently weakens another.
- To drop a rule, select a profile without that fragment (typically per project).
- The global files hold one profile at a time: the last `generate -w` wins.

### Agents with a native sandbox: Two enforcement layers

An agent's native sandbox confines only the commands it spawns. Its built-in tools run inside the
agent process, outside that sandbox, and depend on the agent's own permission engine:

![Every tool call passes the agent permission engine; built-in tools then reach files and network directly, while the Bash tool spawns a command that the kernel sandbox checks on every access](doc/diagrams/layers.svg)

| Access | Layer 1: kernel sandbox | Layer 2: agent permissions |
|---|---|---|
| `Bash(cat ~/.aws/credentials)` | denied | only if a `commands` rule matches the text |
| `Read(~/.aws/credentials)` | not covered (in-process) | denied |
| `Bash(curl evil.com)` | blocked by the proxy | only if a `commands` rule matches the text |
| `WebFetch(evil.com)` | not covered (in-process) | domain check |
| `Bash(git push)` vs `Bash(ls)` | cannot tell them apart | deny / ask per command |

Paths, hosts and secrets are the core of the policy; command rules are a per-agent supplement.
Rationale: [SECURITY_CONCEPT §3.1](SECURITY_CONCEPT.md#31-defense-in-depth).

### Agent run inside srt: just one layer

`srt -c '<agent>'` puts the whole agent process under srt's kernel sandbox, built-in tools
included, with the srt rendering of the policy:

![srt -c 'copilot --yolo' loads the srt rendering from ~/.srt-settings.json and confines the whole agent process: built-in tools and spawned commands alike reach files and network only through the kernel sandbox](doc/diagrams/srt.svg)

| Access under `srt -c 'copilot --yolo'` | Kernel sandbox |
|---|---|
| `Read(~/.aws/credentials)`, `cat ~/.aws/credentials` | denied |
| `WebFetch(evil.com)`, `curl evil.com` | blocked by the proxy |
| writes outside `filesystem.write.allow` | denied |
| `git push` vs `ls` | cannot tell them apart |

- Every file and network access of the agent and its children is checked, whatever the agent's
  own flags (`--yolo` included) allow. Command semantics stay open.
- The agent's own API traffic passes srt's proxy too: its API hosts need a `network.allow` entry.
- The agent's native sandbox must be off (on macOS a sandbox cannot be applied inside another).
  This fits Copilot flags-only (`copilot_output` without `copilot_settings`); twsrt keeps
  Claude's sandbox on, so Claude needs `--settings '{"sandbox":{"enabled":false}}'` per session.

### Prompting the user is a launch choice

The generated policy decides **what** is denied and **what** asks. **Who** answers an `ask` is
chosen per session with the agent's own flag; no generated file changes
([ADR 0010](doc/adr/0010-no-modes-profiles-select-policy.md)):

| | Fewer prompts, `ask` still asks | Nobody present, `ask` denies |
|---|---|---|
| Claude Code | `--permission-mode auto` | `--permission-mode dontAsk`, or `--settings '{"permissions":{"denyInsteadOfPrompting":true}}'` (keeps auto mode) |
| Copilot CLI | `--allow-all-tools` (deny rules still win) | `-p` or `--autopilot` |
| Codex | `-c approvals_reviewer=auto_review` | `-a never` |

> **Traps.** `codex --yolo` removes the sandbox. `copilot --yolo` also drops the path and URL
> checks. `claude --allow-dangerously-skip-permissions` skips nothing by itself; it only makes
> that mode selectable.

Keep `ask` for commands whose effect leaves the sandbox (remote systems, published history, new
dependencies): files and hosts are kernel-enforced however a command is spelled; command rules
match command text only (weak protection).

## Quickstart

```bash
uv tool install twsrt        # or: pip install twsrt

twsrt config --init          # ~/.config/twsrt/config.toml + policy/base.jsonc
twsrt edit                   # deny paths, hosts, command rules, secrets
twsrt config                 # enable targets under [targets]

twsrt show                   # the compiled policy
twsrt generate claude        # preview with findings; writes nothing
twsrt generate claude -w     # write policy.json + ~/.claude/settings.json
twsrt diff                   # exit 0 when every file matches the fragments
twsrt test                   # prove srt enforces the profile (plain terminal)
```

Regenerate on every launch: `c() { twsrt generate -w claude && claude "$@"; }`

## Configuration

Only `config.toml` and the `.jsonc` fragments are edited by hand. Relative paths resolve from the
directory of `config.toml`. Every compile write-denies `config.toml`, every fragment,
`policy_output` and `srt_settings`, so edit them from a plain terminal: **a sandboxed agent cannot
loosen the policy it runs under** ([ADR 0008](doc/adr/0008-policy-files-are-write-denied.md)).

```toml
schema_version = 2
default_profile = "default"
policy_output = "policy.json"       # default: next to config.toml

[fragments.base]
path = "policy/base.jsonc"
[fragments.work]
path = "policy/work.jsonc"

[profiles.default]
fragments = ["base"]

[profiles.work]
extends = ["default"]
fragments = ["work"]

[fidelity.accept]                   # lossy-unsafe compromises you accept, per target
copilot-jetbrains = ["command-rules-missing:*"]

[credential_features]               # per target; default ["deny"], JetBrains none
srt = ["deny", "mask", "tls-terminate"]

[targets]                           # a target is configured only when its key is set
srt_settings     = "~/.srt-settings.json"
claude_settings  = "~/.claude/settings.json"
codex_config     = "~/.codex/config.toml"
codex_rules      = "~/.codex/rules/twsrt.rules"          # Codex command rules
copilot_settings = "~/.copilot/settings.json"            # Copilot native sandbox
copilot_output   = "~/.config/twsrt/copilot-flags.txt"   # Copilot flag snippet
copilot_jetbrains_xml = [
  "~/Library/Application Support/JetBrains/IntelliJIdea2026.2/options/github-copilot.xml",
]
```

> **srt reads only `~/.srt-settings.json`.** Without it, srt runs with built-in defaults and no
> read denies. Set `srt_settings = "~/.srt-settings.json"`, or launch `srt -s <file>`.

Unknown keys are load errors; a 4.x `config.toml` fails with a pointer to `twsrt migrate`.
Unconfigured targets are skipped with an `Info:` note. All keys:
[REFERENCE: Configuration](doc/REFERENCE.md#configuration).

### Fragments

```jsonc
// policy/base.jsonc
{
  "filesystem": {
    "read":  { "default": "allow", "deny": ["~/.aws", "~/.ssh", "~/.gnupg"] },
    "write": { "allow": [".", "/tmp", "~/dev"], "deny": ["**/.env", "**/*.pem"] }
  },
  "network": { "allow": ["**.github.com", "pypi.org"], "deny": ["evil.example"] },
  "commands": { "deny": ["rm", "sudo", "git push --force"], "ask": ["git push"] },
  "credentials": { "envVars": { "OPENAI_API_KEY": { "mode": "deny" } } }
}
```

| Key | Meaning |
|---|---|
| `filesystem.read.default` | `allow` or `deny`; required in every profile |
| `filesystem.read.deny` | Paths no command can read. **Also enforced as write denies** ([ADR 0001](doc/adr/0001-deny-read-implies-deny-write.md)) |
| `filesystem.read.allow` | Read grants (with `default: deny`) or carve-outs inside a deny |
| `filesystem.write.allow` | The write allowlist: every other write is denied |
| `filesystem.write.deny` | Paths or globs no command can write, even inside a write root |
| `network.allow` / `network.deny` | Host allowlist / explicit denies: `x`, `*.x` (subdomains), `**.x` (apex and subdomains), IP, CIDR; `:port` allowed except on CIDR. `mode` (`off`/`allowlist`) is derived unless stated |
| `network.localBinding`, `unixSockets`, `allUnixSockets` | Local binding and Unix socket grants |
| `commands.deny` / `ask` / `allow` | Command rules for the agents; `allow` is compiled into no target |
| `credentials.envVars.<NAME>` | `{"mode": "deny"}` removes the variable; `{"mode": "mask", "injectHosts": [...]}` replaces it with a placeholder substituted only at the inject hosts ([Credentials](#credentials)) |
| `extensions.srt` / `extensions.claude` | Vendor-native keys without a core concept, from an allowlist; `codex` and `copilot` accept none yet ([REFERENCE](doc/REFERENCE.md#vendor-extensions)) |

JSONC comments are allowed; trailing commas and duplicate keys are not. An unknown key fails with
the fragment and the key's JSON pointer.

**Composition.** A profile's fragments merge: objects recursively, lists as a union (policy lists
sorted), equal scalars agree. Unequal scalars fail, and so does one value in opposing lists:
`read.allow`/`read.deny`, `write.allow`/`write.deny`, `read.deny`/`write.allow`,
`network.allow`/`network.deny`, and any two command actions. A credential declared in several
fragments must be declared identically. Full rules:
[REFERENCE: Compiler model](doc/REFERENCE.md#compiler-model); complete examples in
[example/](example/).

## Credentials

Secrets in environment variables are declared once under `credentials.envVars`. What a target
does with them depends on the **credential features** selected for it in `config.toml`:

| Feature | srt | Claude Code | Codex | Copilot CLI | Copilot JetBrains |
|---|---|---|---|---|---|
| `deny`: remove the variable | yes | yes | yes | yes (needs `copilot_output`) | no |
| `mask`: placeholder, real value only at inject hosts | yes, experimental; needs `tls-terminate` | yes | no | yes, experimental (needs `copilot_settings`) | no |
| `tls-terminate`: terminate TLS only for inject hosts | yes | approx (Claude drops the scope) | no | not selectable (Copilot scopes it itself) | no |
| Selected when the target is absent from `[credential_features]` | `deny` | `deny` | `deny` | `deny` | none |

- Listing a target replaces its default, it does not add to it: `srt = ["mask", "tls-terminate"]`
  drops `deny`, so a variable declared `{"mode": "deny"}` would stay visible to srt
  (`credential-visible`, refused unless accepted).
- A masked variable on a target without `mask` is removed instead (`lossy-safe`). Where neither
  works it stays visible: `lossy-unsafe`, refused unless you accept `credential-visible`. No other
  path leads to the real value.
- Every inject host must be allowed by `network.allow`.
- `twsrt test` proves for srt that a denied variable is unset in the sandbox and a masked one
  carries the `fake_value_` placeholder; values are never printed.
- Limits (body read-back at inject hosts, TLS bypass of `HTTPS_PROXY`):
  [SECURITY_CONCEPT §7.6](SECURITY_CONCEPT.md#76-credentials).

## Agents

| | Claude Code | Codex | Copilot CLI | Copilot in JetBrains |
|---|---|---|---|---|
| twsrt writes | `~/.claude/settings.json` (selective merge) | `~/.codex/config.toml`: profile `twsrt` and the keys pinning it; `codex_rules` file | `settings.json` keys `sandbox`, `allowedUrls`, `deniedUrls`; flag snippet | `sandbox*` options of each `github-copilot.xml` |
| Paths and hosts | native sandbox, always on | native sandbox | native sandbox; flags-only: run under `srt` | native sandbox |
| `commands.deny` | `Bash(…)` deny | `forbidden` rule; without `codex_rules` `lossy-unsafe` | `--deny-tool` flag | — (`lossy-unsafe`) |
| `commands.ask` | `Bash(…)` ask | Codex default, not restated | `--deny-tool` flag (`lossy-safe`) | — (`lossy-unsafe`) |
| `credentials` `deny` | `sandbox.credentials.envVars` | `shell_environment_policy.filters` exclude | `--secret-env-vars` flag | — (`lossy-unsafe`) |
| Built-in tools | in-process, permission rules only | sandboxed subprocesses | in-process, checked in software | in-process, checked in software |
| Main compromises | CIDR denies dropped (`lossy-unsafe`); relative read grants dropped | write-deny globs become full `deny`; `:port` allows widen to every port (`lossy-unsafe`) | relative path denies and `**/x` deny globs native (anchored at the session cwd, globs expanded per command); `/**/x` and `~/**/x` denies dropped (`lossy-unsafe`); other bounded globs expanded once; `:port` allows widen (`lossy-unsafe`); `ask` becomes a deny | as Copilot CLI, but relative and unbounded path denies dropped (`lossy-unsafe`); no URL rules, no command rules, no credential removal |

| Agent | Must know |
|---|---|
| Claude Code | twsrt owns `permissions.deny`/`ask`, the `WebFetch(domain:…)` and `Edit(…)` allows, `permissions.blockReadsOutsideWorkingDirectories`, its `sandbox` keys and the allowlisted extension keys (removed on `-w` unless set in `extensions.claude`); hooks, plugins, model, `excludedCommands` and `autoAllowBashIfSandboxed` survive. File paths become `Read`/`Edit` permission rules, so the edit tools no longer prompt below `filesystem.write.allow` ([ADR 0002](doc/adr/0002-claude-file-rules-as-permission-rules.md)). Fixed: `sandbox.enabled: true`, `allowUnsandboxedCommands: false`, `failIfUnavailable: true`, `network.strictAllowlist: true` (a host outside `network.allow` is denied, never prompted). `filesystem.read.default: deny` becomes `blockReadsOutsideWorkingDirectories`, which sandboxed commands escape in some launch directories and setups ([translation table](doc/REFERENCE.md#translation-table)). Hosts added by hand to `sandbox.network.deniedDomains` are dropped on `-w` (warned). One session without sandbox, which also lifts that read block for commands: `claude --settings '{"sandbox":{"enabled":false}}'` |
| Codex | twsrt owns `default_permissions`, `approval_policy = "on-request"`, `approvals_reviewer = "user"`, `allow_login_shell = false`, `features.network_proxy = true`, the `twsrt` profile and the `exclude` filters. Without the proxy Codex ignores the domain rules and allows all egress. A top-level `sandbox_mode` aborts generation, but in *any other* config layer, or `--sandbox` on the CLI, it silently disables the profile: run `codex doctor` after changing Codex config. Without `codex_rules`, `commands.deny` reaches no Codex file (`lossy-unsafe`). Restart Codex after generating |
| Copilot CLI | Native sandbox: `copilot_settings`, plus `copilot_output` for command rules and `--secret-env-vars` (without it they are `lossy-unsafe`). Flags-only: `copilot_output` alone, run under `srt`. Never run the native sandbox under srt. Deny globs go to Copilot's `deniedPaths`, which expands them before each command (more than 100 matches make Copilot refuse every command, so twsrt expands a glob that already matches more once instead); globs in grants and write denies are expanded once or dropped (findings). twsrt owns `allowedUrls`/`deniedUrls`; URLs approved inside Copilot are removed on the next `-w` |
| Copilot JetBrains | Close the IDE before `-w`: a running IDE's file is skipped (red warning, exit 0). List each IDE product and version in `copilot_jetbrains_xml`; new versions are not discovered |

`copilot --add-dir` also loads that directory's `.github/skills` and `.github/agents` as trusted
configuration; twsrt never emits it. Rule-by-rule translation:
[REFERENCE: Rule mapping](doc/REFERENCE.md#rule-mapping-per-agent).

## Per-project policy

A repository runs under its own profile, compiled into the repository and loaded per launch
instead of the global files (Claude and srt only):

```
twsrt generate claude -w -p slim --project        (run from the project root)
  → ./.twsrt/slim/policy.json            compiled policy
  → ./.twsrt/slim/srt-settings.json      srt rendering
  → ./.twsrt/slim/claude-settings.json   Claude target, user keys merged in
  → ./.twsrt/.gitignore                  "*"
  stdout: the absolute ./.twsrt/slim directory
```

```bash
claude-p() { local p=$1 d; shift; d=$(twsrt generate claude -w -p "$p" --project) || return
             claude --setting-sources project,local --settings "$d/claude-settings.json" "$@"; }
srt-p()    { local p=$1 d; shift; d=$(twsrt generate claude -w -p "$p" --project) || return
             srt -s "$d/srt-settings.json" "$@"; }
```

- No global file is touched, not even `policy_output`. `claude_settings` must be configured (also
  for `srt-p`): the Claude file is merged from it.
- `./.twsrt` is added to every write deny; a symlinked `./.twsrt` or profile directory, and files
  a twsrt 3.x left directly in `./.twsrt`, are refused.
- `--setting-sources project,local` is essential: Claude unions list settings across scopes, so a
  deny dropped by the profile would return from `~/.claude/settings.json`.

Why it works and how to re-verify after a Claude upgrade:
[REFERENCE](doc/REFERENCE.md#claude-per-project-launch-premise); security properties:
[SECURITY_CONCEPT §5](SECURITY_CONCEPT.md#5-per-project-policy).

## Verifying the policy

![twsrt doctor checks the fragments, twsrt diff compares fragments with the files on disk, twsrt test probes whether the srt sandbox enforces the profile](doc/diagrams/verify.svg)

| Command | Exit codes | Notes |
|---|---|---|
| `twsrt doctor` | `0` ok, `1` errors | Invalid fragments, uncompilable profiles, refused translations, stale accept entries, redundant rules, glob traps. Silence an entry with `// doctor-ignore[: reason]`. [Checks](doc/REFERENCE.md#doctor-checks) |
| `twsrt diff [target]` | `0` clean, `1` drift or error, `2` a Claude, Codex or Copilot file missing | Unapplied fragment edits and hand edits to generated files |
| `twsrt test` | `0` passed, `1` any `FAIL`/`INVALID`/`ERROR`, `2` setup error | Run from a plain terminal after every srt, agent or OS upgrade |

`diff` and `test` check one profile: pass the `-p` you generated with.

`test` renders the profile's srt settings in memory, derives one probe per srt rule (a one-byte
read, an append-open that writes nothing, a HEAD request, a variable check) and runs it twice:
plainly, then under `srt`. A deny passes only when the plain run succeeds and the sandboxed run
fails, so a missing file never counts as protected. A green run proves the rules you wrote are
enforced, not that they are the right rules, and covers srt only, not the agents' native
sandboxes. [Sandbox probes](doc/REFERENCE.md#sandbox-probes).

## Security gotchas

| Gotcha | Consequence | Mitigation |
|---|---|---|
| Built-in tools (Read, Edit, WebFetch) run inside the agent | Only the agent's permission engine guards them | Put the highest-value secrets in `filesystem.read.deny` so commands are kernel-blocked |
| macOS: srt keeps a symlinked deny path unresolved | `read.deny: ["~/.aws"]` blocks nothing when `~/.aws` is a symlink | Deny the real path too; `doctor` warns, `twsrt test` reports a `(realpath)` `FAIL` |
| Linux: srt, and Claude Code on it, skip write globs except a trailing `/**` | A read-deny glob loses its implied write deny, a write-deny glob does nothing; no finding says so | Use literal paths for rules that must hold on Linux ([SECURITY_CONCEPT §7.1](SECURITY_CONCEPT.md#71-what-twsrt-does-not-protect-against)) |
| srt anchors relative paths and `**/x` at its launch directory | `"**/.env"` protects nothing outside the launch directory | Use `~/` or absolute prefixes for rules that must hold everywhere |
| Codex `sandbox_mode` in another config layer | The twsrt profile is silently ignored | `codex doctor` after changing Codex config |
| Codex `--disable network_proxy` or `features.network_proxy = false` in another config layer | Domain rules ignored, unrestricted egress | Never disable the proxy; twsrt checks only the `config.toml` it writes |
| A write grant on, or an agent launched in, a parent of git repositories (`~/dev`) | Every agent leaves `.git/hooks` writable in each repository below a grant, and Copilot and Codex also below the launch directory: a planted hook runs unsandboxed at your next `git` command there | Grant repositories one by one and launch in a repository; twsrt then write-denies the granted ones' `.git/config` and `.git/hooks` ([ADR 0013](doc/adr/0013-granted-repositories-keep-git-control-files.md)) |
| `extensions.srt` and `extensions.claude` pass keys unjudged | `enableWeaker*` and `ignoreViolations` weaken the sandbox | Review every extension key |

Threat model, rationale and every known gap: [SECURITY_CONCEPT.md](SECURITY_CONCEPT.md).

## Commands

| Command | Effect |
|---|---|
| `twsrt config [--init]` | Open `config.toml` in `$EDITOR`; `--init` creates it and a starter fragment, never overwriting |
| `twsrt edit [-p P] [-n]` | Open the fragments in `$EDITOR`, then report policy drift; `-n` only lists them |
| `twsrt profiles` | Every profile with its parents and resolved fragments |
| `twsrt show [policy\|srt] [-p P]` | Print the compiled policy, or its srt rendering |
| `twsrt generate [target] [-p P] [--findings]` | Preview a translation (`srt`, `claude`, `codex`, `copilot`, `copilot-jetbrains`, default `all`) with every finding, and the files `-w` would write |
| `twsrt generate [target] [-p P] -w` | Write `policy.json` and the selected targets; one finding summary per target |
| `twsrt generate claude -w -p P --project` | Write profile `P` to `./.twsrt/P/` |
| `twsrt diff [target] [-p P]` | Compare the compiled policy and targets with the files on disk; compiles the fragments itself, no `generate` first |
| `twsrt test [-p P] [--denyRead …] [--credentials] [-k TEXT] [--json]` | Probe srt for every rule of the profile |
| `twsrt doctor [--error] [--warn] [--info] [--all]` | Lint every profile and fragment |
| `twsrt migrate --out DIR` | Convert a 4.x configuration (`-c`) into schema 2 under `DIR` |

Global options before the subcommand: `-c PATH` (config file), `-v` (debug output; never secret
values). Results go to stdout, notices to stderr. [REFERENCE: CLI](doc/REFERENCE.md#cli).

## Migrating from 4.x

twsrt 5 reads only schema 2. `twsrt migrate` converts a 4.x configuration once; it writes into a
new or empty directory and never touches the old one.

```bash
twsrt -c ~/.config/twsrt/config.toml migrate --out ~/.config/twsrt5
twsrt -c ~/.config/twsrt5/config.toml generate          # preview: findings and refusals
```

1. `migrate` writes one fragment per 4.x fragment (`policy/srt-<name>.jsonc`,
   `policy/bash-<name>.jsonc`), a `read-default` fragment (4.x reads everything it does not
   deny) and a `config.toml` with the same profiles and targets; the 4.x srt output becomes
   `[targets].srt_settings`. srt keys without a core concept move into `extensions` and are
   listed on stderr.
2. The first `generate` names every `lossy-unsafe` translation 4.x made silently. Add the ones
   you accept to `[fidelity.accept]`.
3. Compare the preview with the 4.x files. Expected differences: the policy-file paths, the
   credential `deny` defaults (a 4.x `mask` entry becomes `deny` for srt until you set
   `srt = ["deny", "mask", "tls-terminate"]` under `[credential_features]`) and Codex
   `shell_environment_policy.filters`.
4. Point your launchers at the new config (`-c`), or move the directory into place.

Rollback: `uv tool install 'twsrt==4.0.*'` and keep using the old config directory, which
`migrate` never modifies.

## Documentation

| Document | Read it for |
|---|---|
| [doc/REFERENCE.md](doc/REFERENCE.md) | Every config key and command, the controls and how each target translates them, merge behaviour, compiler rules, doctor checks, probes |
| [SECURITY_CONCEPT.md](SECURITY_CONCEPT.md) | Threat model, principles, risk analysis, known enforcement gaps |
| [doc/adr/](doc/adr/) | Architecture decision records |
| [pi-extensions/sandbox](https://github.com/sysid/pi-extensions/tree/main/packages/sandbox) | pi-mono under srt |

## Development

```bash
make test               # pytest with coverage
make static-analysis    # ruff check, ruff format, ty
make install            # uv tool install -e . plus shell completion
make install-srt        # srt at the pinned SRT_VERSION
make srt-schema-check   # installed srt = SRT_VERSION, the srt extension key table matches it
make reference          # regenerate the Controls and Translation table sections of doc/REFERENCE.md
node scripts/diagrams.mjs   # re-render the README diagrams in doc/diagrams/
```

After an srt upgrade follow [REFERENCE: After an srt upgrade](doc/REFERENCE.md#after-an-srt-upgrade);
after an agent upgrade, [REFERENCE: After an agent upgrade](doc/REFERENCE.md#after-an-agent-upgrade).
