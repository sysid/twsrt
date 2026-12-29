<p align="left">
  <img src="doc/twsrt-logo.png" width="300" />
</p>

# Trustworthy Sandbox Rule Translator

> One policy. Many sandboxes.

![demo](./doc/demo.gif)

One security policy, compiled into the native permission and sandbox configuration of every AI
coding agent you run.

**New here? Read the [wiki](https://github.com/sysid/twsrt/wiki)**: it explains the concepts and
terms step by step. This README is for installing, configuring and looking things up.

1. [Why twsrt](#why-twsrt)
2. [Quickstart](#quickstart)
3. [Configuration](#configuration)
4. [Agents](#agents)
5. [Per-project policy](#per-project-policy)
6. [Security gotchas](#security-gotchas)
7. [Commands](#commands)
8. [Migrating from 4.x](#migrating-from-4x)
9. [Documentation](#documentation) · [Development](#development)

## Why twsrt

Claude Code, Codex and Copilot each have their own permission model and config format. Keeping
"never read `~/.aws`, never run `sudo`, only reach `github.com`" in sync by hand drifts and
leaves gaps. twsrt keeps the policy once and compiles it into every agent:

![Policy fragments and config.toml are compiled by twsrt generate -w into policy.json, the srt settings file and the native config of Claude Code, Codex, Copilot CLI and Copilot in JetBrains](doc/diagrams/why.svg)

You write **fragments**; a **profile** selects them; twsrt compiles them into `policy.json` and
translates that for each **target**. Every inexact translation is reported as a **finding**, and one
that would be looser than your policy refuses the run unless you accept it.

| Concept | Wiki page |
|---|---|
| From one rule to five native configurations | [How twsrt works](https://github.com/sysid/twsrt/wiki/How-It-Works) |
| Kernel sandbox, agent permissions, running an agent inside srt, who answers an `ask` | [Who enforces what](https://github.com/sysid/twsrt/wiki/Who-Enforces-What) |
| `approx`, `lossy-safe`, `lossy-unsafe`, `unsupported`; refusing and accepting | [Findings](https://github.com/sysid/twsrt/wiki/Findings) |
| Which keys twsrt owns, what an extension block may set | [Ownership and extensions](https://github.com/sysid/twsrt/wiki/Ownership-and-Extensions) |
| Combining fragments, one policy per use case | [Profiles](https://github.com/sysid/twsrt/wiki/Profiles) |
| Removing or masking secrets in environment variables | [Credentials](https://github.com/sysid/twsrt/wiki/Credentials) |
| What `doctor`, `diff` and `test` prove | [Verifying the policy](https://github.com/sysid/twsrt/wiki/Verifying-the-Policy) |
| Consequences of a change to policy, configuration or twsrt | [What happens if I change …](https://github.com/sysid/twsrt/wiki/Assessing-Changes) |

## Quickstart

```bash
uv tool install twsrt        # or: pip install twsrt
npm install -g @anthropic-ai/sandbox-runtime   # srt, for `twsrt test` and the srt target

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

[fidelity.accept]                   # lossy-unsafe compromises you accept, per target; the refusal
                                    # prints these lines. Neither target can write-deny a glob
copilot = ["path-glob-dropped:**/.env", "path-glob-dropped:**/*.pem"]
copilot-jetbrains = [
  "path-glob-dropped:**/.env", "path-glob-dropped:**/*.pem",
  "command-rules-missing:*", "credential-visible:OPENAI_API_KEY",
]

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
| `credentials.envVars.<NAME>` | `{"mode": "deny"}` removes the variable; `{"mode": "mask", "injectHosts": [...]}` replaces it with a placeholder substituted only at the inject hosts ([Credentials](https://github.com/sysid/twsrt/wiki/Credentials)) |
| `extensions.srt` / `extensions.claude` | Vendor-native keys without a core concept, from an allowlist; `codex` and `copilot` accept none yet ([Extensions](https://github.com/sysid/twsrt/wiki/Ownership-and-Extensions), [allowed keys](doc/REFERENCE.md#vendor-extensions)) |

JSONC comments are allowed; trailing commas and duplicate keys are not. An unknown key fails with
the fragment and the key's JSON pointer.

How fragments combine: [Profiles](https://github.com/sysid/twsrt/wiki/Profiles#composition-only-adds); every conflict rule:
[REFERENCE: Compiler model](doc/REFERENCE.md#compiler-model); complete examples in
[example/](example/).

## Agents

| | Claude Code | Codex | Copilot CLI | Copilot in JetBrains |
|---|---|---|---|---|
| twsrt writes | `~/.claude/settings.json` (selective merge) | `~/.codex/config.toml`: profile `twsrt` and the keys pinning it; `codex_rules` file | `settings.json` keys `sandbox`, `allowedUrls`, `deniedUrls`; flag snippet | `sandbox*` options of each `github-copilot.xml` |
| Paths and hosts | native sandbox, always on | native sandbox | native sandbox; flags-only: run under `srt` | native sandbox |
| `commands.deny` | `Bash(…)` deny | `forbidden` rule; without `codex_rules` `lossy-unsafe` | `--deny-tool` flag | — (`lossy-unsafe`) |
| `commands.ask` | `Bash(…)` ask | Codex default, not restated | `--deny-tool` flag (`lossy-safe`) | — (`lossy-unsafe`) |
| `credentials` `deny` | `sandbox.credentials.envVars` | `shell_environment_policy.filters` exclude | `--secret-env-vars` flag | — (`lossy-unsafe`) |
| Built-in tools | in-process, permission rules only | sandboxed subprocesses | in-process, checked in software | in-process, checked in software |
| Main compromises | CIDR denies dropped (`lossy-unsafe`); relative read grants dropped | write-deny globs become full `deny`; `:port` allows widen to every port (`lossy-unsafe`) | relative path denies and `**/x` read-deny globs native (anchored at the session cwd, globs expanded per command); `/**/x` and `~/**/x` read denies and unbounded write-deny globs dropped (`lossy-unsafe`); other bounded globs expanded once; `:port` allows widen (`lossy-unsafe`); `ask` becomes a deny | as Copilot CLI, but relative and unbounded path denies dropped (`lossy-unsafe`); no URL rules, no command rules, no credential removal |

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
| [Wiki](https://github.com/sysid/twsrt/wiki) | Concepts and terms, use cases, consequences of a change |
| [doc/REFERENCE.md](doc/REFERENCE.md) | Every config key and command, the controls and how each target translates them, merge behaviour, compiler rules, doctor checks, probes |
| [SECURITY_CONCEPT.md](SECURITY_CONCEPT.md) | Threat model, principles, risk analysis, known enforcement gaps |
| [doc/adr/](doc/adr/) | Architecture decision records |
| [pi-extensions/sandbox](https://github.com/sysid/pi-extensions/tree/main/packages/sandbox) | pi-mono under srt |

## Development

```bash
make test               # pytest with coverage
make static-analysis    # ruff check, ruff format, ty
make install            # uv tool install -e . plus shell completion
make install-srt        # srt at the pinned SRT_SCHEMA_VERSION (src/twsrt/lib/extensions.py)
make srt-schema-check   # installed srt = SRT_SCHEMA_VERSION, the srt extension key table matches it
make reference          # regenerate the Controls and Translation table sections of doc/REFERENCE.md
node scripts/diagrams.mjs   # re-render the README and wiki diagrams in doc/diagrams/
```

You upgraded an agent or srt on your machine:
[REFERENCE: After an agent upgrade](doc/REFERENCE.md#after-an-agent-upgrade). You change twsrt to
support a new vendor release:
[REFERENCE: Adopting a vendor release](doc/REFERENCE.md#adopting-a-vendor-release).

### Releasing

`.github/workflows/build.yml` checks every pull request and `main` on Python 3.11 to 3.15. A release
goes through a pull request:

1. `make bump-patch` (or `bump-minor`, `bump-major`) opens the pull request `release/vX.Y.Z` with
   the version bump and a preview of the release notes.
2. Merge it and wait for the build on `main`.
3. `make release` tags the merge commit and creates the GitHub release. It refuses when the pull
   request is not merged or the build of its merge commit is not green.
4. The tag starts `.github/workflows/release.yml`, which publishes to PyPI through Trusted
   Publishing. `make pypi-version` shows the version on PyPI next to the local one.
