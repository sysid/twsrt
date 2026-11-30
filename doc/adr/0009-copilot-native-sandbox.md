# ADR 0009: Copilot uses its native sandbox instead of the SRT wrapper

- **Status:** Accepted
- **Date:** 2026-11-23
- **Deciders:** Tom
- **Implementation:** `src/twsrt/lib/copilot_sandbox.py` (policy builder),
  `src/twsrt/lib/copilot.py` (settings.json + flags), `src/twsrt/lib/copilot_jetbrains.py`
  (github-copilot.xml), `src/twsrt/bin/cli.py` (staging, lock skip)
- **Amended by:** ADR 0011 (credentials: `--secret-env-vars` and `sandbox.credentials`), ADR 0012
  (translations reported as findings; JetBrains command rules are `lossy-unsafe`); in place
  2026-11-30 (CLI: native deny globs and cwd-relative paths, design FR-043–FR-046)
- **Related:** ADR 0001 (`denyRead` ⇒ `denyWrite`), ADR 0004 (per-project policy), ADR 0008
  (policy files write-denied); research `thoughts/research/2026-11-23-copilot-native-sandbox-cli-intellij.md`
  (probe evidence, §7.3–7.4)

## Context

Copilot ran under the SRT wrapper (`srt -c "copilot …"`); twsrt only emitted a flag snippet.
Copilot's local sandbox became GA for the CLI on 2026-10-07 and for JetBrains on 2026-10-28.
The IntelliJ agent cannot be wrapped by SRT at all, so without a native target it has no
sandbox policy.

Both surfaces use the same runtime (IntelliJ runs the bundled CLI), but read separate
configuration (verified: the IDE ignores `~/.copilot/settings.json`):

| Surface | File | Owned part |
|---|---|---|
| Copilot CLI | `~/.copilot/settings.json` | `sandbox` key, `allowedUrls`, `deniedUrls` |
| IntelliJ | `<IDE config>/options/github-copilot.xml`, one per product and version | `<option name="sandbox*">`, `<sandbox{Readwrite,Readonly,Denied}Paths>`, `<sandbox{Allowed,Blocked}Hosts>` |

The native model differs from SRT:

| Aspect | SRT | Copilot native |
|---|---|---|
| Confined | whole agent process | child processes (shell, local MCP/LSP); in-process file tools and web fetch are checked in software only |
| Read | read-all minus `denyRead` | deny-by-default allowlist plus automatic grants |
| Paths | literal, `~`, cwd-relative, globs | absolute or `~` literal; no globs, no cwd-relative (amended 2026-11-30: the CLI ≥1.0.106 anchors relative entries at the session cwd and expands `deniedPaths` globs itself) |
| Empty host allowlist | no network | no restriction |

Probes against Copilot CLI 1.0.114 on macOS (research §7.3) showed that the native sandbox
already covers several things SRT needed explicit rules for: `.git/hooks` and `.git/config` are
read-only, docker.sock, ssh-agent and the pasteboard are unreachable, a denied path beats the
dev-tool grants, and `deniedUrls` blocks the web-fetch tool.

## Decision

1. **The native sandbox is the recommended enforcement layer for Copilot**, for both CLI and
   IntelliJ, and it is never combined with the SRT wrapper. Software-only enforcement of
   in-process tools is accepted. The flags-only mode under `srt -c "copilot …"` stays
   supported for configs without `copilot_settings` (decision 7).
2. **One policy builder, two renderers.** All translation lives in one builder; the CLI JSON
   and IntelliJ XML renderers only serialize. `copilot` and `copilot-jetbrains` are separate
   generators so `generate`, `diff` and warnings stay per surface.
3. **Translation:**

   | Canonical | Copilot |
   |---|---|
   | `denyRead` literal | `deniedPaths`, absolute, **including non-existent paths** (not created on macOS) |
   | `denyRead` glob with a concrete prefix | expanded at generate time, warned as a snapshot |
   | CLI, amended 2026-11-30: `denyRead` glob, relative or below a literal directory | `deniedPaths` unexpanded, Copilot expands it at each launch (`approx` `path-glob-per-launch`) |
   | CLI, amended 2026-11-30: cwd-relative literal (any list) | kept relative; Copilot anchors it at the session cwd |
   | `allowWrite` `.` / `.git` | automatic grants (`addCurrentWorkingDirectory`) |
   | `allowWrite` literal | `readwritePaths` |
   | `denyWrite` literal not implied by `denyRead` | `readonlyPaths` (more specific path wins) |
   | `allowedDomains` non-empty / empty | `allowedHosts` / `allowOutbound: false` |
   | `deniedDomains` | `blockedHosts`; CLI also `deniedUrls` |
   | `allowedDomains` | CLI also `allowedUrls` (replaces `--allow-url` / `--deny-url` flags) |
   | `allowLocalBinding` | `allowLocalNetwork` (always explicit; IntelliJ defaults to `true`) |

   Fixed hardening values: `enabled`, `sandboxMcpServers`, `sandboxLspServers`,
   `sandboxExtensions` true; `allowBypass`, `keychainAccess` false; `allowDevToolAccess`,
   `auth.git`, `auth.gh` true.
4. **Not translated, warned:** unbounded globs (`**/.twsrt/**`, `/**/.env`, `/**/*.pem`, CI
   files), cwd-relative globs, `:port` suffixes (stripped), `allowUnixSockets`,
   `allowMachLookup`, `enableWeakerNetworkIsolation`, `ignoreViolations` (`allowPty` never
   reaches the generators: the canonical compile drops it).
   No repository enumeration to approximate them.
   Amended 2026-11-30 for the CLI, from catalog verification runs on Copilot 1.0.117 (macOS):
   relative and prefixed deny globs and cwd-relative literals are now translated (rows above).
   Still not translated: deny globs with no literal below `/` or `~` (`/**/x`, `~/**/x`),
   because more than 100 matches (unreadable directories count) make Copilot refuse every
   command; globs in `denyWrite` and grants, because Copilot silently ignores globs outside
   `deniedPaths`. JetBrains keeps the original rule until a JetBrains run verifies it.
5. **Ownership and writes.** Only the owned part is merged and diffed; foreign keys and
   options are preserved. twsrt owns `allowedUrls` fully: URLs approved permanently inside
   Copilot are drift. An IntelliJ file whose IDE holds `<config>/.lock` is skipped with a
   warning (the running IDE overrides external changes); all other files are still written.
   IntelliJ targets are an explicit list in `config.toml`, not discovered.
6. **Self-protection.** The generated policy lists its own target files (both spellings, as in
   ADR 0008) in `readonlyPaths`, so a session started inside the dotfiles repository that holds
   `~/.copilot` cannot rewrite its own sandbox config.
7. `--project` is rejected for both generators: Copilot ignores sandbox settings in
   repository-level files. The Bash-rules flag snippet (`--deny-tool`, `--allow-tool`) remains.
   `copilot_settings` and `copilot_output` are independent `[targets]` keys; the URL flags
   leave the snippet only when `copilot_settings` is set.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Keep the SRT wrapper (status quo) | No coverage for IntelliJ; two systems for one agent |
| Native sandbox nested inside SRT | Tom: never run both; nesting adds a failure mode without fixing IntelliJ |
| Enumerate repositories to protect `.git` / `.twsrt` | `.git` is protected natively; for `.twsrt`, a snapshot that goes stale silently isn't worth it |
| Skip non-existent `deniedPaths` | Docs say they are created as directories; macOS probe shows they are not, and emitting them protects files created later |
| Mirror SRT's read-all model (`readonlyPaths: ["~"]`) | Copilot's allowlist is stricter; add paths on demand |

## Consequences

**Positive**

- IntelliJ gets a twsrt-managed sandbox policy for the first time.
- One canonical policy drives Claude, Codex, Copilot CLI and Copilot IntelliJ.
- Git credentials are masked (`auth.git`/`auth.gh`), which SRT never offered. (Amended
  2026-11-29: srt 0.0.83 masks environment variables with `credentials.envVars`, but has no git
  or gh credential helper; credentials are now declared once for every target, ADR 0011.)

**Negative / risks**

| Risk | Mitigation |
|---|---|
| In-process file tools and web fetch have no OS backstop | Accepted (decision 1); `deniedPaths` and `deniedUrls` keep the software check fully informed |
| Secret-file and CI-file globs are lost: `.env`, `*.pem`, `id_rsa`, `Jenkinsfile`, … are writable in write roots | Warned on every `generate`. Amended 2026-11-30: the CLI now denies relative `**/x` read globs natively (read and write), but only below the session cwd and as a per-command snapshot |
| Amended 2026-11-30: a native deny glob with more than 100 matches in the session cwd makes Copilot refuse every sandboxed command | `path-glob-per-launch` says so on every `generate`; narrow the glob |
| `.twsrt` per-project policy is writable by the agent (weakens ADR 0008 for Copilot) | Warned; per-project policy does not apply to Copilot anyway |
| IntelliJ renderer depends on the plugin's undocumented XML format | `diff` detects drift; reverse-engineering notes in the research doc |
| IntelliJ has no URL rules: web fetch is unrestricted in the IDE | Warned |
| Results come from macOS only | Linux behaviour (path creation, sockets) unverified; revisit before supporting it |
