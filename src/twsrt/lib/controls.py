"""Control register and capability matrix: what twsrt enforces, and how well per target.

A control is one vendor-neutral security feature: an invariant twsrt always
emits (`posture.*`, not in the policy) or a tunable policy field (its schema
path). Objectives O1–O7 are defined in SECURITY_CONCEPT.md §2.

This module is data. No generator reads it: tests assert it against the
generators (tests/lib/test_matrix.py), and scripts/reference.py renders it
into doc/REFERENCE.md. A vendor change is a changed cell plus a generator
change, never a change here alone.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

Priority = Literal["P0", "P1", "P2"]
Kind = Literal["invariant", "tunable"]


@dataclass(frozen=True)
class Control:
    id: str
    priority: Priority
    objectives: tuple[str, ...]
    kind: Kind
    default: str


CONTROLS: tuple[Control, ...] = (
    Control("posture.enabled", "P0", ("O6",), "invariant", "on"),
    Control("posture.fail-closed", "P0", ("O6",), "invariant", "closed"),
    Control("posture.no-escape-hatch", "P0", ("O6",), "invariant", "off"),
    Control(
        "posture.persistence-paths", "P0", ("O3", "O4"), "invariant", "write-denied"
    ),
    Control("posture.in-process-tools", "P0", ("O1", "O2"), "invariant", "mirrored"),
    Control("posture.keychain-off", "P1", ("O7",), "invariant", "off"),
    Control(
        "posture.confine-mcp-lsp-hooks", "P1", ("O1", "O2", "O3"), "invariant", "on"
    ),
    Control("filesystem.read.default", "P0", ("O1",), "tunable", "explicit"),
    Control("filesystem.read.deny", "P0", ("O1",), "tunable", "credential dirs"),
    Control("filesystem.read.allow", "P1", (), "tunable", "—"),
    Control("filesystem.write.allow", "P0", ("O5",), "tunable", "workspace + tmp"),
    Control("filesystem.write.deny", "P1", ("O3", "O5"), "tunable", "—"),
    Control("network.mode", "P0", ("O2",), "tunable", "explicit"),
    Control("network.allow", "P0", ("O2",), "tunable", "allowlist"),
    Control("network.deny", "P1", ("O2",), "tunable", "—"),
    Control("network.localBinding", "P2", ("O7",), "tunable", "off"),
    Control("network.unixSockets", "P2", ("O7",), "tunable", "none"),
    Control("network.allUnixSockets", "P2", ("O7",), "tunable", "off"),
    Control("commands.deny", "P1", ("O5",), "tunable", "—"),
    Control("commands.ask", "P1", ("O5",), "tunable", "push, publish, install"),
    Control("commands.allow", "P2", ("O6",), "tunable", "—"),
    Control("credentials.envVars", "P0", ("O1",), "tunable", "deny"),
)


# --- capability matrix ----------------------------------------------------------

Class = Literal[
    "exact", "approx", "lossy-safe", "lossy-unsafe", "unsupported", "n/a", "gap"
]
# The five fidelity classes plus: n/a (the control means nothing for the
# target) and gap (twsrt neither provides the control nor reports it).
CLASSES: tuple[str, ...] = (
    "exact",
    "approx",
    "lossy-safe",
    "lossy-unsafe",
    "unsupported",
    "n/a",
    "gap",
)


@dataclass(frozen=True)
class Setup:
    """A target configuration, or a host OS, a cell value can depend on."""

    name: str
    label: str
    platform: str | None = None  # sys.platform the generators see; None = any
    codex_rules: bool = True
    copilot_output: bool = True
    copilot_settings: bool = True
    credential_features: tuple[tuple[str, tuple[str, ...]], ...] = ()


SETUPS: dict[str, Setup] = {
    s.name: s
    for s in (
        Setup("default", "every target configured, default credential features"),
        Setup("macos", "on macOS", platform="darwin"),
        Setup("linux", "on Linux", platform="linux"),
        Setup("codex-no-rules", "without `codex_rules`", codex_rules=False),
        Setup(
            "copilot-flags-only",
            "flags only (no `copilot_settings`)",
            copilot_settings=False,
        ),
        Setup(
            "copilot-no-flags",
            "without `copilot_output`",
            copilot_output=False,
        ),
        Setup(
            "mask",
            "`mask` active",
            credential_features=(
                ("srt", ("deny", "mask", "tls-terminate")),
                ("claude", ("deny", "mask", "tls-terminate")),
                ("copilot", ("deny", "mask")),
            ),
        ),
        Setup(
            "mask-no-tls",
            "`mask` active without `tls-terminate`",
            credential_features=(("claude", ("deny", "mask")),),
        ),
    )
}


@dataclass(frozen=True)
class Value:
    """What a target makes of a case under one setup."""

    cls: Class
    codes: tuple[str, ...] = ()
    native: str = ""
    note: str = ""
    setup: str = "default"


@dataclass(frozen=True)
class Cell:
    target: str
    values: tuple[Value, ...]


@dataclass(frozen=True)
class Case:
    """One control with one input shape, and what each target makes of it.

    `fixture` is a policy fragment exercising the case. `owns` names the
    findings that belong to the case although the base fixture reports them
    too: `rule` or `rule:code` (posture findings, the read default). Every
    other finding the fixture adds over the base fixture belongs to the case.
    """

    id: str
    control: str
    shape: str
    fixture: dict[str, Any]
    owns: tuple[str, ...]
    cells: tuple[Cell, ...]


# Finding codes no control owns, with the reason.
UNCONTROLLED_CODES: dict[str, str] = {
    "extension-skipped": "vendor extensions are not controls",
}


def _cells(**by_target: Value | tuple[Value, ...]) -> tuple[Cell, ...]:
    """Cells keyed by target name (copilot_jetbrains → copilot-jetbrains)."""
    return tuple(
        Cell(
            target.replace("_", "-"),
            values if isinstance(values, tuple) else (values,),
        )
        for target, values in by_target.items()
    )


E = Value("exact")
# In flags-only mode srt enforces paths and hosts; Copilot gets none.
FLAGS_ONLY = Value("n/a", note="srt enforces it", setup="copilot-flags-only")
# srt on Linux, and Claude Code on its bundled copy, skip every write glob but a
# trailing /** and expand read-deny globs when each command starts (srt 0.0.83
# source, not probed). twsrt reports neither, so these are gaps on Linux.
LINUX_READ_GLOB = Value(
    "gap",
    note="the sandbox on Linux expands it when each command starts and skips its "
    "implied write deny; twsrt reports neither",
    setup="linux",
)
LINUX_ROOTLESS_GLOB = Value(
    "gap",
    note="the sandbox on Linux skips `/**/x`, walks all of `~` for `~/**/x` when each "
    "command starts, and skips the implied write deny; twsrt reports none of it",
    setup="linux",
)
LINUX_WRITE_GLOB = Value(
    "gap",
    note="the sandbox on Linux skips a write glob; twsrt reports nothing",
    setup="linux",
)


def _path(kind: str, rule: str, paths: list[str]) -> dict[str, Any]:
    return {"filesystem": {kind: {rule: paths}}}


CASES: tuple[Case, ...] = (
    # --- posture (invariants) ---
    Case(
        "posture-enabled",
        "posture.enabled",
        "fixed",
        {},
        ("sandbox_mode", "features.network_proxy"),
        _cells(
            srt=Value("exact", native="srt is the sandbox"),
            claude=Value("exact", native="`sandbox.enabled: true`"),
            codex=Value(
                "unsupported",
                ("posture-silent-deactivation",),
                native="profile with `sandbox_mode`; network proxy feature on",
                note="another config layer can switch the profile or the proxy off",
            ),
            copilot=(Value("exact", native="`sandbox.enabled: true`"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="sandbox enabled"),
        ),
    ),
    Case(
        "posture-fail-closed",
        "posture.fail-closed",
        "fixed",
        {},
        ("posture:posture-fail-open",),
        _cells(
            srt=Value("exact", native="srt refuses to run without its backend"),
            claude=Value("exact", native="`sandbox.failIfUnavailable: true`"),
            codex=Value("exact", native="fails closed by default"),
            copilot=(
                Value(
                    "unsupported",
                    ("posture-fail-open",),
                    note="`failIfUnavailable` is managed scope only",
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "unsupported",
                ("posture-fail-open",),
                note="`failIfUnavailable` is managed scope only",
            ),
        ),
    ),
    Case(
        "posture-no-escape-hatch",
        "posture.no-escape-hatch",
        "fixed",
        {},
        (),
        _cells(
            srt=Value("exact", native="no escape hatch"),
            claude=Value("exact", native="`sandbox.allowUnsandboxedCommands: false`"),
            codex=Value("exact", native="`.rules` only `forbidden`, never `allow`"),
            copilot=(Value("exact", native="`sandbox.allowBypass: false`"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="bypass off"),
        ),
    ),
    Case(
        "posture-persistence-git",
        "posture.persistence-paths",
        "git control files of repositories the agent can write",
        _path("write", "allow", ["/nonexistent-twsrt/work"]),
        ("posture:posture-nested-git-hooks",),
        _cells(
            srt=Value(
                "unsupported",
                ("posture-nested-git-hooks",),
                native="granted repositories' `.git/config`, `.git/hooks` write-denied",
                note="ADR 0013; repositories below a grant stay writable",
            ),
            claude=Value(
                "unsupported",
                ("posture-nested-git-hooks",),
                native="as srt",
                note="ADR 0013",
            ),
            codex=Value(
                "unsupported",
                ("posture-nested-git-hooks",),
                native="`.git` read-only directly under each writable root",
                note="ADR 0013",
            ),
            copilot=(
                Value(
                    "unsupported",
                    ("posture-nested-git-hooks",),
                    native="`readonlyPaths` for granted repositories' git control files",
                    note="ADR 0013",
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "unsupported",
                ("posture-nested-git-hooks",),
                native="as Copilot",
                note="ADR 0013",
            ),
        ),
    ),
    Case(
        "posture-persistence-policy",
        "posture.persistence-paths",
        "twsrt's own policy files",
        {},
        (),
        _cells(
            srt=Value("exact", native="write-denied in every compile", note="ADR 0008"),
            claude=Value("exact", native="as srt", note="ADR 0008"),
            codex=Value("exact", native="as srt", note="ADR 0008"),
            copilot=Value("exact", native="as srt", note="ADR 0008"),
            copilot_jetbrains=Value("exact", native="as srt", note="ADR 0008"),
        ),
    ),
    Case(
        "posture-persistence-target",
        "posture.persistence-paths",
        "the agent's own configuration file",
        {},
        (),
        _cells(
            srt=Value(
                "exact", native="srt settings are a policy file", note="ADR 0008"
            ),
            claude=Value(
                "exact",
                native="Claude Code's sandbox write-protects its settings files and "
                "most of `~/.claude` regardless of `allowWrite`",
            ),
            codex=Value(
                "gap",
                note="Codex protects `.codex` only directly under a writable root; a "
                "grant on a parent of `~` leaves config.toml writable; twsrt does not "
                "write-deny it and no finding says so",
            ),
            copilot=(
                Value("exact", native="Copilot's sandbox protects its own settings"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "gap",
                note="github-copilot.xml is not write-denied by twsrt; whether the plugin "
                "protects it is not known; no finding says so",
            ),
        ),
    ),
    Case(
        "posture-in-process-tools",
        "posture.in-process-tools",
        "built-in file and fetch tools",
        {},
        ("posture:posture-software-checks", "urls:posture-unconfined-tools"),
        _cells(
            srt=Value("n/a", note="srt runs commands only"),
            claude=Value(
                "exact",
                native="`Read()`, `Edit()`, `WebFetch()` permission rules mirror the policy",
                note="checked by Claude Code in software (ADR 0002)",
            ),
            codex=Value(
                "gap",
                native="file tools confined by the sandbox",
                note="web search runs outside the sandbox and no finding says so",
            ),
            copilot=(
                Value(
                    "unsupported",
                    ("posture-software-checks",),
                    native="built-in tools follow the sandbox policy in software",
                ),
                Value(
                    "exact",
                    native="`--deny-tool`, `--deny-url`",
                    setup="copilot-flags-only",
                ),
            ),
            copilot_jetbrains=Value(
                "unsupported",
                ("posture-software-checks", "posture-unconfined-tools"),
                native="software checks; web fetch not restricted",
            ),
        ),
    ),
    Case(
        "posture-keychain",
        "posture.keychain-off",
        "macOS keychain items",
        {},
        ("posture:posture-keychain-readable",),
        _cells(
            srt=(
                Value(
                    "unsupported",
                    ("posture-keychain-readable",),
                    note="the profile always allows the keychain service",
                    setup="macos",
                ),
                Value(
                    "n/a",
                    note="no macOS keychain; Linux secret services not assessed",
                    setup="linux",
                ),
            ),
            claude=(
                Value(
                    "unsupported",
                    ("posture-keychain-readable",),
                    note="runs on the srt profile",
                    setup="macos",
                ),
                Value(
                    "n/a",
                    note="no macOS keychain; Linux secret services not assessed",
                    setup="linux",
                ),
            ),
            codex=(
                Value(
                    "unsupported",
                    ("posture-keychain-readable",),
                    note="readable whenever network is enabled, which twsrt always emits",
                    setup="macos",
                ),
                Value(
                    "n/a",
                    note="no macOS keychain; Linux secret services not assessed",
                    setup="linux",
                ),
            ),
            copilot=(
                Value(
                    "exact",
                    native="`sandbox.userPolicy.seatbelt.keychainAccess: false`",
                ),
                Value(
                    "n/a",
                    note="srt's keychain posture applies",
                    setup="copilot-flags-only",
                ),
            ),
            copilot_jetbrains=Value("exact", native="`sandboxKeychainAccess: false`"),
        ),
    ),
    Case(
        "posture-confine-mcp-lsp-hooks",
        "posture.confine-mcp-lsp-hooks",
        "MCP servers, LSP servers, hooks",
        {},
        ("posture:posture-unconfined-tools", "lsp:posture-unconfined-tools"),
        _cells(
            srt=Value("n/a", note="srt runs commands only"),
            claude=Value(
                "unsupported",
                ("posture-unconfined-tools",),
                note="MCP servers and hooks run outside the sandbox",
            ),
            codex=Value(
                "unsupported",
                ("posture-unconfined-tools",),
                note="MCP servers and hooks run outside the sandbox",
            ),
            copilot=(
                Value(
                    "exact",
                    native="`sandboxMcpServers`, `sandboxLspServers`, `sandboxExtensions`",
                ),
                Value(
                    "n/a",
                    note="srt confines what it launches",
                    setup="copilot-flags-only",
                ),
            ),
            copilot_jetbrains=Value(
                "unsupported",
                ("posture-unconfined-tools",),
                note="no LSP or extension sandbox switch",
            ),
        ),
    ),
    # --- filesystem.read.default ---
    Case(
        "read-default-allow",
        "filesystem.read.default",
        "`allow`",
        {"filesystem": {"read": {"default": "allow"}}},
        ("filesystem.read.default",),
        _cells(
            srt=E,
            claude=E,
            codex=Value("exact", native="`:workspace` base"),
            copilot=(
                Value(
                    "lossy-safe",
                    ("read-default-grants-only",),
                    native="default grants only",
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe",
                ("read-default-grants-only",),
                native="default grants only",
            ),
        ),
    ),
    Case(
        "read-default-deny",
        "filesystem.read.default",
        "`deny`",
        {"filesystem": {"read": {"default": "deny"}}},
        ("filesystem.read.default",),
        _cells(
            srt=Value(
                "approx",
                ("read-default-roots",),
                native="`denyRead` `~` + `allowRead` `.` and `read.allow`",
                note="paths outside `~` stay readable",
            ),
            claude=Value(
                "approx",
                ("read-default-workdir",),
                native="`permissions.blockReadsOutsideWorkingDirectories` + `allowRead`",
                # Claude Code 2.1.337, verified. ponytail: approx, not lossy-unsafe,
                # although commands escape the block under these setups. Global
                # generate cannot see the launch directory, and managed settings or a
                # per-session --settings override lie outside the config twsrt emits,
                # so lossy-unsafe would refuse every read.default deny for a setup
                # that rarely holds (srt's read-default-roots hole is approx too).
                # Upgrade path: `generate --project` knows the launch directory and
                # could raise a real finding when its path holds a glob character.
                note="sandboxed commands escape the block when the start directory's "
                "path holds `*`, `?` or `[`, under `allowManagedReadPathsOnly`, or with "
                "the filesystem sandbox disabled",
            ),
            codex=Value("exact", native='`":root" = "deny"` + `":minimal" = "read"`'),
            copilot=(Value("exact", native="native model"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="native model"),
        ),
    ),
    # --- filesystem.read.deny ---
    Case(
        "read-deny-literal",
        "filesystem.read.deny",
        "literal path",
        _path("read", "deny", ["/nonexistent-twsrt/secret"]),
        (),
        _cells(
            srt=Value("exact", native="`denyRead` + `denyWrite`"),
            claude=Value("exact", native="`Read`/`Edit` deny"),
            codex=Value("exact", native="`deny`"),
            copilot=(Value("exact", native="`deniedPaths`"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="`deniedPaths`"),
        ),
    ),
    Case(
        "read-deny-relative",
        "filesystem.read.deny",
        "relative path",
        _path("read", "deny", ["secret-dir"]),
        (),
        _cells(
            srt=E,
            claude=E,
            codex=E,
            copilot=(
                Value("exact", native="`deniedPaths`, anchored at the session cwd"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe", ("path-relative-dropped",), native="dropped"
            ),
        ),
    ),
    Case(
        "read-deny-glob-bounded",
        "filesystem.read.deny",
        "glob without `**` below a literal directory",
        _path("read", "deny", ["/nonexistent-twsrt/*.key"]),
        (),
        _cells(
            srt=(Value("exact", setup="macos"), LINUX_READ_GLOB),
            claude=(Value("exact", native="rule", setup="macos"), LINUX_READ_GLOB),
            codex=Value("approx", ("path-glob-snapshot",), native="snapshot"),
            copilot=(
                Value(
                    "approx", ("path-glob-per-launch",), native="expanded per launch"
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "approx", ("path-glob-snapshot",), native="snapshot"
            ),
        ),
    ),
    Case(
        "read-deny-glob-recursive",
        "filesystem.read.deny",
        "glob with `**` below a literal directory",
        _path("read", "deny", ["/nonexistent-twsrt/**/*.key"]),
        (),
        _cells(
            srt=(Value("exact", setup="macos"), LINUX_READ_GLOB),
            claude=(Value("exact", native="rule", setup="macos"), LINUX_READ_GLOB),
            codex=Value("approx", ("path-glob-snapshot",), native="snapshot"),
            copilot=(
                Value(
                    "approx", ("path-glob-per-launch",), native="expanded per launch"
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe",
                ("path-glob-dropped",),
                native="dropped",
                note="JetBrains paths take no `**`",
            ),
        ),
    ),
    Case(
        "read-deny-glob-rootless",
        "filesystem.read.deny",
        "glob with no literal below `/` or `~`",
        _path("read", "deny", ["~/**/token.txt"]),
        (),
        _cells(
            srt=(Value("exact", setup="macos"), LINUX_ROOTLESS_GLOB),
            claude=(Value("exact", native="rule", setup="macos"), LINUX_ROOTLESS_GLOB),
            codex=Value(
                "approx",
                ("path-glob-snapshot",),
                native="snapshot",
                note="on Linux Codex then stops every command, which the class does "
                "not say",
            ),
            copilot=(
                Value(
                    "lossy-unsafe",
                    ("path-glob-dropped",),
                    native="dropped",
                    note="Copilot would refuse every command",
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe", ("path-glob-dropped",), native="dropped"
            ),
        ),
    ),
    Case(
        "read-deny-glob-relative",
        "filesystem.read.deny",
        "relative glob",
        _path("read", "deny", ["**/secret.txt"]),
        (),
        _cells(
            srt=(Value("exact", setup="macos"), LINUX_READ_GLOB),
            claude=(Value("exact", native="rule", setup="macos"), LINUX_READ_GLOB),
            codex=Value("approx", ("path-glob-snapshot",)),
            copilot=(
                Value(
                    "approx", ("path-glob-per-launch",), native="expanded per launch"
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe", ("path-glob-dropped",), native="dropped"
            ),
        ),
    ),
    # --- filesystem.read.allow ---
    Case(
        "read-allow-grant",
        "filesystem.read.allow",
        "grant outside any deny",
        {
            "filesystem": {
                "read": {"default": "deny", "allow": ["/nonexistent-twsrt/data"]}
            }
        },
        (),
        _cells(
            srt=Value("exact", native="`allowRead`"),
            claude=Value("exact", native="`allowRead`"),
            codex=Value("exact", native="`read`"),
            copilot=(Value("exact", native="`readonlyPaths`"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="`readonlyPaths`"),
        ),
    ),
    Case(
        "read-allow-relative",
        "filesystem.read.allow",
        "relative grant",
        {"filesystem": {"read": {"default": "deny", "allow": ["data"]}}},
        (),
        _cells(
            srt=Value("exact", native="`allowRead`"),
            claude=Value(
                "lossy-safe",
                ("path-relative-dropped",),
                native="dropped",
                note="Claude anchors it at the settings root",
            ),
            codex=Value("exact", native="`read`"),
            copilot=(Value("exact", native="`readonlyPaths`"), FLAGS_ONLY),
            copilot_jetbrains=Value(
                "lossy-safe", ("path-allow-skipped",), native="skipped"
            ),
        ),
    ),
    Case(
        "read-allow-carve-out",
        "filesystem.read.allow",
        "grant inside a deny",
        {
            "filesystem": {
                "read": {
                    "deny": ["/nonexistent-twsrt/secret"],
                    "allow": ["/nonexistent-twsrt/secret/public"],
                }
            }
        },
        (),
        _cells(
            srt=Value("exact", native="`allowRead`"),
            claude=Value("exact", native="`allowRead`"),
            codex=Value("exact", native="more specific wins"),
            copilot=(
                Value(
                    "lossy-safe",
                    ("read-carve-out-dropped",),
                    native="dropped; the deny wins",
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe",
                ("read-carve-out-dropped",),
                native="dropped; the deny wins",
            ),
        ),
    ),
    Case(
        "read-allow-glob",
        "filesystem.read.allow",
        "glob other than a bounded prefix",
        {
            "filesystem": {
                "read": {"default": "deny", "allow": ["/nonexistent-twsrt/**/pub"]}
            }
        },
        (),
        _cells(
            srt=Value("exact", native="`allowRead`"),
            claude=Value("exact", native="`allowRead`"),
            codex=Value("exact", native="`read`"),
            copilot=(
                Value("lossy-safe", ("path-glob-dropped",), native="dropped"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe", ("path-glob-dropped",), native="dropped"
            ),
        ),
    ),
    # --- filesystem.write.allow ---
    Case(
        "write-allow-absolute",
        "filesystem.write.allow",
        "absolute path",
        _path("write", "allow", ["/nonexistent-twsrt/work"]),
        (),
        _cells(
            srt=Value("exact", native="`allowWrite`"),
            claude=Value("exact", native="`Edit` allow (ADR 0002)"),
            codex=Value("exact", native="workspace root"),
            copilot=(Value("exact", native="`readwritePaths`"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="`readwritePaths`"),
        ),
    ),
    Case(
        "write-allow-relative",
        "filesystem.write.allow",
        "relative path",
        _path("write", "allow", ["build"]),
        (),
        _cells(
            srt=Value("exact", native="`allowWrite`"),
            claude=Value("exact", native="`Edit` allow, anchored at the launch cwd"),
            codex=Value("exact", native="`write`"),
            copilot=(Value("exact", native="`readwritePaths`"), FLAGS_ONLY),
            copilot_jetbrains=Value(
                "lossy-safe", ("path-allow-skipped",), native="skipped"
            ),
        ),
    ),
    Case(
        "write-allow-home",
        "filesystem.write.allow",
        "`~`",
        _path("write", "allow", ["~/"]),
        (),
        _cells(
            srt=Value("exact", native="`allowWrite`"),
            claude=Value("exact", native="`Edit` allow"),
            codex=Value("lossy-safe", ("path-allow-skipped",), native="skipped"),
            copilot=(Value("exact", native="`readwritePaths`"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="`readwritePaths`"),
        ),
    ),
    Case(
        "write-allow-root",
        "filesystem.write.allow",
        "`/`",
        _path("write", "allow", ["/"]),
        (),
        _cells(
            srt=Value("exact", native="`allowWrite`"),
            claude=Value("exact", native="`Edit` allow"),
            codex=Value("lossy-safe", ("path-allow-skipped",), native="skipped"),
            copilot=(Value("exact", native="`readwritePaths`"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="`readwritePaths`"),
        ),
    ),
    Case(
        "write-allow-glob",
        "filesystem.write.allow",
        "glob",
        _path("write", "allow", ["/nonexistent-twsrt/**/out"]),
        (),
        _cells(
            srt=(
                Value("exact", native="`allowWrite`", setup="macos"),
                LINUX_WRITE_GLOB,
            ),
            claude=(
                Value("exact", native="`Edit` allow", setup="macos"),
                LINUX_WRITE_GLOB,
            ),
            codex=Value("lossy-safe", ("path-allow-skipped",), native="skipped"),
            copilot=(
                Value("lossy-safe", ("path-glob-dropped",), native="dropped"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe", ("path-glob-dropped",), native="dropped"
            ),
        ),
    ),
    Case(
        "write-allow-equal-deny",
        "filesystem.write.allow",
        "covered by a write deny (`P` and `P/**`)",
        {
            "filesystem": {
                "write": {
                    "allow": ["/nonexistent-twsrt/work"],
                    "deny": ["/nonexistent-twsrt/work/**"],
                }
            }
        },
        (),
        _cells(
            srt=E,
            claude=E,
            codex=Value(
                "lossy-safe",
                ("write-deny-glob-widened",),
                native="grant kept; the deny glob becomes `deny`",
            ),
            copilot=(
                Value("lossy-safe", ("path-deny-overrides-grant",), native="skipped"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe", ("path-deny-overrides-grant",), native="skipped"
            ),
        ),
    ),
    Case(
        "write-allow-under-literal-deny",
        "filesystem.write.allow",
        "covered by a literal write deny (`P/**` and `P`)",
        {
            "filesystem": {
                "write": {
                    "allow": ["/nonexistent-twsrt/work/**"],
                    "deny": ["/nonexistent-twsrt/work"],
                }
            }
        },
        (),
        _cells(
            srt=E,
            claude=E,
            codex=Value(
                "lossy-safe",
                ("path-deny-overrides-grant",),
                native="workspace root skipped; the deny wins",
            ),
            copilot=(
                Value("lossy-safe", ("path-deny-overrides-grant",), native="skipped"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe", ("path-deny-overrides-grant",), native="skipped"
            ),
        ),
    ),
    # --- filesystem.write.deny ---
    Case(
        "write-deny-literal",
        "filesystem.write.deny",
        "literal path",
        _path("write", "deny", ["/nonexistent-twsrt/readonly"]),
        (),
        _cells(
            srt=Value("exact", native="`denyWrite`"),
            claude=Value("exact", native="`Edit` deny"),
            codex=Value("exact", native="`read`"),
            copilot=(Value("exact", native="`readonlyPaths`"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="`readonlyPaths`"),
        ),
    ),
    Case(
        "write-deny-relative",
        "filesystem.write.deny",
        "relative path",
        _path("write", "deny", ["readonly"]),
        (),
        _cells(
            srt=Value("exact", native="`denyWrite`"),
            claude=Value("exact", native="`Edit` deny"),
            codex=Value("exact", native="`read`"),
            copilot=(Value("exact", native="`readonlyPaths`"), FLAGS_ONLY),
            copilot_jetbrains=Value(
                "lossy-unsafe", ("path-relative-dropped",), native="dropped"
            ),
        ),
    ),
    Case(
        "write-deny-glob-bounded",
        "filesystem.write.deny",
        "glob without `**` below a literal directory",
        _path("write", "deny", ["/nonexistent-twsrt/*.lock"]),
        (),
        _cells(
            srt=(Value("exact", setup="macos"), LINUX_WRITE_GLOB),
            claude=(Value("exact", native="rule", setup="macos"), LINUX_WRITE_GLOB),
            codex=Value(
                "lossy-safe", ("write-deny-glob-widened",), native="becomes `deny`"
            ),
            copilot=(
                Value("approx", ("path-glob-snapshot",), native="snapshot"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "approx", ("path-glob-snapshot",), native="snapshot"
            ),
        ),
    ),
    Case(
        "write-deny-glob-recursive",
        "filesystem.write.deny",
        "glob with `**` below a literal directory",
        _path("write", "deny", ["/nonexistent-twsrt/**/*.lock"]),
        (),
        _cells(
            srt=(Value("exact", setup="macos"), LINUX_WRITE_GLOB),
            claude=(Value("exact", native="rule", setup="macos"), LINUX_WRITE_GLOB),
            codex=Value(
                "lossy-safe", ("write-deny-glob-widened",), native="becomes `deny`"
            ),
            copilot=(
                Value(
                    "lossy-unsafe",
                    ("path-glob-dropped",),
                    native="dropped",
                    note="Copilot ignores globs outside its denied list",
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe", ("path-glob-dropped",), native="dropped"
            ),
        ),
    ),
    Case(
        "write-deny-glob-rootless",
        "filesystem.write.deny",
        "glob with no literal below `/` or `~`",
        _path("write", "deny", ["~/**/x.lock"]),
        (),
        _cells(
            srt=(Value("exact", setup="macos"), LINUX_WRITE_GLOB),
            claude=(Value("exact", native="rule", setup="macos"), LINUX_WRITE_GLOB),
            codex=Value(
                "lossy-safe", ("write-deny-glob-widened",), native="becomes `deny`"
            ),
            copilot=(
                Value("lossy-unsafe", ("path-glob-dropped",), native="dropped"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe", ("path-glob-dropped",), native="dropped"
            ),
        ),
    ),
    Case(
        "write-deny-glob-relative",
        "filesystem.write.deny",
        "relative glob",
        _path("write", "deny", ["**/x.lock"]),
        (),
        _cells(
            srt=(Value("exact", setup="macos"), LINUX_WRITE_GLOB),
            claude=(Value("exact", native="rule", setup="macos"), LINUX_WRITE_GLOB),
            codex=Value(
                "lossy-safe", ("write-deny-glob-widened",), native="becomes `deny`"
            ),
            copilot=(
                Value(
                    "lossy-unsafe",
                    ("path-glob-dropped",),
                    native="dropped",
                    note="Copilot ignores globs outside its denied list",
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe", ("path-glob-dropped",), native="dropped"
            ),
        ),
    ),
    # --- network ---
    Case(
        "network-off",
        "network.mode",
        "`off`",
        {"network": {"mode": "off"}},
        (),
        _cells(
            srt=Value("exact", native="empty `allowedDomains`"),
            claude=Value("exact", native="`strictAllowlist`, empty list"),
            codex=Value("exact", native="proxy on, empty `domains`"),
            copilot=(Value("exact", native="`allowOutbound: false`"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="`allowOutbound: false`"),
        ),
    ),
    Case(
        "network-allowlist",
        "network.mode",
        "`allowlist`",
        {"network": {"mode": "allowlist", "allow": ["example.com"]}},
        (),
        _cells(
            srt=E,
            claude=E,
            codex=Value("exact", native="proxy on"),
            copilot=(Value("exact", native="non-empty `allowedHosts`"), FLAGS_ONLY),
            copilot_jetbrains=Value("exact", native="non-empty `allowedHosts`"),
        ),
    ),
    Case(
        "network-allow-wildcard",
        "network.allow",
        "exact host or `*.x`",
        {"network": {"allow": ["*.example.com"]}},
        (),
        _cells(srt=E, claude=E, codex=E, copilot=(E, FLAGS_ONLY), copilot_jetbrains=E),
    ),
    Case(
        "network-allow-apex",
        "network.allow",
        "`**.x`",
        {"network": {"allow": ["**.example.com"]}},
        (),
        _cells(
            srt=Value("approx", ("host-apex-split",), native="`x` + `*.x`"),
            claude=Value("approx", ("host-apex-split",), native="`x` + `*.x`"),
            codex=E,
            copilot=(
                Value("approx", ("host-apex-split",), native="`x` + `*.x`"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "approx", ("host-apex-split",), native="`x` + `*.x`"
            ),
        ),
    ),
    Case(
        "network-allow-port",
        "network.allow",
        "host with `:port`",
        {"network": {"allow": ["example.com:8443"]}},
        (),
        _cells(
            srt=E,
            claude=E,
            codex=Value("lossy-unsafe", ("host-port-widened",), native="port stripped"),
            copilot=(
                Value("lossy-unsafe", ("host-port-widened",), native="port stripped"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe", ("host-port-widened",), native="port stripped"
            ),
        ),
    ),
    Case(
        "network-allow-cidr",
        "network.allow",
        "CIDR range",
        {"network": {"allow": ["10.0.0.0/8"]}},
        (),
        _cells(
            srt=Value("lossy-safe", ("cidr-allow-dropped",), native="dropped"),
            claude=Value("lossy-safe", ("cidr-allow-dropped",), native="dropped"),
            codex=Value("lossy-safe", ("cidr-allow-dropped",), native="dropped"),
            copilot=(E, FLAGS_ONLY),
            copilot_jetbrains=E,
        ),
    ),
    Case(
        "network-deny-host",
        "network.deny",
        "exact host",
        {"network": {"allow": ["example.com"], "deny": ["evil.example.com"]}},
        (),
        _cells(
            srt=E,
            claude=E,
            codex=E,
            copilot=(
                Value(
                    "lossy-safe",
                    ("host-deny-subdomains",),
                    native="also blocks subdomains",
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe", ("host-deny-subdomains",), native="also blocks subdomains"
            ),
        ),
    ),
    Case(
        "network-deny-port",
        "network.deny",
        "host with `:port`",
        {"network": {"allow": ["example.com"], "deny": ["evil.example.com:22"]}},
        (),
        _cells(
            srt=E,
            claude=E,
            codex=Value("lossy-safe", ("host-port-all-ports",), native="all ports"),
            copilot=(
                Value(
                    "lossy-safe",
                    ("host-port-all-ports", "host-deny-subdomains"),
                    native="all ports, also subdomains",
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe",
                ("host-port-all-ports", "host-deny-subdomains"),
                native="all ports, also subdomains",
            ),
        ),
    ),
    Case(
        "network-deny-cidr",
        "network.deny",
        "CIDR range",
        {"network": {"allow": ["example.com"], "deny": ["10.0.0.0/8"]}},
        (),
        _cells(
            srt=Value("lossy-unsafe", ("cidr-deny-dropped",), native="dropped"),
            claude=Value("lossy-unsafe", ("cidr-deny-dropped",), native="dropped"),
            codex=Value("lossy-unsafe", ("cidr-deny-dropped",), native="dropped"),
            copilot=(E, FLAGS_ONLY),
            copilot_jetbrains=E,
        ),
    ),
    Case(
        "network-local-binding",
        "network.localBinding",
        "`true`",
        {"network": {"localBinding": True}},
        (),
        _cells(
            srt=Value("exact", native="`allowLocalBinding`"),
            claude=Value("approx", ("local-binding-macos-only",), native="macOS only"),
            codex=Value("lossy-safe", ("local-binding-skipped",), native="skipped"),
            copilot=(
                Value(
                    "lossy-unsafe",
                    ("local-binding-widened",),
                    native="`allowLocalNetwork`",
                    note="also permits connecting",
                ),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe",
                ("local-binding-widened",),
                native="`allowLocalNetwork`",
                note="also permits connecting",
            ),
        ),
    ),
    Case(
        "network-unix-socket-file",
        "network.unixSockets",
        "absolute socket path",
        {"network": {"unixSockets": ["/nonexistent-twsrt/agent.sock"]}},
        (),
        _cells(
            srt=E,
            claude=Value(
                "approx",
                ("unix-socket-platform",),
                native="macOS paths; Linux all or none",
            ),
            codex=Value("exact", native="absolute files"),
            copilot=(
                Value("lossy-safe", ("unix-socket-skipped",), native="skipped"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe", ("unix-socket-skipped",), native="skipped"
            ),
        ),
    ),
    Case(
        "network-unix-socket-relative",
        "network.unixSockets",
        "relative socket path",
        {"network": {"unixSockets": ["agent.sock"]}},
        (),
        _cells(
            srt=E,
            claude=Value("approx", ("unix-socket-platform",)),
            codex=Value("lossy-safe", ("unix-socket-skipped",), native="skipped"),
            copilot=(
                Value("lossy-safe", ("unix-socket-skipped",), native="skipped"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe", ("unix-socket-skipped",), native="skipped"
            ),
        ),
    ),
    Case(
        "network-unix-socket-dir",
        "network.unixSockets",
        "socket directory",
        # /tmp exists on macOS and Linux: Codex checks the disk.
        {"network": {"unixSockets": ["/tmp"]}},
        (),
        _cells(
            srt=E,
            claude=Value("approx", ("unix-socket-platform",)),
            codex=Value(
                "lossy-safe",
                ("unix-socket-skipped",),
                native="skipped",
                note="Codex takes exact socket files only",
            ),
            copilot=(
                Value("lossy-safe", ("unix-socket-skipped",), native="skipped"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe", ("unix-socket-skipped",), native="skipped"
            ),
        ),
    ),
    Case(
        "network-all-unix-sockets",
        "network.allUnixSockets",
        "`true`",
        {"network": {"allUnixSockets": True}},
        (),
        _cells(
            srt=E,
            claude=Value("approx", ("unix-socket-platform",)),
            codex=Value("exact", native="`dangerously_allow_all_unix_sockets`"),
            copilot=(
                Value("lossy-safe", ("unix-socket-skipped",), native="skipped"),
                FLAGS_ONLY,
            ),
            copilot_jetbrains=Value(
                "lossy-safe", ("unix-socket-skipped",), native="skipped"
            ),
        ),
    ),
    # --- commands ---
    Case(
        "commands-deny",
        "commands.deny",
        "command prefix",
        {"commands": {"deny": ["rm"]}},
        (),
        _cells(
            srt=Value(
                "unsupported",
                ("command-rules-unsupported",),
                note="no command layer; the wrapped agent's target carries the rules",
            ),
            claude=Value("exact", native="`Bash()` deny"),
            codex=(
                Value("exact", native="`forbidden`"),
                Value(
                    "lossy-unsafe", ("command-rules-missing",), setup="codex-no-rules"
                ),
            ),
            copilot=(
                Value("exact", native="`--deny-tool`"),
                Value(
                    "lossy-unsafe", ("command-rules-missing",), setup="copilot-no-flags"
                ),
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe", ("command-rules-missing",), note="no command rules"
            ),
        ),
    ),
    Case(
        "commands-ask",
        "commands.ask",
        "command prefix",
        {"commands": {"ask": ["git push"]}},
        (),
        _cells(
            srt=Value(
                "unsupported", ("command-rules-unsupported",), note="no command layer"
            ),
            claude=Value("exact", native="`Bash()` ask"),
            codex=Value(
                "approx", ("command-ask-default",), note="Codex prompts by default"
            ),
            copilot=(
                Value("lossy-safe", ("command-ask-as-deny",), native="`--deny-tool`"),
                Value(
                    "lossy-unsafe", ("command-rules-missing",), setup="copilot-no-flags"
                ),
            ),
            copilot_jetbrains=Value(
                "lossy-unsafe", ("command-rules-missing",), note="no command rules"
            ),
        ),
    ),
    Case(
        "commands-allow",
        "commands.allow",
        "command prefix",
        {"commands": {"allow": ["ls"]}},
        (),
        _cells(
            srt=Value("exact", native="nothing to emit"),
            claude=Value(
                "lossy-safe", ("command-allow-skipped",), native="not emitted"
            ),
            codex=Value(
                "lossy-safe",
                ("command-allow-skipped",),
                native="not emitted",
                note="would run unsandboxed",
            ),
            copilot=Value(
                "lossy-safe", ("command-allow-skipped",), native="not emitted"
            ),
            copilot_jetbrains=Value(
                "lossy-safe", ("command-allow-skipped",), native="not emitted"
            ),
        ),
    ),
    # --- credentials ---
    Case(
        "credentials-deny",
        "credentials.envVars",
        "`deny`",
        {"credentials": {"envVars": {"API_TOKEN": {"mode": "deny"}}}},
        (),
        _cells(
            srt=Value("exact", native="`credentials.envVars` deny"),
            claude=Value("exact", native="`sandbox.credentials.envVars`"),
            codex=Value(
                "exact", native='`shell_environment_policy.filters` `"exclude"`'
            ),
            copilot=(
                Value("exact", native="`--secret-env-vars`"),
                Value(
                    "lossy-unsafe", ("credential-visible",), setup="copilot-no-flags"
                ),
            ),
            copilot_jetbrains=Value("lossy-unsafe", ("credential-visible",)),
        ),
    ),
    Case(
        "credentials-mask",
        "credentials.envVars",
        "`mask`",
        {
            "network": {"allow": ["api.example.com"]},
            "credentials": {
                "envVars": {
                    "API_TOKEN": {"mode": "mask", "injectHosts": ["api.example.com"]}
                }
            },
        },
        (),
        _cells(
            srt=(
                Value("lossy-safe", ("credential-mask-as-deny",), native="`deny`"),
                Value(
                    "approx",
                    ("credential-injection-unproven", "credential-direct-dial"),
                    note="experimental; `mask` requires `tls-terminate`, config refuses "
                    "it otherwise",
                    setup="mask",
                ),
            ),
            claude=(
                Value("lossy-safe", ("credential-mask-as-deny",), native="`deny`"),
                Value("approx", ("credential-tls-scope-dropped",), setup="mask"),
                Value("approx", ("credential-terminates-all",), setup="mask-no-tls"),
            ),
            codex=Value("lossy-safe", ("credential-mask-as-deny",), native="`deny`"),
            copilot=(
                Value("lossy-safe", ("credential-mask-as-deny",), native="`deny`"),
                Value(
                    "approx",
                    ("credential-injection-unproven",),
                    note="experimental",
                    setup="mask",
                ),
            ),
            copilot_jetbrains=Value("lossy-unsafe", ("credential-visible",)),
        ),
    ),
    Case(
        "credentials-mask-wildcard",
        "credentials.envVars",
        "`mask` with an allowed wildcard covering the inject host",
        {
            "network": {"allow": ["*.example.com"]},
            "credentials": {
                "envVars": {
                    "API_TOKEN": {"mode": "mask", "injectHosts": ["api.example.com"]}
                }
            },
        },
        (),
        _cells(
            srt=(
                Value("lossy-safe", ("credential-mask-as-deny",), native="`deny`"),
                Value(
                    "approx",
                    (
                        "credential-injection-unproven",
                        "credential-direct-dial",
                        "credential-overlapping-wildcard",
                    ),
                    setup="mask",
                ),
            ),
            claude=(
                Value("lossy-safe", ("credential-mask-as-deny",), native="`deny`"),
                Value(
                    "approx",
                    ("credential-tls-scope-dropped",),
                    setup="mask",
                ),
            ),
            codex=Value("lossy-safe", ("credential-mask-as-deny",), native="`deny`"),
            copilot=(
                Value("lossy-safe", ("credential-mask-as-deny",), native="`deny`"),
                Value("approx", ("credential-injection-unproven",), setup="mask"),
            ),
            copilot_jetbrains=Value("lossy-unsafe", ("credential-visible",)),
        ),
    ),
)
