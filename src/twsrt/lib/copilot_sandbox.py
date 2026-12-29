"""Compile canonical twsrt rules into Copilot's native sandbox policy (ADR 0009).

One builder serves both Copilot surfaces: the CLI (`~/.copilot/settings.json`) and
JetBrains IDEs (`github-copilot.xml`). Renderers only map field names.
"""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field
from pathlib import Path

from twsrt.lib.codex import _classify_path, _has_glob
from twsrt.lib.fidelity import COPILOT_NESTED_GIT_HOOKS_WARNING, Fidelity, Finding
from twsrt.lib.models import AppConfig
from twsrt.lib.policy import HostRule, PathRule, Policy, without_port
from twsrt.lib.srt import rendered_hosts


# Copilot refuses every command once a denied glob matches more (Copilot CLI
# 1.0.117: "matches more than 100 paths; narrow the glob").
GLOB_MATCH_LIMIT = 100

SOFTWARE_ONLY_WARNING = (
    "Copilot confines shell, MCP and LSP processes at OS level; its in-process "
    "file tools and web fetch are checked in software only (ADR 0009)"
)


@dataclass(frozen=True)
class SandboxPolicy:
    """Copilot sandbox content; every path list is deduplicated and sorted.

    Entries are absolute, except cwd-relative ones and deny globs for the CLI (FR-043/FR-044).
    """

    readwrite: list[str] = field(default_factory=list)
    readonly: list[str] = field(default_factory=list)
    denied: list[str] = field(default_factory=list)
    add_cwd: bool = False
    allowed_hosts: list[str] = field(default_factory=list)
    blocked_hosts: list[str] = field(default_factory=list)
    allow_outbound: bool = False
    allow_local_network: bool = False
    # CLI only: web-fetch URL rules, the former --allow-url/--deny-url values.
    allowed_urls: list[str] = field(default_factory=list)
    denied_urls: list[str] = field(default_factory=list)


def build_policy(
    policy: Policy, config: AppConfig, target: str
) -> tuple[SandboxPolicy, list[Finding]]:
    """Translate the policy into Copilot's sandbox content plus findings for *target*."""
    findings = _Findings(target)
    fs = policy.filesystem
    # Verified for the CLI only (Copilot CLI 1.0.117, macOS); JetBrains keeps
    # FR-005/FR-006.
    cli = target == "copilot"
    denied: set[str] = set()
    readonly: set[str] = set()
    readwrite: set[str] = set()
    add_cwd = False

    if fs.read_default == "allow":
        findings.add(
            "read-default-grants-only",
            Fidelity.LOSSY_SAFE,
            "filesystem.read.default",
            "Copilot reads only its default grants and the listed paths; it has no "
            "read-all switch",
        )
    for rule in fs.read_deny:
        _place(rule, denied, findings, deny=True, cli=cli, denied_list=True)
    for rule in fs.write_deny:
        if rule not in fs.read_deny:  # read denies arrive as write denies too
            _place(rule, readonly, findings, deny=True, cli=cli)
    for rule in fs.write_allow:
        path, relative = _classify(_strip_subtree_suffix(rule.text))
        if relative and path in (".", ".git"):
            # Copilot grants the cwd (switch) and a repository's .git itself.
            add_cwd = add_cwd or path == "."
            continue
        _place(rule, readwrite, findings, deny=False, cli=cli)
    for rule in fs.read_allow:
        if _inside_any(rule.text, fs.read_deny):
            findings.add(
                "read-carve-out-dropped",
                Fidelity.LOSSY_SAFE,
                rule.text,
                f"Copilot lets a denied path win; the read grant {rule.text} inside "
                "it is dropped",
            )
            continue
        if _inside_write_grant(rule.text, add_cwd, readwrite):
            # Copilot lets a read-only entry beat an equal or covering read/write
            # grant (Copilot sandbox docs; verified with Copilot CLI 1.0.117 on
            # macOS); srt never lets a read
            # grant take write away, and the write grant reads already.
            continue
        _place(rule, readonly, findings, deny=False, cli=cli)

    # A read deny implies a write deny (ADR 0001); a read-only entry would
    # re-grant read.
    readonly -= denied
    readonly |= _target_files(config) - denied

    for path in sorted(readwrite & (denied | readonly)):
        findings.add(
            "path-deny-overrides-grant",
            Fidelity.LOSSY_SAFE,
            path,
            f"Copilot read/write path {path} equals a denied or read-only path; "
            "kept the deny and skipped the read/write grant",
        )
    readwrite -= denied | readonly

    network = policy.network
    allowed = _hosts(network.allow, findings, allow=True)
    blocked = _hosts(network.deny, findings, allow=False)
    for raw in network.unix_sockets:
        findings.add(
            "unix-socket-skipped",
            Fidelity.LOSSY_SAFE,
            raw,
            f"Copilot has no Unix socket grant; skipped {raw} (its own Seatbelt "
            "profile decides)",
        )
    if network.all_unix_sockets:
        findings.add(
            "unix-socket-skipped",
            Fidelity.LOSSY_SAFE,
            "network.allUnixSockets",
            "Copilot has no Unix socket grant; its own Seatbelt profile decides",
        )
    if network.local_binding:
        findings.add(
            "local-binding-widened",
            Fidelity.LOSSY_UNSAFE,
            "network.localBinding",
            "localBinding only permits binding; Copilot allowLocalNetwork also "
            "permits connecting to loopback",
        )
    findings.add(
        "posture-software-checks",
        Fidelity.UNSUPPORTED,
        "posture",
        SOFTWARE_ONLY_WARNING,
    )
    findings.add(
        "posture-fail-open",
        Fidelity.UNSUPPORTED,
        "posture",
        "Copilot's failIfUnavailable cannot be set from user scope",
    )
    # What is writable, not what is granted: a lone `.git` grant opens nothing.
    if add_cwd or readwrite:
        findings.add(
            "posture-nested-git-hooks",
            Fidelity.UNSUPPORTED,
            "posture",
            COPILOT_NESTED_GIT_HOOKS_WARNING,
        )

    sandbox = SandboxPolicy(
        readwrite=sorted(readwrite),
        readonly=sorted(readonly),
        denied=sorted(denied),
        add_cwd=add_cwd,
        allowed_hosts=sorted({without_port(h) for h in allowed}),
        blocked_hosts=sorted({without_port(h) for h in blocked}),
        # Copilot reads an empty allowlist as "no restriction"; mode off must
        # switch outbound off (FR-041).
        allow_outbound=network.mode == "allowlist",
        allow_local_network=network.local_binding,
        allowed_urls=sorted(h for h in allowed if not _is_cidr(h)),
        denied_urls=sorted(h for h in blocked if not _is_cidr(h)),
    )
    return sandbox, findings.items


class _Findings:
    """Findings for one target, each (code, rule) once."""

    def __init__(self, target: str) -> None:
        self.target = target
        self.items: list[Finding] = []

    def add(self, code: str, fidelity: Fidelity, rule: str, message: str) -> None:
        if not any(f.code == code and f.rule == rule for f in self.items):
            self.items.append(Finding(self.target, code, fidelity, rule, message))


def _place(
    rule: PathRule,
    bucket: set[str],
    findings: _Findings,
    deny: bool,
    cli: bool,
    denied_list: bool = False,
) -> None:
    """Add *rule* to *bucket* in a form Copilot honours, or report why not.

    The CLI resolves relative entries at the session cwd and expands deniedPaths
    globs at every command launch; it silently ignores globs in the other lists.
    """
    pattern = _strip_subtree_suffix(rule.text)
    normalized, relative = _classify(pattern)
    lossy = Fidelity.LOSSY_UNSAFE if deny else Fidelity.LOSSY_SAFE
    has_glob = _has_glob(pattern)
    if cli and denied_list and has_glob:
        if not (relative or _literal_below_root(pattern)):
            findings.add(
                "path-glob-dropped",
                lossy,
                rule.text,
                "Copilot walks the whole tree for a glob without a literal directory "
                "below / or ~ and then refuses every command; skipped " + rule.text,
            )
        elif not relative and len(matches := _expand(pattern)) > GLOB_MATCH_LIMIT:
            # ponytail: the count is a lower bound. Python's glob is case-sensitive
            # and reads directories Copilot counts as matches when it cannot;
            # such a glob still passes and only gets the runtime warning below.
            bucket.update(matches)
            findings.add(
                "path-glob-snapshot",
                Fidelity.APPROX,
                rule.text,
                f"Copilot refuses every command when a denied glob matches more than "
                f"{GLOB_MATCH_LIMIT} paths: {rule.text} matches {len(matches)}, "
                "expanded to them as a snapshot; regenerate when they change",
            )
        else:
            # A leading wildcard is anchored wherever the session starts (Copilot CLI 1.0.117, macOS).
            home_walk = (
                "; a session started in ~ or / walks the whole tree and refuses "
                "every command"
                if relative and _has_glob(Path(normalized).parts[0])
                else ""
            )
            bucket.add(normalized if relative else _absolute(pattern))
            findings.add(
                "path-glob-per-launch",
                Fidelity.APPROX,
                rule.text,
                f"Copilot expands {rule.text} at each command launch: a match "
                "created during a command stays readable, and more than "
                f"{GLOB_MATCH_LIMIT} matches make Copilot refuse every command"
                + home_walk,
            )
    # JetBrains keeps its pre-verification codes (FR-006): `a/b/*.x` passes
    # _is_bounded_glob and is reported below as relative, which accept entries name.
    elif has_glob and ((relative and cli) or not _is_bounded_glob(pattern)):
        reason = (
            "Copilot ignores globs outside its denied list"
            if cli
            else "Copilot paths have no unbounded wildcards"
        )
        findings.add(
            "path-glob-dropped", lossy, rule.text, f"{reason}; skipped {rule.text}"
        )
    elif relative and cli:
        bucket.add(normalized)
    elif relative:
        findings.add(
            "path-relative-dropped" if deny else "path-allow-skipped",
            lossy,
            rule.text,
            "twsrt emits no cwd-relative path for Copilot in JetBrains (anchor "
            "unverified); skipped " + rule.text,
        )
    elif not has_glob:
        bucket.add(_absolute(pattern))
    else:
        matches = _expand(pattern)
        bucket.update(matches)
        findings.add(
            "path-glob-snapshot",
            Fidelity.APPROX,
            rule.text,
            f"Copilot paths have no wildcards: {rule.text} expanded to "
            f"{len(matches)} existing path(s) as a snapshot; regenerate when they "
            "change",
        )


def _inside_any(path: str, denies: tuple[PathRule, ...]) -> bool:
    expanded = os.path.expanduser(path)
    return any(
        rule.kind == "literal"
        and expanded.startswith(os.path.expanduser(rule.text).rstrip("/") + "/")
        for rule in denies
    )


def _expand(pattern: str) -> list[str]:
    """The paths *pattern* matches now; srt's `*` matches dot-entries, glob's does
    not by default."""
    return sorted(
        glob.glob(os.path.expanduser(pattern), recursive=True, include_hidden=True)
    )


def _classify(pattern: str) -> tuple[str, bool]:
    """_classify_path without a trailing `/` on a relative path: `docs/` is `docs`,
    as _absolute does for absolute paths."""
    normalized, relative = _classify_path(pattern)
    if relative:
        normalized = normalized.rstrip("/") or "."
    return normalized, relative


def _inside_write_grant(path: str, add_cwd: bool, readwrite: set[str]) -> bool:
    pattern = _strip_subtree_suffix(path)
    if _has_glob(pattern):
        return False  # _place reports it
    normalized, relative = _classify(pattern)
    if relative and add_cwd:
        return True  # `..` is rejected, so every relative path is inside the cwd
    if not relative:
        normalized = _absolute(normalized)
    return any(
        normalized == grant or normalized.startswith(grant.rstrip("/") + "/")
        for grant in readwrite
    )


def _hosts(rules: tuple[HostRule, ...], findings: _Findings, allow: bool) -> list[str]:
    """Host patterns with ports kept (URL rules); the host lists strip them."""
    hosts: list[str] = []
    for rule in rules:
        if rule.form == "apex_and_subdomains":
            findings.add(
                "host-apex-split",
                Fidelity.APPROX,
                rule.text,
                f"emitted as {rule.host} and *.{rule.host}",
            )
        if rule.port is not None:
            findings.add(
                "host-port-widened" if allow else "host-port-all-ports",
                Fidelity.LOSSY_UNSAFE if allow else Fidelity.LOSSY_SAFE,
                rule.text,
                f"Copilot host rules take no port; {rule.text} applies to every port "
                f"as {without_port(rule.text)}",
            )
        if not allow and rule.form == "exact":
            findings.add(
                "host-deny-subdomains",
                Fidelity.LOSSY_SAFE,
                rule.text,
                f"Copilot blocks {rule.text} together with its subdomains",
            )
        hosts.extend(rendered_hosts((rule,)) if rule.form != "cidr" else [rule.text])
    return sorted(set(hosts))


def _is_cidr(host: str) -> bool:
    return "/" in host


def _strip_subtree_suffix(pattern: str) -> str:
    """srt reads `dir/**` as `dir`; Copilot entries cover subtrees anyway."""
    stripped = pattern.removesuffix("/**")
    return stripped or pattern


def _absolute(pattern: str) -> str:
    path = os.path.expanduser(pattern)
    return path.rstrip("/") or "/"


def _is_bounded_glob(pattern: str) -> bool:
    """A `**`-free wildcard below at least one literal component under `/` or `~`.

    ponytail: expansion is a generate-time snapshot; new matches stay unprotected
    until the next `generate -w` (warned).
    """
    return "**" not in pattern and _literal_below_root(pattern)


def _literal_below_root(pattern: str) -> bool:
    """At least one literal component below `/` or `~` before the first wildcard.

    ponytail: a shallow prefix such as `/Users/**/x` passes, yet Copilot may still
    meet unreadable directories there and refuse every command; only `/` and `~`
    themselves are known to (verified with Copilot CLI 1.0.117 on macOS).
    """
    parts = Path(pattern).parts
    literal_below_root = 0
    for part in parts[1:]:  # parts[0] is "/" or "~"
        if _has_glob(part):
            return literal_below_root > 0
        literal_below_root += 1
    return False


def _target_files(config: AppConfig) -> set[str]:
    """Copilot's own config files, under the configured and the real spelling."""
    targets = [config.copilot_settings_path, *config.copilot_jetbrains_xml_paths]
    paths: set[str] = set()
    for target in targets:
        if target is None:
            continue
        paths.add(str(target))
        paths.add(str(target.resolve()))
    return paths
