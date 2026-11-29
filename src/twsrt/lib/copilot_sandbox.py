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
from twsrt.lib.fidelity import Fidelity, Finding
from twsrt.lib.models import AppConfig
from twsrt.lib.policy import HostRule, PathRule, Policy
from twsrt.lib.srt import rendered_hosts


SOFTWARE_ONLY_WARNING = (
    "Copilot confines shell, MCP and LSP processes at OS level; its in-process "
    "file tools and web fetch are checked in software only (ADR 0009)"
)


@dataclass(frozen=True)
class SandboxPolicy:
    """Copilot sandbox content; every path list is absolute, deduplicated, sorted."""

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
        _place(rule, denied, findings, deny=True)
    for rule in fs.write_deny:
        if rule not in fs.read_deny:  # read denies arrive as write denies too
            _place(rule, readonly, findings, deny=True)
    for rule in fs.write_allow:
        if _classify_path(_strip_subtree_suffix(rule.text)) in (
            (".", True),
            (".git", True),
        ):
            # Copilot grants the cwd (switch) and a repository's .git itself.
            add_cwd = add_cwd or _classify_path(rule.text)[0] == "."
            continue
        _place(rule, readwrite, findings, deny=False)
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
        _place(rule, readonly, findings, deny=False)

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
        "Copilot's failClosed cannot be set from user scope",
    )

    sandbox = SandboxPolicy(
        readwrite=sorted(readwrite),
        readonly=sorted(readonly),
        denied=sorted(denied),
        add_cwd=add_cwd,
        allowed_hosts=sorted({_strip_port(h) for h in allowed}),
        blocked_hosts=sorted({_strip_port(h) for h in blocked}),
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


def _place(rule: PathRule, bucket: set[str], findings: _Findings, deny: bool) -> None:
    pattern = _strip_subtree_suffix(rule.text)
    _, relative = _classify_path(pattern)
    lossy = Fidelity.LOSSY_UNSAFE if deny else Fidelity.LOSSY_SAFE
    if _has_glob(pattern) and not _is_bounded_glob(pattern):
        findings.add(
            "path-glob-dropped",
            lossy,
            rule.text,
            "Copilot paths have no unbounded wildcards; skipped " + rule.text,
        )
    elif relative:
        findings.add(
            "path-relative-dropped" if deny else "path-allow-skipped",
            lossy,
            rule.text,
            "Copilot paths have no cwd-relative form; skipped " + rule.text,
        )
    elif not _has_glob(pattern):
        bucket.add(_absolute(pattern))
    else:
        # srt's `*` matches dot-entries; glob's does not by default.
        matches = sorted(glob.glob(os.path.expanduser(pattern), include_hidden=True))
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
                f"as {_strip_port(rule.text)}",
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


def _strip_port(domain: str) -> str:
    host, sep, port = domain.rpartition(":")
    return host if sep and port.isdigit() and ":" not in host else domain


def _strip_subtree_suffix(pattern: str) -> str:
    """srt reads `dir/**` as `dir`; Copilot entries cover subtrees anyway."""
    stripped = pattern.removesuffix("/**")
    return stripped or pattern


def _absolute(pattern: str) -> str:
    path = os.path.expanduser(pattern)
    return path.rstrip("/") or "/"


def _is_bounded_glob(pattern: str) -> bool:
    """A wildcard below at least one literal component under `/` or `~`.

    ponytail: expansion is a generate-time snapshot; new matches stay unprotected
    until the next `generate -w` (warned).
    """
    if "**" in pattern:
        return False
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
