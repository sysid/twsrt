"""Render srt settings from the policy model (the srt column of the translation table).

srt is a sandbox, not an agent: command rules belong to the target of the
agent it wraps, so they are reported `unsupported` here, never refused
(FR-016). Credentials take the list form srt 0.0.83 reads (FR-086).
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterable
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from twsrt.lib.capabilities import is_experimental, resolve_features
from twsrt.lib.extensions import SRT_TERMINATION_KEYS, entries
from twsrt.lib.fidelity import (
    SRT_KEYCHAIN_READABLE_WARNING,
    SRT_NESTED_GIT_HOOKS_WARNING,
    Finding,
    Fidelity,
)
from twsrt.lib.jsonc import read_json_object
from twsrt.lib.models import AppConfig, DiffResult
from twsrt.lib.policy import HostRule, Policy, without_port

TARGET = "srt"
# read.default deny: srt has no deny-all-reads switch, so the home directory is
# denied and the launch directory reopened (A3: allowRead reopens inside a
# denied root).
# ponytail: denies only ~; system paths and mounted volumes stay readable,
# hence approx. Upgrade path: deny volume roots per platform once probed (S19).
_READ_DENY_ROOTS = ("~",)


@dataclass(frozen=True)
class Translation:
    document: dict[str, Any]
    findings: tuple[Finding, ...]


def translate(policy: Policy, features: frozenset[str]) -> Translation:
    """The srt settings document for *policy* with the active credential *features*."""
    findings: list[Finding] = []
    # macOS only: the Seatbelt profile's keychain-service lookup; on Linux srt
    # runs under bubblewrap, which has no such rule.
    if sys.platform == "darwin":
        findings.append(
            _finding(
                "posture-keychain-readable",
                Fidelity.UNSUPPORTED,
                "posture",
                SRT_KEYCHAIN_READABLE_WARNING,
            )
        )
    document: dict[str, Any] = {
        "enabled": True,
        "filesystem": _filesystem(policy, findings),
        "network": _network(policy, findings),
    }
    for action in ("deny", "ask"):
        if getattr(policy.commands, action):
            findings.append(
                _finding(
                    "command-rules-unsupported",
                    Fidelity.UNSUPPORTED,
                    f"commands.{action}",
                    "srt has no command layer; the wrapped agent's target carries "
                    "command rules",
                )
            )
    # srt writes only what is granted (the launch directory through `.`).
    if policy.filesystem.write_allow:
        findings.append(
            _finding(
                "posture-nested-git-hooks",
                Fidelity.UNSUPPORTED,
                "posture",
                SRT_NESTED_GIT_HOOKS_WARNING,
            )
        )
    _credentials(policy, features, document, findings)
    _apply_extensions(policy, document, findings)
    return Translation(document, tuple(findings))


class SrtGenerator:
    """srt as a target like the agents (FR-077): written only when selected."""

    @property
    def name(self) -> str:
        return TARGET

    def generate(self, policy: Policy, config: AppConfig) -> str:
        return json.dumps(self.render(policy, config).document, indent=2)

    def render(self, policy: Policy, config: AppConfig) -> Translation:
        return translate(policy, features(config))

    def findings(self, policy: Policy, config: AppConfig) -> list[Finding]:
        return list(self.render(policy, config).findings)

    def compatibility_warnings(self, policy: Policy, config: AppConfig) -> list[str]:
        return []

    def render_write_files(self, policy: Policy, config: AppConfig) -> dict[Path, str]:
        """srt reads the whole file: twsrt owns all of it."""
        return {config.require_target(TARGET): self.generate(policy, config) + "\n"}

    def diff(self, policy: Policy, target: Path, config: AppConfig) -> DiffResult:
        generated = _leaves(self.render(policy, config).document)
        existing = _leaves(read_json_object(target)) if target.exists() else {}
        missing = sorted(k for k, v in generated.items() if existing.get(k) != v)
        extra = sorted(
            k for k, v in existing.items() if k not in generated or generated[k] != v
        )
        return DiffResult(TARGET, missing, extra, not missing and not extra)


def features(config: AppConfig) -> frozenset[str]:
    """srt's active credential features: configured, else the matrix default."""
    if TARGET in config.credential_features:
        return config.credential_features[TARGET]
    return resolve_features(TARGET, None)


def _leaves(document: dict[str, Any], prefix: str = "") -> dict[str, str]:
    """{dotted key: JSON value} of every non-object value, for diff entries."""
    leaves: dict[str, str] = {}
    for key, value in document.items():
        path = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict) and value:
            leaves.update(_leaves(value, path))
        else:
            leaves[path] = json.dumps(value, sort_keys=True)
    return leaves


def rendered_hosts(rules: Iterable[HostRule]) -> list[str]:
    """Host patterns as srt and Claude spell them: `**.x` becomes `x` and `*.x`."""
    hosts: set[str] = set()
    for rule in rules:
        if rule.form == "cidr":
            continue
        if rule.form == "apex_and_subdomains":
            port = f":{rule.port}" if rule.port is not None else ""
            hosts.update({f"{rule.host}{port}", f"*.{rule.host}{port}"})
        else:
            hosts.add(rule.text)
    return sorted(hosts)


@dataclass(frozen=True)
class Termination:
    """TLS termination scoped to inject hosts (FR-112) and its warnings."""

    exclude_domains: list[str]
    # (allowed wildcard, inject host) pairs that stay terminated (FR-113).
    overlapping_wildcards: list[tuple[str, str]]


def derive_termination(
    allowed: Iterable[HostRule], inject_hosts: set[str]
) -> Termination:
    """Exclude every allowed host that overlaps no inject host from termination."""
    exclude: set[str] = set()
    wildcards: list[tuple[str, str]] = []
    for host in rendered_hosts(allowed):
        name = without_port(host)
        overlapping = sorted(i for i in inject_hosts if _overlaps(name, i))
        if not overlapping:
            exclude.add(name)
        elif name.startswith("*."):
            wildcards.extend((name, i) for i in overlapping if i != name)
    return Termination(sorted(exclude), wildcards)


def _filesystem(policy: Policy, findings: list[Finding]) -> dict[str, Any]:
    fs = policy.filesystem
    deny_read = [rule.text for rule in fs.read_deny]
    allow_read = [rule.text for rule in fs.read_allow]
    if fs.read_default == "deny":
        deny_read = sorted({*deny_read, *_READ_DENY_ROOTS})
        allow_read = sorted({*allow_read, "."})
        findings.append(
            _finding(
                "read-default-roots",
                Fidelity.APPROX,
                "filesystem.read.default",
                "srt cannot deny all reads: ~ is denied and the launch directory and "
                "read.allow are reopened; paths outside ~ stay readable",
            )
        )
    section: dict[str, Any] = {
        "denyRead": deny_read,
        "denyWrite": [rule.text for rule in fs.write_deny],
        "allowWrite": [rule.text for rule in fs.write_allow],
    }
    if allow_read:
        section["allowRead"] = allow_read
    return section


def _network(policy: Policy, findings: list[Finding]) -> dict[str, Any]:
    network = policy.network
    for rule in network.allow:
        if rule.form == "cidr":
            findings.append(
                _finding(
                    "cidr-allow-dropped",
                    Fidelity.LOSSY_SAFE,
                    rule.text,
                    "srt allows domains, not address ranges; the range is not allowed",
                )
            )
    for rule in network.deny:
        if rule.form == "cidr":
            findings.append(
                _finding(
                    "cidr-deny-dropped",
                    Fidelity.LOSSY_UNSAFE,
                    rule.text,
                    "srt denies domains, not address ranges; the range is not denied",
                )
            )
    for rule in (*network.allow, *network.deny):
        if rule.form == "apex_and_subdomains":
            findings.append(
                _finding(
                    "host-apex-split",
                    Fidelity.APPROX,
                    rule.text,
                    f"emitted as {rule.host} and *.{rule.host}",
                )
            )
    # mode off is the empty allowlist: compile guarantees no allow entry (FR-092).
    section: dict[str, Any] = {
        "allowedDomains": rendered_hosts(network.allow)
        if network.mode == "allowlist"
        else [],
        "deniedDomains": rendered_hosts(network.deny),
    }
    if network.local_binding:
        section["allowLocalBinding"] = True
    if network.unix_sockets:
        section["allowUnixSockets"] = list(network.unix_sockets)
    if network.all_unix_sockets:
        section["allowAllUnixSockets"] = True
    return section


def _credentials(
    policy: Policy,
    features: frozenset[str],
    document: dict[str, Any],
    findings: list[Finding],
) -> None:
    rendered: list[dict[str, Any]] = []
    masked: set[str] = set()
    for credential in policy.credentials:
        if credential.mode == "mask" and "mask" in features:
            rendered.append(
                {
                    "name": credential.name,
                    "mode": "mask",
                    "injectHosts": list(credential.inject_hosts),
                }
            )
            masked.update(credential.inject_hosts)
        elif "deny" in features:
            rendered.append({"name": credential.name, "mode": "deny"})
            if credential.mode == "mask":
                findings.append(
                    _finding(
                        "credential-mask-as-deny",
                        Fidelity.LOSSY_SAFE,
                        credential.name,
                        "mask is not active for srt; the variable is removed instead",
                    )
                )
        else:
            findings.append(
                _finding(
                    "credential-visible",
                    Fidelity.LOSSY_UNSAFE,
                    credential.name,
                    "no active credential feature removes or masks it for srt",
                )
            )
    if rendered:
        document["credentials"] = {"envVars": rendered}
    if masked:
        _masking_findings(policy, features, document, masked, findings)


def _masking_findings(
    policy: Policy,
    features: frozenset[str],
    document: dict[str, Any],
    inject_hosts: set[str],
    findings: list[Finding],
) -> None:
    if is_experimental(TARGET, "mask"):
        findings.append(
            _finding(
                "credential-injection-unproven",
                Fidelity.APPROX,
                "mask",
                "srt mask is experimental: substitution at inject hosts is unproven "
                "(SC-005)",
            )
        )
    if "tls-terminate" not in features:
        # The loader refuses this (FR-107); srt would refuse the settings.
        raise ValueError(
            "srt mask requires tls-terminate: srt refuses masked variables without "
            "network.tlsTerminate"
        )
    termination = derive_termination(policy.network.allow, inject_hosts)
    document["network"]["tlsTerminate"] = {
        "excludeDomains": termination.exclude_domains
    }
    for wildcard, inject in termination.overlapping_wildcards:
        findings.append(
            _finding(
                "credential-overlapping-wildcard",
                Fidelity.APPROX,
                wildcard,
                f"{wildcard} overlaps inject host {inject}, so every host under "
                f"{wildcard} stays terminated",
            )
        )
    # FR-115: every allowed host that is not excluded is terminated.
    allowed = {without_port(host) for host in rendered_hosts(policy.network.allow)}
    terminated = sorted(allowed - set(termination.exclude_domains))
    findings.append(
        _finding(
            "credential-direct-dial",
            Fidelity.APPROX,
            "tlsTerminate",
            f"srt terminates TLS for {', '.join(terminated)} and dials them directly, "
            "bypassing HTTPS_PROXY",
        )
    )


def _apply_extensions(
    policy: Policy, document: dict[str, Any], findings: list[Finding]
) -> None:
    for path, value in entries("srt", policy.extensions.get("srt", {})).items():
        if path in SRT_TERMINATION_KEYS:
            termination = document["network"].get("tlsTerminate")
            if termination is None:
                # A tlsTerminate object alone would terminate every host (FR-038).
                findings.append(
                    _finding(
                        "extension-skipped",
                        Fidelity.LOSSY_SAFE,
                        path,
                        "termination CA settings apply only while twsrt renders TLS "
                        "termination (masked variables with tls-terminate); not emitted",
                    )
                )
            else:
                termination[path.rsplit(".", 1)[1]] = deepcopy(value)
            continue
        *parents, key = path.split(".")
        node = document
        for parent in parents:
            node = node.setdefault(parent, {})
        if path == "filesystem.allowRead":
            # The one additive extension key (S06): srt-only read grants.
            node[key] = sorted({*node.get(key, []), *value})
        else:
            node[key] = deepcopy(value)


def _overlaps(a: str, b: str) -> bool:
    """Whether hostname patterns `x` or `*.x` match a common hostname (FR-112)."""
    a_wild, b_wild = a.startswith("*."), b.startswith("*.")
    a_name, b_name = a.removeprefix("*."), b.removeprefix("*.")
    if a_wild and b_wild:
        return (
            a_name == b_name
            or a_name.endswith(f".{b_name}")
            or b_name.endswith(f".{a_name}")
        )
    if a_wild:
        return b_name.endswith(f".{a_name}")
    if b_wild:
        return a_name.endswith(f".{b_name}")
    return a_name == b_name


def _finding(code: str, fidelity: Fidelity, rule: str, message: str) -> Finding:
    return Finding(TARGET, code, fidelity, rule, message)
