"""Fidelity of a translation: classified findings, acceptance and refusal.

A target that cannot express a rule exactly reports a Finding. An unaccepted
lossy-unsafe finding refuses generation for that target (FR-012); everything
else is reported and translated. Codes form a closed registry so accept
entries and docs stay stable (plan S05).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

from twsrt.lib.capabilities import TARGETS


class Fidelity(Enum):
    EXACT = "exact"
    APPROX = "approx"
    LOSSY_SAFE = "lossy-safe"
    LOSSY_UNSAFE = "lossy-unsafe"
    UNSUPPORTED = "unsupported"


# Closed registry: code -> what it means. doc/REFERENCE.md lists every code.
CODES: dict[str, str] = {
    # filesystem
    "read-default-grants-only": "read.default allow: the target reads only its default grants",
    "read-default-roots": "read.default deny emulated by denying home/volume roots",
    "read-default-workdir": "read.default deny emulated by blocking reads outside working directories",
    "path-glob-snapshot": "a bounded glob was expanded to the paths existing now",
    "path-glob-dropped": "a glob the target cannot express was dropped",
    "path-relative-dropped": "a cwd-relative path the target cannot anchor was dropped",
    "read-carve-out-dropped": "a read grant inside a read deny was dropped (deny wins)",
    "write-deny-glob-widened": "a write-deny glob also denies reading",
    "path-allow-skipped": "a write grant the target cannot express was skipped",
    "path-deny-overrides-grant": "a grant equal to a deny was skipped; the deny wins",
    # network
    "host-apex-split": "**.x was emitted as x plus *.x",
    "host-deny-subdomains": "a denied host also denies its subdomains",
    "host-port-widened": "an allowed host:port applies to every port",
    "host-port-all-ports": "a denied host:port denies every port",
    "cidr-allow-dropped": "an allowed CIDR range was dropped",
    "cidr-deny-dropped": "a denied CIDR range was dropped",
    "local-binding-widened": "local binding also permits connecting to loopback",
    "local-binding-skipped": "local binding was not granted",
    "local-binding-macos-only": "local binding applies on macOS only",
    "unix-socket-skipped": "a Unix socket grant was not emitted",
    "unix-socket-platform": "Unix socket grants differ per platform",
    # commands
    "command-rules-unsupported": "command rules are outside this target's scope",
    "command-rules-missing": "command rules are not enforced for this target",
    "command-ask-as-deny": "an ask rule was emitted as a deny",
    "command-ask-default": "an ask rule relies on the target's default prompting",
    "command-allow-skipped": "an allow rule was not emitted",
    # credentials
    "credential-visible": "a declared variable stays visible to the agent",
    "credential-mask-as-deny": "a masked variable was removed instead of masked",
    "credential-terminates-all": "masking terminates TLS for every allowed host",
    "credential-tls-scope-dropped": "the target drops the derived TLS-termination scope",
    "credential-injection-unproven": "injection is unproven for this target (experimental)",
    "credential-overlapping-wildcard": "an allowed wildcard covering an inject host stays terminated",
    "credential-direct-dial": "terminated hosts are dialed directly, bypassing HTTPS_PROXY",
    "credential-hand-set-dropped": "masking set by hand in the target was replaced",
    # extensions and posture
    "extension-skipped": "a vendor extension key has no counterpart in this target",
    "posture-unconfined-tools": "in-process tools, MCP servers or hooks are not OS-confined",
    "posture-software-checks": "in-process tools are checked in software only",
    "posture-fail-open": "fail-closed is not expressible in user scope",
    "posture-silent-deactivation": "another config layer can silently deactivate the profile",
    "srt-key-skipped": "an srt-only setting has no counterpart in this target",
}


@dataclass(frozen=True)
class Finding:
    target: str
    code: str
    fidelity: Fidelity
    rule: str
    message: str

    def __post_init__(self) -> None:
        if self.code not in CODES:
            raise ValueError(f"unregistered finding code {self.code!r}")

    @property
    def accept_entry(self) -> str:
        return f"{self.code}:{self.rule}"


@dataclass(frozen=True)
class AcceptList:
    """`[fidelity.accept]`: per target, `code:rule` or code-wide `code:*` (U3)."""

    entries: dict[str, tuple[tuple[str, str], ...]]

    @classmethod
    def parse(cls, raw: Mapping[str, Any]) -> AcceptList:
        entries: dict[str, tuple[tuple[str, str], ...]] = {}
        for target, values in raw.items():
            if target not in TARGETS:
                raise ValueError(
                    f"fidelity.accept: unknown target {target!r}; expected one of "
                    f"{', '.join(TARGETS)}"
                )
            if not isinstance(values, list) or not all(
                isinstance(v, str) for v in values
            ):
                raise ValueError(f"fidelity.accept.{target} must be a list of strings")
            parsed = []
            for value in values:
                code, separator, rule = value.partition(":")
                if not separator or not rule:
                    raise ValueError(
                        f"fidelity.accept.{target}: {value!r} must be code:rule or code:*"
                    )
                if code not in CODES:
                    raise ValueError(f"fidelity.accept.{target}: unknown code {code!r}")
                parsed.append((code, rule))
            entries[target] = tuple(parsed)
        return cls(entries)

    def matches(self, finding: Finding) -> bool:
        return any(
            code == finding.code and rule in ("*", finding.rule)
            for code, rule in self.entries.get(finding.target, ())
        )

    def unused(self, findings: Iterable[Finding]) -> list[tuple[str, str]]:
        """Entries no finding matches: stale acceptances (FR-014)."""
        findings = list(findings)
        stale = []
        for target, pairs in self.entries.items():
            for code, rule in pairs:
                if not any(
                    f.target == target and f.code == code and rule in ("*", f.rule)
                    for f in findings
                ):
                    stale.append((target, f"{code}:{rule}"))
        return stale


def partition(
    findings: Iterable[Finding], accept: AcceptList
) -> tuple[list[Finding], list[Finding], list[Finding]]:
    """Split into (refused, accepted, other); `exact` never becomes a finding."""
    refused: list[Finding] = []
    accepted: list[Finding] = []
    other: list[Finding] = []
    for finding in findings:
        if finding.fidelity is Fidelity.LOSSY_UNSAFE:
            (accepted if accept.matches(finding) else refused).append(finding)
        else:
            other.append(finding)
    return refused, accepted, other
