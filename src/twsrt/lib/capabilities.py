"""Credential capability matrix: the one place a vendor capability is recorded.

A vendor gaining a capability (Claude honouring excludeDomains upstream, a
Codex credential broker) is a change to this table plus a generator branch,
never a schema change (design MD11, MD12).
"""

from __future__ import annotations

from collections.abc import Iterable

FEATURES: tuple[str, ...] = ("deny", "mask", "tls-terminate")
TARGETS: tuple[str, ...] = ("srt", "claude", "codex", "copilot", "copilot-jetbrains")

_SUPPORTED: dict[str, frozenset[str]] = {
    "srt": frozenset(FEATURES),
    # tls-terminate is approx: Claude <= 2.1.332 drops excludeDomains (P1).
    "claude": frozenset(FEATURES),
    "codex": frozenset({"deny"}),
    # Copilot scopes its CA to inject hosts itself; nothing to emit.
    "copilot": frozenset({"deny", "mask"}),
    "copilot-jetbrains": frozenset(),
}
_DEFAULTS: dict[str, frozenset[str]] = {
    target: frozenset({"deny"}) & supported for target, supported in _SUPPORTED.items()
}
# Features a cell needs alongside it. srt 0.0.83 refuses masked variables
# without network.tlsTerminate (sandbox-config.js, design D-4, FR-107).
_REQUIRES: dict[tuple[str, str], str] = {("srt", "mask"): "tls-terminate"}
# Cells whose injection is unproven until their success criterion passes
# (SC-005 srt, SC-006 Copilot): selectable, reported as approx (FR-106).
_EXPERIMENTAL: frozenset[tuple[str, str]] = frozenset(
    {("srt", "mask"), ("copilot", "mask")}
)


def resolve_features(target: str, selected: Iterable[str] | None) -> frozenset[str]:
    """The active features of *target*; None means "not configured" (default)."""
    if target not in _SUPPORTED:
        raise ValueError(
            f"unknown credential target {target!r}; expected one of {', '.join(TARGETS)}"
        )
    if selected is None:
        return _DEFAULTS[target]
    features = frozenset(selected)
    supported = _SUPPORTED[target]
    unsupported = sorted(features - supported)
    if unsupported:
        listed = ", ".join(f for f in FEATURES if f in supported) or "none"
        raise ValueError(
            f"credential_features.{target}: {', '.join(unsupported)} not supported; "
            f"{target} supports: {listed}"
        )
    for (cell_target, feature), needed in _REQUIRES.items():
        if cell_target == target and feature in features and needed not in features:
            raise ValueError(
                f"credential_features.{target}: {feature} requires {needed} "
                f"({target} refuses masked variables without TLS termination); "
                f'select ["deny", "mask", "tls-terminate"]'
            )
    if "tls-terminate" in features and "mask" not in features:
        raise ValueError(
            f"credential_features.{target}: tls-terminate requires mask (nothing to scope)"
        )
    return features


def is_experimental(target: str, feature: str) -> bool:
    return (target, feature) in _EXPERIMENTAL
