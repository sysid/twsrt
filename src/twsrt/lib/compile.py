"""Compile a profile's fragments into the canonical policy document and the IR.

compose (monotone, ADR 0003) -> compile-time rules (ADR 0001 implied write
denies, ADR 0008 policy files, derived network mode) -> one canonical document
in the fragment schema (FR-072, FR-073) -> the typed Policy every target reads.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from twsrt.lib.composition import compose_documents
from twsrt.lib.models import SourceFragment
from twsrt.lib.policy import (
    CommandPolicy,
    EnvVarCredential,
    FilesystemPolicy,
    HostRule,
    NetworkPolicy,
    Policy,
    parse_host,
    parse_path,
)
from twsrt.lib.schema import validate_fragment

# Lists whose order carries no meaning: sorted, so output is independent of
# fragment order. Extension lists keep first-seen order (may be sequences).
_SET_PATHS = (
    "/filesystem/read/allow",
    "/filesystem/read/deny",
    "/filesystem/write/allow",
    "/filesystem/write/deny",
    "/network/allow",
    "/network/deny",
    "/network/unixSockets",
    "/commands/deny",
    "/commands/ask",
    "/commands/allow",
    "/credentials/envVars/*/injectHosts",
)
# One value in two lists of a group is a contradiction (FR-022). read.deny
# also conflicts with write.allow: a read deny implies a write deny (ADR 0001).
_OPPOSING = (
    (("filesystem", "read", "allow"), ("filesystem", "read", "deny")),
    (("filesystem", "write", "allow"), ("filesystem", "write", "deny")),
    (("filesystem", "read", "deny"), ("filesystem", "write", "allow")),
    (("network", "allow"), ("network", "deny")),
    (("commands", "deny"), ("commands", "ask"), ("commands", "allow")),
)

Loaded = list[tuple[SourceFragment, dict[str, Any]]]


class MissingReadDefault(ValueError):
    """The composed profile states no filesystem.read.default (FR-024).

    Its own type, because a mixin profile meant only for `extends` may
    legitimately lack it: doctor reports that as incomplete, not broken.
    """


@dataclass(frozen=True)
class CompiledPolicy:
    profile_name: str
    policy: Policy
    document: dict[str, Any]

    def serialize(self) -> str:
        """Strict, key-sorted JSON: the canonical file (FR-072)."""
        return (
            json.dumps(self.document, indent=2, sort_keys=True, allow_nan=False) + "\n"
        )


def compile_policy(
    profile_name: str, fragments: Loaded, extra_deny_write: Sequence[str] = ()
) -> CompiledPolicy:
    """Compose *fragments* and apply compile-time rules.

    extra_deny_write: paths every target must write-deny that no fragment names
    portably, such as config.toml and the fragments themselves (FR-037).
    """
    for fragment, document in fragments:
        validate_fragment(document, str(fragment.path))
    for group in _OPPOSING:
        _reject_opposing(profile_name, fragments, group)
    _reject_unequal_credentials(profile_name, fragments)

    document = compose_documents(profile_name, "policy", fragments, _SET_PATHS)
    read = document.get("filesystem", {}).get("read", {})
    if "default" not in read:
        raise MissingReadDefault(
            f"profile {profile_name!r}: filesystem.read.default is required "
            "(allow or deny) in one of its fragments"
        )

    _imply_write_denies(document, extra_deny_write)
    network = document.setdefault("network", {})
    network["mode"] = _network_mode(profile_name, fragments, document)
    policy = _build_policy(document)
    _require_allowed_inject_hosts(profile_name, policy)
    return CompiledPolicy(profile_name, policy, document)


def _path(document: dict[str, Any], keys: tuple[str, ...]) -> list[str]:
    node: Any = document
    for key in keys:
        if not isinstance(node, dict) or key not in node:
            return []
        node = node[key]
    return node if isinstance(node, list) else []


def _reject_opposing(
    profile_name: str, fragments: Loaded, group: tuple[tuple[str, ...], ...]
) -> None:
    seen: dict[str, tuple[str, SourceFragment]] = {}
    for fragment, document in fragments:
        for keys in group:
            label = ".".join(keys)
            for value in _path(document, keys):
                previous = seen.get(value)
                if previous is not None and previous[0] != label:
                    raise ValueError(
                        f"profile {profile_name!r}: {value!r} appears in {previous[0]} "
                        f"({previous[1].path}) and {label} ({fragment.path})"
                    )
                seen.setdefault(value, (label, fragment))


def _reject_unequal_credentials(profile_name: str, fragments: Loaded) -> None:
    seen: dict[str, tuple[tuple[str, frozenset[str]], SourceFragment]] = {}
    for fragment, document in fragments:
        env_vars = document.get("credentials", {}).get("envVars", {})
        for name, entry in env_vars.items():
            declaration = (entry["mode"], frozenset(entry.get("injectHosts", ())))
            previous = seen.setdefault(name, (declaration, fragment))
            if previous[0] != declaration:
                raise ValueError(
                    f"profile {profile_name!r}: credential {name!r} is declared "
                    f"differently in {previous[1].path} and {fragment.path}"
                )


def _imply_write_denies(document: dict[str, Any], extra: Sequence[str]) -> None:
    filesystem = document.setdefault("filesystem", {})
    implied = {*filesystem.get("read", {}).get("deny", []), *extra}
    if implied:
        write = filesystem.setdefault("write", {})
        write["deny"] = sorted({*write.get("deny", []), *implied})


def _network_mode(
    profile_name: str, fragments: Loaded, document: dict[str, Any]
) -> str:
    network = document["network"]
    allowed = network.get("allow", [])
    stated = network.get("mode")
    if stated is None:
        return "allowlist" if allowed else "off"
    stating = next(f.path for f, d in fragments if d.get("network", {}).get("mode"))
    if stated == "off" and allowed:
        adding = next(f.path for f, d in fragments if d.get("network", {}).get("allow"))
        raise ValueError(
            f"profile {profile_name!r}: network.mode is off ({stating}) but "
            f"{adding} allows hosts"
        )
    if stated == "allowlist" and not allowed:
        raise ValueError(
            f"profile {profile_name!r}: network.mode is allowlist ({stating}) with no "
            'network.allow entry; state mode "off" for no network'
        )
    return stated


def _build_policy(document: dict[str, Any]) -> Policy:
    filesystem = document.get("filesystem", {})
    read = filesystem.get("read", {})
    write = filesystem.get("write", {})
    network = document["network"]
    commands = document.get("commands", {})
    env_vars = document.get("credentials", {}).get("envVars", {})

    def paths(values: list[str]) -> tuple:
        return tuple(sorted(parse_path(value) for value in values))

    def hosts(values: list[str]) -> tuple:
        return tuple(sorted(parse_host(value) for value in values))

    return Policy(
        filesystem=FilesystemPolicy(
            read_default=read["default"],
            read_allow=paths(read.get("allow", [])),
            read_deny=paths(read.get("deny", [])),
            write_allow=paths(write.get("allow", [])),
            write_deny=paths(write.get("deny", [])),
        ),
        network=NetworkPolicy(
            mode=network["mode"],
            allow=hosts(network.get("allow", [])),
            deny=hosts(network.get("deny", [])),
            local_binding=network.get("localBinding", False),
            unix_sockets=tuple(sorted(network.get("unixSockets", []))),
            all_unix_sockets=network.get("allUnixSockets", False),
        ),
        commands=CommandPolicy(
            deny=tuple(sorted(commands.get("deny", []))),
            ask=tuple(sorted(commands.get("ask", []))),
            allow=tuple(sorted(commands.get("allow", []))),
        ),
        credentials=tuple(
            sorted(
                EnvVarCredential(
                    name, entry["mode"], tuple(sorted(entry.get("injectHosts", ())))
                )
                for name, entry in env_vars.items()
            )
        ),
        extensions=document.get("extensions", {}),
    )


def host_covers(allowed: HostRule, hostname_pattern: str) -> bool:
    """Whether *allowed* admits every host *hostname_pattern* (`x` or `*.x`) names.

    A port on the allowed entry is ignored: inject hosts name hosts, not ports.
    """
    if allowed.form in ("ip", "cidr"):
        return False
    wildcard = hostname_pattern.startswith("*.")
    name = hostname_pattern.removeprefix("*.")
    base = allowed.host
    if allowed.form == "exact":
        return not wildcard and name == base
    under_base = name.endswith(f".{base}")
    if allowed.form == "subdomains":
        # `*.x` admits `*.x` itself, but not the apex `x`.
        return under_base or (wildcard and name == base)
    return under_base or name == base  # apex_and_subdomains


def _require_allowed_inject_hosts(profile_name: str, policy: Policy) -> None:
    for credential in policy.credentials:
        for inject in credential.inject_hosts:
            if not any(
                host_covers(allowed, inject) for allowed in policy.network.allow
            ):
                raise ValueError(
                    f"profile {profile_name!r}: credential {credential.name!r} injects "
                    f"at {inject!r}, which no network.allow entry allows"
                )
