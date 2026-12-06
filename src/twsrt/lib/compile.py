"""Compile a profile's fragments into the canonical policy document and the IR.

compose (monotone, ADR 0003) -> compile-time rules (ADR 0001 implied write
denies, ADR 0008 policy files, ADR 0013 granted repositories, derived network
mode) -> one canonical document
in the fragment schema (FR-072, FR-073) -> the typed Policy every target reads.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from twsrt.lib.composition import compose_documents
from twsrt.lib.config import tilde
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

# ADR 0013 (posture.persistence-paths): what Claude Code and Copilot write-protect in
# the session's repository only.
_GIT_CONTROL = (".git/config", ".git/hooks")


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


def _exists(path: str) -> bool:
    """Whether *path* exists; only absence counts as missing.

    os.path.exists also answers False when the path cannot be checked (EPERM
    inside an agent sandbox or behind macOS privacy controls), which would
    leave the repository's hooks writable without a word.
    """
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as error:
        raise ValueError(
            f"cannot check {path!r} ({error.strerror}): twsrt cannot tell whether "
            "this granted repository's git control file needs a write deny"
        ) from error
    return True


def compile_policy(
    profile_name: str,
    fragments: Loaded,
    extra_deny_write: Sequence[str] = (),
    existing: Callable[[str], bool] = _exists,
    resolve: Callable[[str], str] = os.path.realpath,
) -> CompiledPolicy:
    """Compose *fragments* and apply compile-time rules.

    extra_deny_write: paths every target must write-deny that no fragment names
    portably, such as config.toml and the fragments themselves (FR-037).
    existing, resolve: whether an expanded absolute path exists, and its real
    path; the disk by default, so tests can state what exists.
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
    _protect_granted_repositories(document, existing, resolve)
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


def _protect_granted_repositories(
    document: dict[str, Any],
    existing: Callable[[str], bool],
    resolve: Callable[[str], str],
) -> None:
    """Write-deny .git/config and .git/hooks of every granted repository.

    Only absolute and ~ literal grants, also spelled `P/**` (srt and Copilot
    read it as P, FR-003): "." is the session's repository, which the agents
    protect themselves, other relative grants anchor at a launch directory
    unknown here, and repositories below a grant are reported as
    posture-nested-git-hooks. Only entries that exist: Claude/srt on Linux
    leave a 0-byte placeholder for a missing write deny. A symlinked entry
    also carries its real path, like the policy files (ADR 0008): srt keeps
    the link spelling, Seatbelt matches the real path.

    ponytail: decided at generate time, like path-glob-snapshot; a repository
    cloned under a grant later stays open until the next generate.
    """
    write = document.get("filesystem", {}).get("write", {})
    grants = write.get("allow", [])
    granted = {_expanded(_directory(grant)) for grant in grants}
    protected: list[str] = []
    for grant in grants:
        root = _directory(grant)
        rule = parse_path(root)
        if rule.anchor == "relative" or rule.kind != "literal":
            continue
        for name in _GIT_CONTROL:
            entry = f"{root.rstrip('/')}/{name}"
            expanded = _expanded(entry)
            if not existing(expanded):
                continue
            real = resolve(expanded)
            # granted by either spelling: the same directory, granted on purpose
            if expanded in granted or real in granted:
                continue
            protected.append(entry)
            if real != expanded:
                protected.append(_literal_real_path(grant, real))
    if protected:
        write["deny"] = sorted({*write.get("deny", []), *protected})


def _directory(grant: str) -> str:
    """The directory a grant names: `P/**` is P (FR-003).

    Strips "**" only: `~/**` and `/**` keep a valid root, `~/` and `/`.
    """
    return grant.removesuffix("**") if grant.endswith("/**") else grant


def _expanded(path: str) -> str:
    """One spelling per path: `~` expanded, trailing `/` dropped."""
    return os.path.normpath(os.path.expanduser(path))


def _literal_real_path(grant: str, real: str) -> str:
    """*real* as a rule, refused unless it is a valid literal.

    A name on disk may hold `[`, `*`, `?` or `$`: as a rule it would turn into
    a glob (Codex widens it, Copilot may refuse it) or be rejected as variable
    expansion with a message about a path the user never wrote.
    """
    spelling = tilde(Path(real))
    try:
        literal = parse_path(spelling).kind == "literal"
    except ValueError:
        literal = False
    if not literal:
        raise ValueError(
            f"write grant {grant!r} resolves to {real!r}, which twsrt cannot write "
            "as a literal rule: grant the repository by a path without glob "
            "characters or $"
        )
    return spelling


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
