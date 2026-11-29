"""The vendor-neutral policy model (IR): the only contract between loading and targets.

Strings from fragments are parsed here once into typed rules, so no generator
re-parses a path or host pattern (design MD2). Every rule collection is a
sorted tuple, so a Policy compares by value. It is not hashable: `extensions`
holds the vendor blocks as plain dicts.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Literal

PathAnchor = Literal["absolute", "home", "relative"]
PathKind = Literal["literal", "glob"]
HostForm = Literal["exact", "subdomains", "apex_and_subdomains", "ip", "cidr"]
ReadDefault = Literal["allow", "deny"]
NetworkMode = Literal["off", "allowlist"]
CredentialMode = Literal["deny", "mask"]

READ_DEFAULTS: tuple[str, ...] = ("allow", "deny")
NETWORK_MODES: tuple[str, ...] = ("off", "allowlist")
CREDENTIAL_MODES: tuple[str, ...] = ("deny", "mask")
EXTENSION_VENDORS: tuple[str, ...] = ("srt", "claude", "codex", "copilot")
COMMAND_ACTIONS: tuple[str, ...] = ("deny", "ask", "allow")

_GLOB_CHARACTERS = "*?["
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?"
_HOSTNAME = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")
ENV_VAR_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True, order=True)
class PathRule:
    text: str
    anchor: PathAnchor
    kind: PathKind


@dataclass(frozen=True, order=True)
class HostRule:
    text: str
    form: HostForm
    # The host without wildcard prefix, brackets or port; the network for CIDR.
    host: str
    port: int | None = None


@dataclass(frozen=True, order=True)
class EnvVarCredential:
    name: str
    mode: CredentialMode
    inject_hosts: tuple[str, ...] = ()


@dataclass(frozen=True)
class FilesystemPolicy:
    read_default: ReadDefault = "allow"
    read_allow: tuple[PathRule, ...] = ()
    read_deny: tuple[PathRule, ...] = ()
    write_allow: tuple[PathRule, ...] = ()
    write_deny: tuple[PathRule, ...] = ()


@dataclass(frozen=True)
class NetworkPolicy:
    mode: NetworkMode = "off"
    allow: tuple[HostRule, ...] = ()
    deny: tuple[HostRule, ...] = ()
    local_binding: bool = False
    unix_sockets: tuple[str, ...] = ()
    all_unix_sockets: bool = False


@dataclass(frozen=True)
class CommandPolicy:
    deny: tuple[str, ...] = ()
    ask: tuple[str, ...] = ()
    allow: tuple[str, ...] = ()


@dataclass(frozen=True)
class Policy:
    filesystem: FilesystemPolicy = field(default_factory=FilesystemPolicy)
    network: NetworkPolicy = field(default_factory=NetworkPolicy)
    commands: CommandPolicy = field(default_factory=CommandPolicy)
    credentials: tuple[EnvVarCredential, ...] = ()
    # Vendor-native settings, keyed by vendor (design FR-032–FR-036).
    extensions: dict[str, dict[str, Any]] = field(default_factory=dict)

    def credentials_with_mode(
        self, mode: CredentialMode
    ) -> tuple[EnvVarCredential, ...]:
        return tuple(c for c in self.credentials if c.mode == mode)


def has_glob(text: str) -> bool:
    return any(character in text for character in _GLOB_CHARACTERS)


def parse_path(text: str) -> PathRule:
    """Absolute, `~/`-anchored or relative to the launch directory (FR-029)."""
    if not text:
        raise ValueError("Invalid path '': empty")
    if "$" in text:
        raise ValueError(f"Invalid path {text!r}: no variable expansion")
    if text.startswith("//"):
        raise ValueError(f"Invalid path {text!r}: write absolute paths with one /")
    if text.startswith("/~/"):
        raise ValueError(
            f"Invalid path {text!r}: /~/ is a literal root directory; use ~/"
        )
    if text.startswith("~") and not text.startswith("~/"):
        raise ValueError(f"Invalid path {text!r}: use ~/ for the home directory")
    if ".." in PurePosixPath(text).parts:
        raise ValueError(f"Invalid path {text!r}: contains '..'")
    anchor: PathAnchor = (
        "absolute"
        if text.startswith("/")
        else "home"
        if text.startswith("~/")
        else "relative"
    )
    return PathRule(
        text=text, anchor=anchor, kind="glob" if has_glob(text) else "literal"
    )


def parse_host(text: str) -> HostRule:
    """Exact, `*.`, `**.`, IP literal (each optionally `:port`) or CIDR (FR-028)."""
    if "/" in text:
        return _parse_cidr(text)
    if text.startswith("["):
        return _parse_ipv6(text)
    name, port = _split_port(text)
    wildcards: tuple[tuple[str, HostForm], ...] = (
        ("**.", "apex_and_subdomains"),
        ("*.", "subdomains"),
    )
    for prefix, form in wildcards:
        if name.startswith(prefix):
            return HostRule(text, form, _hostname(name[len(prefix) :], text), port)
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return HostRule(text, "exact", _hostname(name, text), port)
    if address.version == 6:
        raise ValueError(f"Invalid host {text!r}: bracket IPv6 literals, e.g. [::1]")
    return HostRule(text, "ip", name, port)


def parse_command(text: str) -> str:
    """A command prefix; blank would render as `Bash()` or a Codex rule error."""
    if not text.strip():
        raise ValueError(f"Invalid command {text!r}: must not be blank")
    return text


def without_port(host: str) -> str:
    """A host pattern as written, minus a trailing `:port` (`[::1]:80` -> `[::1]`)."""
    name, separator, port = host.rpartition(":")
    return name if separator and port.isdigit() and not host.endswith("]") else host


def parse_inject_host(text: str) -> str:
    """A hostname or `*.`-pattern; no `**.`, port, scheme, path or bare `*` (FR-083)."""
    name = text.removeprefix("*.")
    if not name or name.startswith("*") or not _HOSTNAME.match(name):
        raise ValueError(
            f"Invalid inject host {text!r}: use a hostname or *.example.com, "
            "without scheme, port or path"
        )
    return text


def _split_port(text: str) -> tuple[str, int | None]:
    name, separator, port = text.rpartition(":")
    if not separator:
        return text, None
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"Invalid host {text!r}: port must be 1-65535")
    return name, int(port)


def _hostname(name: str, text: str) -> str:
    if not _HOSTNAME.match(name):
        raise ValueError(
            f"Invalid host {text!r}: use host, *.host, **.host, an IP literal or CIDR"
        )
    return name


def _parse_ipv6(text: str) -> HostRule:
    literal, _, rest = text[1:].partition("]")
    port = None
    if rest:
        if not rest.startswith(":"):
            raise ValueError(f"Invalid host {text!r}: expected [address]:port")
        _, port = _split_port(f"x{rest}")
    try:
        ipaddress.IPv6Address(literal)
    except ValueError:
        raise ValueError(f"Invalid host {text!r}: not an IPv6 literal") from None
    return HostRule(text, "ip", literal, port)


def _parse_cidr(text: str) -> HostRule:
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError:
        raise ValueError(
            f"Invalid host {text!r}: CIDR must be a network address with prefix, no port"
        ) from None
    return HostRule(text, "cidr", str(network))
