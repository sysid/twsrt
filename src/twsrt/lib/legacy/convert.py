"""Convert 4.x srt and bash documents into common-schema fragments.

Used by `twsrt migrate` (FR-058); during the refactor the same converter fed
the 4.x bridge, so migrated output equals what the goldens proved. Keys without a core concept go to
the extensions of every vendor that applied them in 4.x (FR-063), so the
converted policy produces what 4.x produced.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any


# The fragment every migrated profile root selects: 4.x reads everything not denied.
READ_DEFAULT_FRAGMENT: dict[str, Any] = {"filesystem": {"read": {"default": "allow"}}}

_FILESYSTEM_CORE = {
    "denyRead": ("read", "deny"),
    "denyWrite": ("write", "deny"),
    "allowWrite": ("write", "allow"),
}
_NETWORK_CORE = {
    "allowedDomains": "allow",
    "deniedDomains": "deny",
    "allowLocalBinding": "localBinding",
    "allowUnixSockets": "unixSockets",
    "allowAllUnixSockets": "allUnixSockets",
}
# 4.x passed these to Claude's sandbox section verbatim as well as to srt.
_CLAUDE_NETWORK_KEYS = ("allowMachLookup", "httpProxyPort", "socksProxyPort")
_CLAUDE_SANDBOX_KEYS = (
    "enableWeakerNetworkIsolation",
    "enableWeakerNestedSandbox",
    "ignoreViolations",
)


def convert_srt_fragment(document: dict[str, Any], source: str) -> dict[str, Any]:
    """A 4.x srt document as a common-schema fragment; raises naming *source*."""
    result: dict[str, Any] = {}
    srt: dict[str, Any] = {}
    claude: dict[str, Any] = {}
    for key, value in document.items():
        if key == "enabled":
            if value is not True:
                raise ValueError(
                    f"{source}: enabled must be true; twsrt never generates an unsandboxed config"
                )
        elif key == "filesystem":
            _filesystem(value, result, srt)
        elif key == "network":
            _network(value, source, result, srt, claude)
        elif key == "credentials":
            result["credentials"] = _credentials(value, source)
        elif key in _CLAUDE_SANDBOX_KEYS:
            srt[key] = deepcopy(value)
            claude.setdefault("sandbox", {})[key] = deepcopy(value)
        else:
            srt[key] = deepcopy(value)
    extensions = {}
    if srt:
        extensions["srt"] = srt
    if claude:
        extensions["claude"] = claude
    if extensions:
        result["extensions"] = extensions
    return result


def convert_bash_fragment(document: dict[str, Any]) -> dict[str, Any]:
    commands = {
        action: list(document[action])
        for action in ("deny", "ask", "allow")
        if action in document
    }
    return {"commands": commands} if commands else {}


def _filesystem(
    section: dict[str, Any], result: dict[str, Any], srt: dict[str, Any]
) -> None:
    for key, value in section.items():
        if key in _FILESYSTEM_CORE:
            kind, action = _FILESYSTEM_CORE[key]
            result.setdefault("filesystem", {}).setdefault(kind, {})[action] = list(
                value
            )
        else:
            srt.setdefault("filesystem", {})[key] = deepcopy(value)


def _network(
    section: dict[str, Any],
    source: str,
    result: dict[str, Any],
    srt: dict[str, Any],
    claude: dict[str, Any],
) -> None:
    for key, value in section.items():
        if key == "tlsTerminate":
            raise ValueError(
                f"{source}: network.tlsTerminate is derived from masked credentials; remove it"
            )
        if key in _NETWORK_CORE:
            result.setdefault("network", {})[_NETWORK_CORE[key]] = deepcopy(value)
            continue
        srt.setdefault("network", {})[key] = deepcopy(value)
        if key in _CLAUDE_NETWORK_KEYS:
            claude.setdefault("sandbox", {}).setdefault("network", {})[key] = deepcopy(
                value
            )


_EMPTY_ONLY_KINDS = ("files", "awsPairs", "sigv4")


def _credentials(section: dict[str, Any], source: str) -> dict[str, Any]:
    # srt's default; twsrt never emits the cleartext escape hatch, so only
    # the default converts.
    if section.get("allowPlaintextInject") is True:
        raise ValueError(
            f"{source}: credentials.allowPlaintextInject = true sends credentials in "
            "cleartext; twsrt does not generate it. Remove it or set it to false"
        )
    # srt 0.0.83 credential kinds without a common-schema form (design MD12):
    # an empty one states no policy and converts to nothing.
    for key in _EMPTY_ONLY_KINDS:
        value = section.get(key)
        if value not in (None, [], {}):
            hint = (
                "; protect the paths with filesystem.denyRead instead "
                "(filesystem.read.deny after migration; on macOS srt degrades file "
                "masking to deny)"
                if key == "files"
                else ""
            )
            raise ValueError(
                f"{source}: credentials.{key} with entries is not supported; only "
                f"envVars{hint}"
            )
    unknown = sorted(
        set(section) - {"envVars", "allowPlaintextInject", *_EMPTY_ONLY_KINDS}
    )
    if unknown:
        raise ValueError(
            f"{source}: credentials.{unknown[0]} is not supported; only envVars"
        )
    env_vars: dict[str, Any] = {}
    for entry in section.get("envVars", []):
        name = entry.get("name")
        extra = sorted(set(entry) - {"name", "mode", "injectHosts"})
        if extra:
            raise ValueError(
                f"{source}: credential {name!r}: {extra[0]} is not supported"
            )
        if name in env_vars:
            raise ValueError(f"{source}: credential {name!r} is declared twice")
        env_vars[name] = {
            key: deepcopy(value) for key, value in entry.items() if key != "name"
        }
    return {"envVars": env_vars}
