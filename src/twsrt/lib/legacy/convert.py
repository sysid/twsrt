"""Convert 4.x srt and bash documents into common-schema fragments.

One converter serves the bridge (4.x config rendered through the new
generators) and `twsrt migrate` (FR-058). Keys without a core concept go to
the extensions of every vendor that applied them in 4.x (FR-063), so the
converted policy produces what 4.x produced.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from twsrt.lib.capabilities import TARGETS
from twsrt.lib.policy import EnvVarCredential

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


def bridge_features(
    credentials: tuple[EnvVarCredential, ...],
) -> dict[str, frozenset[str]]:
    """Credential features that reproduce 4.x: srt got every entry verbatim, others nothing."""
    features = {target: frozenset() for target in TARGETS}
    masked = any(credential.mode == "mask" for credential in credentials)
    features["srt"] = frozenset({"deny", "mask"} if masked else {"deny"})
    return features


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


def _credentials(section: dict[str, Any], source: str) -> dict[str, Any]:
    unknown = sorted(set(section) - {"envVars"})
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


def bridge_policy(compiled: Any) -> Any:
    """The 4.x compile result as a Policy, through the converter and compile.

    ponytail: transitional until the CLI loads schema 2 (plan S14); then only
    `twsrt migrate` uses this module.
    """
    from pathlib import Path

    from twsrt.lib.compile import compile_policy
    from twsrt.lib.models import SourceFragment

    fragments = [(SourceFragment("read-default", Path("<4.x>")), READ_DEFAULT_FRAGMENT)]
    srt = compiled.documents["srt"]
    fragments.append(
        (
            SourceFragment("srt", srt.output_path),
            convert_srt_fragment(srt.document, str(srt.output_path)),
        )
    )
    if "bash" in compiled.documents:
        bash = compiled.documents["bash"]
        fragments.append(
            (
                SourceFragment("bash", bash.output_path),
                convert_bash_fragment(bash.document),
            )
        )
    return compile_policy(compiled.profile_name, fragments).policy


# Generators already reading the policy model (plan S08-S11); the rest still
# take 4.x rules. ponytail: transitional, removed with the bridge in S14/S17.
POLICY_TARGETS = frozenset({"claude", "codex", "copilot", "copilot-jetbrains"})


def apply_bridge(config: Any, compiled: Any) -> None:
    """Attach the policy, the 4.x-reproducing features and the srt rendering."""
    from dataclasses import replace

    from twsrt.lib.srt import translate as translate_srt

    config.policy = bridge_policy(compiled)
    config.credential_features = bridge_features(config.policy.credentials)
    srt = compiled.documents["srt"]
    compiled.documents["srt"] = replace(
        srt,
        document=translate_srt(
            config.policy, config.credential_features["srt"]
        ).document,
    )


def generator_input(name: str, compiled: Any, config: Any) -> Any:
    """What generator *name* translates: the policy or the 4.x rules."""
    return config.policy if name in POLICY_TARGETS else compiled.rules
