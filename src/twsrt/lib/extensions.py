"""Vendor extension blocks: allowlisted native keys, never a key twsrt owns.

An extension key is a dotted path from the vendor's root document (srt
settings, Claude settings.json, the Codex permission profile, Copilot
settings.json). Allowlisted keys are owned by their target (FR-036): written
when present, removed when absent. Keys meant to stay hand-managed, such as
Claude sandbox.excludedCommands, are on no allowlist.
"""

from __future__ import annotations

from typing import Any

# The srt release twsrt was checked against, not the latest one. Move it only
# together with the table below, by the REFERENCE checklist "Adopting a vendor
# release". The Makefile reads this line: keep it a plain string.
SRT_SCHEMA_VERSION = "0.0.84"

# Keys srt's config schema accepts, grouped as srt nests them; srt strips
# anything else without a word. "enabled" is twsrt's own key.
# ponytail: hand-copied from SandboxRuntimeConfigSchema in sandbox-runtime
# SRT_SCHEMA_VERSION (dist/sandbox/sandbox-config.js); a newer srt key is
# reported until added here. Refresh: `make srt-schema-check` (REFERENCE:
# Adopting a vendor release). Upgrade path: read the schema from the installed srt.
SRT_SCHEMA_KEYS: dict[str, set[str]] = {
    "": {
        "default",
        "network",
        "filesystem",
        "credentials",
        "ignoreViolations",
        "enableWeakerNestedSandbox",
        "allowNestedUserNamespaces",
        "enableWeakerNetworkIsolation",
        "allowAppleEvents",
        "ripgrep",
        "mandatoryDenySearchDepth",
        "allowPty",
        "seccomp",
        "bwrapPath",
        "socatPath",
        "javaAgentJarPath",
        "windows",
        "git",
        "enabled",
    },
    "network": {
        "default",
        "allowedDomains",
        "deniedDomains",
        "deniedDomainReasons",
        "allowRead",
        "allowWrite",
        "askRead",
        "askWrite",
        "denyRead",
        "denyWrite",
        "ruleCallbacks",
        "strictAllowlist",
        "deniedResolvedAddresses",
        "allowUnixSockets",
        "allowAllUnixSockets",
        "allowLocalBinding",
        "allowLocalPorts",
        "allowMachLookup",
        "httpProxyPort",
        "socksProxyPort",
        "mitmProxy",
        "filterRequest",
        "allowPlaintextHeaderSet",
        "stripResponseHeaders",
        "refuseOpaqueTunnels",
        "requireHostMatch",
        "ambiguousRequestTarget",
        "tlsTerminate",
        "parentProxy",
    },
    "filesystem": {
        "default",
        "disabled",
        "denyRead",
        "allowRead",
        "allowWrite",
        "denyWrite",
        "allowGitConfig",
    },
}
# (section, key) pairs in SRT_SCHEMA_KEYS that srt's schema lacks on purpose.
TWSRT_ONLY_SRT_KEYS = {("", "enabled")}

# Keys a generator derives from core concepts or fixes (FR-033), per vendor,
# with the concept that owns them.
OWNED: dict[str, dict[str, str]] = {
    "srt": {
        "enabled": "posture",
        # true makes srt drop every filesystem rule, policy-file denies included.
        "filesystem.disabled": "posture",
        # "allow" opens every write except denyWrite and drops srt's built-in
        # write protections; at the top level it leaves only the network
        # restricted, which is what network.default: "deny" has to confirm.
        "default": "posture",
        "filesystem.default": "posture",
        "network.default": "posture",
        "credentials": "credentials",
        "network.allowedDomains": "network",
        "network.deniedDomains": "network",
        # Grant hosts outside allowedDomains, even under strictAllowlist.
        "network.allowRead": "network",
        "network.allowWrite": "network",
        "network.allowLocalBinding": "network",
        "network.allowUnixSockets": "network",
        "network.allowAllUnixSockets": "network",
        "network.tlsTerminate.excludeDomains": "credentials",
        "filesystem.denyRead": "filesystem",
        "filesystem.denyWrite": "filesystem",
        "filesystem.allowWrite": "filesystem",
    },
    "claude": {
        "permissions": "commands and filesystem rules",
        "sandbox.enabled": "posture",
        "sandbox.allowUnsandboxedCommands": "posture",
        "sandbox.failIfUnavailable": "posture",
        "sandbox.credentials": "credentials",
        "sandbox.filesystem": "filesystem",
        "sandbox.network.allowedDomains": "network",
        "sandbox.network.deniedDomains": "network",
        "sandbox.network.strictAllowlist": "network",
        "sandbox.network.allowLocalBinding": "network",
        "sandbox.network.allowUnixSockets": "network",
        "sandbox.network.allowAllUnixSockets": "network",
        "sandbox.network.tlsTerminate": "credentials",
    },
    "codex": {
        "default_permissions": "posture",
        "approval_policy": "posture",
        "approvals_reviewer": "posture",
        "allow_login_shell": "posture",
        "features.network_proxy": "network",
        "permissions": "filesystem and network",
        "shell_environment_policy.filters": "credentials",
    },
    "copilot": {
        "sandbox.enabled": "posture",
        "sandbox.allowBypass": "posture",
        # Also holds the posture key seatbelt.keychainAccess (fixed off).
        "sandbox.userPolicy": "filesystem and network",
        "sandbox.credentials": "credentials",
        "allowedUrls": "network",
        "deniedUrls": "network",
    },
}


def _srt_allowlist() -> frozenset[str]:
    entries = set()
    for section, keys in SRT_SCHEMA_KEYS.items():
        for key in keys:
            path = f"{section}.{key}" if section else key
            if key in ("network", "filesystem") and not section:
                continue  # sections, not leaves
            if path not in OWNED["srt"]:
                entries.add(path)
    return frozenset(entries)


# srt's termination CA settings (FR-038); excludeDomains stays derived. They
# take effect only with rendered termination: a tlsTerminate object alone
# would terminate every host.
SRT_TERMINATION_KEYS = frozenset(
    {
        "network.tlsTerminate.caCertPath",
        "network.tlsTerminate.caKeyPath",
        "network.tlsTerminate.extraCaCertPaths",
    }
)

ALLOWLISTS: dict[str, frozenset[str]] = {
    # filesystem.allowRead is additive: the srt target renders read.allow plus
    # this list, which keeps 4.x behaviour for migrated srt-only grants.
    "srt": (_srt_allowlist() - {"network.tlsTerminate"}) | SRT_TERMINATION_KEYS,
    # The 4.x pass-through keys without a core concept.
    "claude": frozenset(
        {
            "sandbox.network.allowMachLookup",
            "sandbox.network.httpProxyPort",
            "sandbox.network.socksProxyPort",
            "sandbox.enableWeakerNetworkIsolation",
            "sandbox.enableWeakerNestedSandbox",
            "sandbox.ignoreViolations",
        }
    ),
    "codex": frozenset(),
    "copilot": frozenset(),
}


def validate_extension(vendor: str, block: dict[str, Any], pointer: str = "") -> None:
    """Raise ValueError whose message starts with the JSON pointer of the bad key."""
    _walk(vendor, block, "", pointer or f"/extensions/{vendor}")


def entries(vendor: str, block: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """A validated block as {allowlisted dotted path: value}, for generators."""
    result: dict[str, Any] = {}
    for key, value in block.items():
        path = f"{prefix}.{key}" if prefix else key
        if path in ALLOWLISTS[vendor]:
            result[path] = value
        elif isinstance(value, dict):
            result.update(entries(vendor, value, path))
    return result


def _walk(vendor: str, block: Any, prefix: str, pointer: str) -> None:
    allowlist = ALLOWLISTS[vendor]
    owned = OWNED[vendor]
    for key, value in block.items():
        path = f"{prefix}.{key}" if prefix else key
        key_pointer = f"{pointer}/{key}"
        if path in allowlist:
            continue
        if path in owned:
            raise ValueError(
                f"{key_pointer}: owned by {owned[path]}; set it there, not here"
            )
        known = allowlist | owned.keys()
        if isinstance(value, dict) and any(e.startswith(f"{path}.") for e in known):
            _walk(vendor, value, path, key_pointer)
            continue
        raise ValueError(f"{key_pointer}: not on the {vendor} extension allowlist")
