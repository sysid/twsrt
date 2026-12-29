"""ClaudeGenerator: translate the policy model into Claude Code settings.json."""

from __future__ import annotations

import json
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

from twsrt.lib.capabilities import resolve_features
from twsrt.lib.extensions import ALLOWLISTS, entries
from twsrt.lib.fidelity import (
    SRT_KEYCHAIN_READABLE_WARNING,
    SRT_NESTED_GIT_HOOKS_WARNING,
    Fidelity,
    Finding,
)
from twsrt.lib.jsonc import read_json_object
from twsrt.lib.models import AppConfig, DiffResult
from twsrt.lib.policy import Policy
from twsrt.lib.srt import derive_termination, rendered_hosts

TARGET = "claude"

# sandbox.filesystem path lists twsrt keeps empty; see ADR 0002.
_MANAGED_PATH_LISTS = ("denyRead", "denyWrite", "allowWrite")

# ADR 0010: the same posture for every profile. Claude treats an absent
# `enabled` as off, allows unsandboxed retries by default, and runs commands
# unsandboxed when the sandbox cannot start unless failIfUnavailable is set.
_FIXED_POSTURE = {
    "enabled": True,
    "allowUnsandboxedCommands": False,
    "failIfUnavailable": True,
}
# Without strictAllowlist Claude hands a host outside allowedDomains to the
# permission mode (bypass mode allows it); srt denies it.
_FIXED_NETWORK_POSTURE = {"strictAllowlist": True}

# Every settings key twsrt owns besides the permission lists, as a dotted path
# from the settings root (FR-036, FR-121, FR-125): written when the policy
# needs it, removed when it does not, compared by diff. Keys meant to stay
# hand-managed (excludedCommands, autoAllowBashIfSandboxed) are not here.
_OWNED_PATHS: tuple[str, ...] = (
    *(f"sandbox.{key}" for key in _FIXED_POSTURE),
    *(f"sandbox.network.{key}" for key in _FIXED_NETWORK_POSTURE),
    "sandbox.network.allowedDomains",
    "sandbox.network.deniedDomains",
    "sandbox.network.allowLocalBinding",
    "sandbox.network.allowUnixSockets",
    "sandbox.network.allowAllUnixSockets",
    "sandbox.network.tlsTerminate",
    *(f"sandbox.filesystem.{key}" for key in _MANAGED_PATH_LISTS),
    "sandbox.filesystem.allowRead",
    # Never written: true drops every filesystem rule, so a merge removes it.
    "sandbox.filesystem.disabled",
    "sandbox.credentials.envVars",
    "permissions.blockReadsOutsideWorkingDirectories",
    *sorted(ALLOWLISTS["claude"]),
)
# Owned paths diff compares as sets with their own labels.
_SET_COMPARED = {
    "sandbox.network.allowedDomains": "network",
    "sandbox.network.deniedDomains": "network.denied",
}


class ClaudeGenerator:
    @property
    def name(self) -> str:
        return TARGET

    def generate(self, policy: Policy, config: AppConfig) -> str:
        """Claude Code permission and sandbox sections as a JSON string."""
        return json.dumps(self._translate(policy, config)[0], indent=2)

    def findings(self, policy: Policy, config: AppConfig) -> list[Finding]:
        return self._translate(policy, config)[1]

    def _translate(
        self, policy: Policy, config: AppConfig
    ) -> tuple[dict[str, Any], list[Finding]]:
        findings: list[Finding] = [
            _finding(
                "posture-unconfined-tools",
                Fidelity.UNSUPPORTED,
                "posture",
                "MCP servers and hooks run outside the OS sandbox",
            ),
            # Unconditional: Claude Code always writes the launch directory,
            # whose own repository keeps submodules, commondir and
            # core.hooksPath open even where its engine protects the rest.
            _finding(
                "posture-nested-git-hooks",
                Fidelity.UNSUPPORTED,
                "posture",
                SRT_NESTED_GIT_HOOKS_WARNING,
            ),
        ]
        # macOS only: the Seatbelt profile's keychain-service lookup; on Linux
        # Claude Code runs under bubblewrap, which has no such rule.
        if sys.platform == "darwin":
            findings.append(
                _finding(
                    "posture-keychain-readable",
                    Fidelity.UNSUPPORTED,
                    "posture",
                    SRT_KEYCHAIN_READABLE_WARNING,
                )
            )
        permissions: dict[str, Any] = {"deny": [], "allow": [], "ask": []}
        sandbox: dict[str, Any] = {}
        _filesystem(policy, permissions, sandbox, findings)
        _network(policy, permissions, sandbox, findings)
        _commands(policy, permissions, findings)
        _credentials(policy, _features(config), sandbox, findings)
        sandbox.update(_FIXED_POSTURE)
        sandbox["network"].update(_FIXED_NETWORK_POSTURE)
        # denyRead also arrives as an implied write deny, so Edit(path) is
        # emitted twice; keep the first occurrence.
        permissions["deny"] = list(dict.fromkeys(permissions["deny"]))
        permissions["allow"] = list(dict.fromkeys(permissions["allow"]))
        document: dict[str, Any] = {"permissions": permissions, "sandbox": sandbox}
        for path, value in entries(TARGET, policy.extensions.get(TARGET, {})).items():
            _set_path(document, path, deepcopy(value))
        return document, findings

    def render_write_files(self, policy: Policy, config: AppConfig) -> dict[Path, str]:
        """settings.json with the owned sections merged in (ADR 0010)."""
        target = config.require_target(TARGET)
        document = selective_merge(target, json.loads(self.generate(policy, config)))
        return {target: json.dumps(document, indent=2) + "\n"}

    def compatibility_warnings(self, policy: Policy, config: AppConfig) -> list[str]:
        """Hand-denied hosts the merge drops: losing a deny widens egress."""
        target = config.claude_settings_path
        if target is None or not target.exists():
            return []
        network = _read_settings(target).get("sandbox", {}).get("network", {})
        policy_denied = set(rendered_hosts(policy.network.deny))
        dropped = sorted(set(network.get("deniedDomains", [])) - policy_denied)
        if not dropped:
            return []
        return [
            f"{target}: sandbox.network.deniedDomains lists {len(dropped)} "
            "host(s) the policy does not deny; the merge removes them: "
            + ", ".join(dropped)
            + ". Add them to network.deny to keep them denied"
        ]

    def diff(self, policy: Policy, target: Path, config: AppConfig) -> DiffResult:
        """Compare generated config against existing Claude settings.json."""
        generated = json.loads(self.generate(policy, config))
        existing = _read_settings(target)

        missing: list[str] = []
        extra: list[str] = []

        for section in ("deny", "ask", "allow"):
            gen_set = set(generated["permissions"].get(section, []))
            ext_set = set(existing.get("permissions", {}).get(section, []))
            if section == "allow":
                # Only compare twsrt-owned allows (others are unmanaged)
                gen_set = {e for e in gen_set if _is_managed_allow(e)}
                ext_set = {e for e in ext_set if _is_managed_allow(e)}
            missing.extend(gen_set - ext_set)
            extra.extend(ext_set - gen_set)

        for path in _OWNED_PATHS:
            gen_val = _get_path(generated, path)
            ext_val = _get_path(existing, path)
            if path in _SET_COMPARED:
                label = _SET_COMPARED[path]
                missing.extend(
                    f"{label}:{d}" for d in set(gen_val or []) - set(ext_val or [])
                )
                extra.extend(
                    f"{label}:{d}" for d in set(ext_val or []) - set(gen_val or [])
                )
            elif path == "sandbox.credentials.envVars":
                # An absent key and an empty list are equal (FR-122).
                gen_entries = _credential_entries(gen_val)
                ext_entries = _credential_entries(ext_val)
                missing.extend(
                    gen_entries[k] for k in gen_entries.keys() - ext_entries.keys()
                )
                extra.extend(
                    ext_entries[k] for k in ext_entries.keys() - gen_entries.keys()
                )
            elif gen_val != ext_val:
                label = _config_label(path)
                if ext_val is None:
                    missing.append(label)
                elif gen_val is None:
                    extra.append(label)
                else:
                    missing.append(label)
                    extra.append(label)

        return DiffResult(
            agent=self.name,
            missing=sorted(missing),
            extra=sorted(extra),
            matched=not missing and not extra,
        )


def _features(config: AppConfig) -> frozenset[str]:
    if TARGET in config.credential_features:
        return config.credential_features[TARGET]
    return resolve_features(TARGET, None)


def _filesystem(
    policy: Policy,
    permissions: dict[str, Any],
    sandbox: dict[str, Any],
    findings: list[Finding],
) -> None:
    fs = policy.filesystem
    for rule in fs.read_deny:
        # Read deny: deny reading and editing. Edit(path) is the only editing
        # rule Claude Code's file permission checks match; it covers every
        # file-editing tool. /** only for directories.
        pattern = _rule_pattern(rule.text)
        for tool in ("Read", "Edit"):
            permissions["deny"].append(f"{tool}({pattern})")
            if _is_directory_pattern(rule.text):
                permissions["deny"].append(f"{tool}({pattern.rstrip('/')}/**)")
    for rule in fs.write_deny:
        permissions["deny"].append(f"Edit({_rule_pattern(rule.text)})")
    for rule in fs.write_allow:
        # ADR 0002: write grants are Edit allow rules. Claude folds them into
        # the sandbox write grant and anchors relative entries at the launch
        # cwd, like srt; a raw sandbox.filesystem.allowWrite entry would anchor
        # at the settings-file root (~/.claude). Side effect: Claude's edit
        # tools no longer prompt there.
        pattern = _rule_pattern(rule.text)
        permissions["allow"].append(f"Edit({pattern})")
        if _is_directory_pattern(rule.text):
            permissions["allow"].append(f"Edit({pattern.rstrip('/')}/**)")

    # The path lists are managed-empty (ADR 0002): every path above already
    # reaches the OS sandbox through the permission rules. Emitting both
    # routes once pushed the Seatbelt profile past ARG_MAX (E2BIG, bkmr 3671).
    filesystem: dict[str, Any] = {key: [] for key in _MANAGED_PATH_LISTS}
    allow_read = []
    for rule in fs.read_allow:
        if rule.anchor == "relative":
            # sandbox.filesystem anchors relative entries at the settings-file
            # root, not the launch directory (ADR 0002).
            findings.append(
                _finding(
                    "path-relative-dropped",
                    Fidelity.LOSSY_SAFE,
                    rule.text,
                    "Claude anchors sandbox.filesystem.allowRead at the settings "
                    "file, not the launch directory; the grant is dropped",
                )
            )
        else:
            allow_read.append(_rule_pattern(rule.text))
    if allow_read:
        filesystem["allowRead"] = allow_read
    sandbox["filesystem"] = filesystem
    if fs.read_default == "deny":
        permissions["blockReadsOutsideWorkingDirectories"] = True
        findings.append(
            _finding(
                "read-default-workdir",
                Fidelity.APPROX,
                "filesystem.read.default",
                "Claude blocks reads outside its working directories; "
                "read.allow reopens paths through sandbox.filesystem.allowRead. "
                "Sandboxed commands escape the block when the start directory's "
                "path holds `*`, `?` or `[`: start Claude in a directory without "
                "these characters. allowManagedReadPathsOnly in managed settings, "
                "or a disabled filesystem sandbox, also lifts the block for commands.",
            )
        )


def _network(
    policy: Policy,
    permissions: dict[str, Any],
    sandbox: dict[str, Any],
    findings: list[Finding],
) -> None:
    network = policy.network
    for rule in network.allow:
        if rule.form == "cidr":
            findings.append(
                _finding(
                    "cidr-allow-dropped",
                    Fidelity.LOSSY_SAFE,
                    rule.text,
                    "Claude allows domains, not address ranges; the range is not allowed",
                )
            )
    for rule in network.deny:
        if rule.form == "cidr":
            findings.append(
                _finding(
                    "cidr-deny-dropped",
                    Fidelity.LOSSY_UNSAFE,
                    rule.text,
                    "Claude denies domains, not address ranges; the range is not denied",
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
    # mode off: strictAllowlist with an empty list (FR-041); compile
    # guarantees no allow entry then (FR-092).
    allowed = rendered_hosts(network.allow) if network.mode == "allowlist" else []
    denied = rendered_hosts(network.deny)
    permissions["allow"].extend(f"WebFetch(domain:{host})" for host in allowed)
    # The WebFetch deny covers the in-process tool; deniedDomains covers
    # commands, where it beats a wildcard allow.
    permissions["deny"].extend(f"WebFetch(domain:{host})" for host in denied)
    section: dict[str, Any] = {"allowedDomains": allowed, "deniedDomains": denied}
    if network.local_binding:
        section["allowLocalBinding"] = True
        findings.append(
            _finding(
                "local-binding-macos-only",
                Fidelity.APPROX,
                "network.localBinding",
                "Claude applies allowLocalBinding on macOS only; Linux ignores it",
            )
        )
    if network.unix_sockets:
        section["allowUnixSockets"] = list(network.unix_sockets)
    if network.all_unix_sockets:
        section["allowAllUnixSockets"] = True
    if network.unix_sockets or network.all_unix_sockets:
        findings.append(
            _finding(
                "unix-socket-platform",
                Fidelity.APPROX,
                "network.unixSockets",
                "Claude honours socket paths on macOS; Linux allows all or none",
            )
        )
    sandbox["network"] = section


def _commands(
    policy: Policy, permissions: dict[str, Any], findings: list[Finding]
) -> None:
    for command in policy.commands.deny:
        permissions["deny"].extend((f"Bash({command})", f"Bash({command} *)"))
    for command in policy.commands.ask:
        permissions["ask"].extend((f"Bash({command})", f"Bash({command} *)"))
    for command in policy.commands.allow:
        findings.append(
            _finding(
                "command-allow-skipped",
                Fidelity.LOSSY_SAFE,
                command,
                "Claude prompts for it as before; allow rules are not emitted",
            )
        )


def _credentials(
    policy: Policy,
    features: frozenset[str],
    sandbox: dict[str, Any],
    findings: list[Finding],
) -> None:
    rendered: list[dict[str, Any]] = []
    inject_hosts: set[str] = set()
    for credential in policy.credentials:
        if credential.mode == "mask" and "mask" in features:
            rendered.append(
                {
                    "name": credential.name,
                    "mode": "mask",
                    "injectHosts": list(credential.inject_hosts),
                }
            )
            inject_hosts.update(credential.inject_hosts)
        elif "deny" in features:
            rendered.append({"name": credential.name, "mode": "deny"})
            if credential.mode == "mask":
                findings.append(
                    _finding(
                        "credential-mask-as-deny",
                        Fidelity.LOSSY_SAFE,
                        credential.name,
                        "mask is not active for Claude; the variable is removed instead",
                    )
                )
        else:
            findings.append(
                _finding(
                    "credential-visible",
                    Fidelity.LOSSY_UNSAFE,
                    credential.name,
                    "no active credential feature removes or masks it for Claude",
                )
            )
    if rendered:
        sandbox["credentials"] = {"envVars": rendered}
    if not inject_hosts:
        return
    if "tls-terminate" in features:
        termination = derive_termination(policy.network.allow, inject_hosts)
        sandbox["network"]["tlsTerminate"] = {
            "excludeDomains": termination.exclude_domains
        }
        findings.append(
            _finding(
                "credential-tls-scope-dropped",
                Fidelity.APPROX,
                "tlsTerminate",
                "Claude Code 2.1.358 honors excludeDomains, versions up to 2.1.332 "
                "drop it and terminate every allowed host; terminated hosts are "
                "dialed directly, bypassing HTTPS_PROXY",
            )
        )
    else:
        findings.append(
            _finding(
                "credential-terminates-all",
                Fidelity.APPROX,
                "mask",
                "tls-terminate is not active for Claude; the engine terminates TLS "
                "for every allowed host",
            )
        )


def _rule_pattern(pattern: str) -> str:
    """Anchor absolute paths at the filesystem root for Claude rule syntax.

    In Claude Code permission rules a single leading '/' anchors at the
    settings source, not the filesystem root — 'Edit(/etc/hosts)' silently
    matches nothing absolute. '//' is the documented absolute-path anchor.
    """
    if pattern.startswith("/") and not pattern.startswith("//"):
        return "/" + pattern
    return pattern


def _is_directory_pattern(pattern: str) -> bool:
    """Determine if a deny pattern refers to a directory (needs /** expansion).

    Glob patterns (containing * or ?) are treated as-is (no expansion).
    Concrete paths are checked on the filesystem; unknown or inaccessible
    paths default to directory (safer — more restrictive).
    """
    if "*" in pattern or "?" in pattern:
        return False
    if not pattern.startswith(("/", "~")):
        # Relative entries anchor at the agent's launch cwd, unknown here:
        # stat'ing them against twsrt's own cwd would be meaningless.
        return True
    try:
        expanded = Path(pattern).expanduser()
        if expanded.is_file():
            return False
    except OSError:
        pass
    # Unknown, inaccessible, or directory → assume directory (safer default)
    return True


def _is_webfetch_entry(entry: str) -> bool:
    """Check if an allow entry is a WebFetch(domain:...) entry managed by twsrt."""
    return entry.startswith("WebFetch(domain:")


def _is_managed_allow(entry: str) -> bool:
    """Allow entries twsrt owns in its target and replaces on every write.

    Edit(...) is owned because generated grants must disappear when a path
    leaves the policy (ADR 0002). Claude records "don't ask again" approvals in
    .claude/settings.local.json, not in the user file twsrt writes.
    """
    return _is_webfetch_entry(entry) or entry.startswith("Edit(")


def _config_label(path: str) -> str:
    """Diff label of an owned key: `<family>.config:<key>`."""
    for prefix, family in (
        ("sandbox.network.", "network"),
        ("sandbox.filesystem.", "filesystem"),
        ("sandbox.", "sandbox"),
        ("permissions.", "permissions"),
    ):
        if path.startswith(prefix):
            return f"{family}.config:{path.removeprefix(prefix)}"
    return f"config:{path}"


def _credential_entries(value: Any) -> dict[str, str]:
    """{entry identity: diff label} of a credentials.envVars list."""
    result = {}
    for entry in value or []:
        identity = json.dumps(entry, sort_keys=True)
        name = entry.get("name") if isinstance(entry, dict) else entry
        result[identity] = f"credentials:{name}"
    return result


def _get_path(document: dict[str, Any], path: str) -> Any:
    node: Any = document
    for key in path.split("."):
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def _set_path(document: dict[str, Any], path: str, value: Any) -> None:
    *parents, key = path.split(".")
    node = document
    for parent in parents:
        node = node.setdefault(parent, {})
    node[key] = value


def _pop_path(document: dict[str, Any], path: str) -> None:
    *parents, key = path.split(".")
    node: Any = document
    for parent in parents:
        if not isinstance(node, dict) or parent not in node:
            return
        node = node[parent]
    if isinstance(node, dict):
        node.pop(key, None)


def _read_settings(target: Path) -> dict[str, Any]:
    """The existing settings.json, with every section twsrt reads well-formed."""
    settings = read_json_object(target)

    def section(parent: dict[str, Any], key: str, where: str) -> dict[str, Any]:
        value = parent.get(key, {})
        if not isinstance(value, dict):
            raise ValueError(f"{target}: {where} must be an object")
        return value

    def require_strings(parent: dict[str, Any], key: str, where: str) -> None:
        value = parent.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError(f"{target}: {where} must be a list of strings")

    permissions = section(settings, "permissions", "permissions")
    for key in ("allow", "ask", "deny"):
        require_strings(permissions, key, f"permissions.{key}")
    sandbox = section(settings, "sandbox", "sandbox")
    network = section(sandbox, "network", "sandbox.network")
    for key in ("allowedDomains", "deniedDomains"):
        require_strings(network, key, f"sandbox.network.{key}")
    section(sandbox, "filesystem", "sandbox.filesystem")
    section(sandbox, "credentials", "sandbox.credentials")
    return settings


def selective_merge(target: Path, generated: dict) -> dict:
    """Merge generated permissions into existing settings.json, if there is one.

    Selective merge rules:
    - permissions.deny: fully replaced
    - permissions.ask: fully replaced
    - permissions.allow: Edit(...) and WebFetch(domain:...) entries replaced;
      blanket allows, mcp__ allows, and project-specific allows preserved
    - every owned key (_OWNED_PATHS): replaced, and removed when the policy no
      longer sets it, so another profile's loosening cannot survive
    - everything else, including other keys under sandbox, sandbox.network,
      sandbox.filesystem and sandbox.credentials: preserved
    """
    existing = _read_settings(target)

    permissions = existing.setdefault("permissions", {})
    permissions["deny"] = generated["permissions"]["deny"]
    permissions["ask"] = generated["permissions"]["ask"]
    existing_allow = permissions.get("allow", [])
    preserved = [e for e in existing_allow if not _is_managed_allow(e)]
    permissions["allow"] = preserved + generated["permissions"].get("allow", [])

    existing.setdefault("sandbox", {})
    for path in _OWNED_PATHS:
        value = _get_path(generated, path)
        _pop_path(existing, path)
        if value is not None:
            _set_path(existing, path, value)
    credentials = existing["sandbox"].get("credentials")
    if credentials == {}:
        del existing["sandbox"]["credentials"]
    return existing


def _finding(code: str, fidelity: Fidelity, rule: str, message: str) -> Finding:
    return Finding(TARGET, code, fidelity, rule, message)
