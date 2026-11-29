"""CopilotGenerator: translate the policy model into Copilot CLI flags and the
native sandbox in settings.json (ADR 0009)."""

import json
from pathlib import Path
from typing import Any

from twsrt.lib.capabilities import is_experimental, resolve_features
from twsrt.lib.copilot_sandbox import build_policy
from twsrt.lib.fidelity import Fidelity, Finding
from twsrt.lib.jsonc import read_json_object
from twsrt.lib.models import AppConfig, DiffResult
from twsrt.lib.policy import Policy
from twsrt.lib.srt import rendered_hosts

TARGET = "copilot"
# Top-level settings.json keys twsrt owns; every other key belongs to Copilot.
OWNED_SETTINGS_KEYS = ("sandbox", "allowedUrls", "deniedUrls")


class CopilotGenerator:
    @property
    def name(self) -> str:
        return TARGET

    def generate(self, policy: Policy, config: AppConfig) -> str:
        """Preview: the flag snippet and/or the owned settings.json fragment."""
        sections: list[str] = []
        settings_path = config.copilot_settings_path
        if settings_path is not None:
            owned = json.dumps(self.generate_settings(policy, config), indent=2)
            sections.append(
                f"--- settings: {settings_path} (managed keys) ---\n{owned}"
            )
        # A bare config (no target) keeps the historic flags-only behaviour.
        if config.copilot_output_path is not None or settings_path is None:
            sections.append(self.generate_flags(policy, config))
        return "\n".join(sections)

    def generate_settings(self, policy: Policy, config: AppConfig) -> dict[str, Any]:
        """The owned settings.json keys; fixed values per ADR 0009 decision 3."""
        sandbox, _ = build_policy(policy, config, TARGET)
        section: dict[str, Any] = {
            "enabled": True,
            "allowBypass": False,
            "addCurrentWorkingDirectory": sandbox.add_cwd,
            "allowDevToolAccess": True,
            "sandboxMcpServers": True,
            "sandboxLspServers": True,
            "sandboxExtensions": True,
            "auth": {"git": True, "gh": True},
            "userPolicy": {
                "filesystem": {
                    "readwritePaths": sandbox.readwrite,
                    "readonlyPaths": sandbox.readonly,
                    "deniedPaths": sandbox.denied,
                },
                "network": {
                    "allowOutbound": sandbox.allow_outbound,
                    "allowLocalNetwork": sandbox.allow_local_network,
                    "allowedHosts": sandbox.allowed_hosts,
                    "blockedHosts": sandbox.blocked_hosts,
                },
                "seatbelt": {"keychainAccess": False},
            },
        }
        masked = _credentials(policy, config)[0]
        if masked:
            # FR-133: Copilot substitutes the value at its inject hosts itself.
            section["credentials"] = {
                "envVars": {
                    c.name: {"injectHosts": list(c.inject_hosts)} for c in masked
                }
            }
        return {
            "sandbox": section,
            "allowedUrls": sandbox.allowed_urls,
            "deniedUrls": sandbox.denied_urls,
        }

    def render_write_files(self, policy: Policy, config: AppConfig) -> dict[Path, str]:
        """The flags file and settings.json, each only when configured."""
        files: dict[Path, str] = {}
        if config.copilot_output_path is not None:
            files[config.copilot_output_path] = (
                self.generate_flags(policy, config) + "\n"
            )
        files.update(self.render_settings(policy, config))
        return files

    def render_settings(self, policy: Policy, config: AppConfig) -> dict[Path, str]:
        """settings.json with the owned keys replaced; {} when not configured."""
        target = config.copilot_settings_path
        if target is None:
            return {}
        document = read_json_object(target)
        document.update(self.generate_settings(policy, config))
        return {target: json.dumps(document, indent=2) + "\n"}

    def generate_flags(self, policy: Policy, config: AppConfig) -> str:
        """Copilot CLI launch flags, in the 4.x order plus --secret-env-vars."""
        flags: list[str] = []
        if policy.filesystem.write_allow:
            flags += [
                "--allow-tool 'shell'",
                "--allow-tool 'read'",
                "--allow-tool 'edit'",
                "--allow-tool 'write'",
            ]
        # With managed settings.json the URL rules live there (allowedUrls /
        # deniedUrls); repeating them as flags would be a second source.
        if config.copilot_settings_path is None:
            allowed = policy.network.allow if policy.network.mode == "allowlist" else ()
            flags += [f"--allow-url '{h}'" for h in rendered_hosts(allowed)]
            flags += [f"--deny-url '{h}'" for h in rendered_hosts(policy.network.deny)]
        # ask has no flag form: mapped to --deny-tool (lossy-safe).
        flags += [f"--deny-tool 'shell({c})'" for c in policy.commands.ask]
        flags += [f"--deny-tool 'shell({c})'" for c in policy.commands.deny]
        denied = _credentials(policy, config)[1]
        if denied:
            flags.append(f"--secret-env-vars={','.join(denied)}")
        return "\n".join(f"{flag} \\" for flag in flags)

    def findings(self, policy: Policy, config: AppConfig) -> list[Finding]:
        findings: list[Finding] = []
        if config.copilot_settings_path is not None:
            findings += build_policy(policy, config, TARGET)[1]
        flags_file = config.copilot_output_path is not None or (
            config.copilot_settings_path is None
        )
        for command in (*policy.commands.deny, *policy.commands.ask):
            if not flags_file:
                findings.append(
                    _finding(
                        "command-rules-missing",
                        Fidelity.LOSSY_UNSAFE,
                        command,
                        f"Copilot CLI Bash rule {command!r} is not enforced without "
                        "[targets].copilot_output (the --deny-tool flags file)",
                    )
                )
            elif command in policy.commands.ask:
                findings.append(
                    _finding(
                        "command-ask-as-deny",
                        Fidelity.LOSSY_SAFE,
                        command,
                        f"Bash ask rule {command!r} mapped to --deny-tool for copilot "
                        "(no ask equivalent)",
                    )
                )
        for command in policy.commands.allow:
            findings.append(
                _finding(
                    "command-allow-skipped",
                    Fidelity.LOSSY_SAFE,
                    command,
                    "Copilot prompts for it as before; allow rules are not emitted",
                )
            )
        findings += _credentials(policy, config)[2]
        return findings

    def compatibility_warnings(self, policy: Policy, config: AppConfig) -> list[str]:
        """Masking set by hand in settings.json that -w replaces (FR-134)."""
        target = config.copilot_settings_path
        if target is None or not target.exists():
            return []
        existing = read_json_object(target).get("sandbox", {})
        hand_set = existing.get("credentials", {}) if isinstance(existing, dict) else {}
        names = (
            set(hand_set.get("envVars", {})) if isinstance(hand_set, dict) else set()
        )
        masked = {c.name for c in _credentials(policy, config)[0]}
        dropped = sorted(names - masked)
        if not dropped:
            return []
        return [
            f"{target}: sandbox.credentials.envVars lists {', '.join(dropped)}, which "
            "the policy does not mask; -w removes them. Declare them under "
            "credentials to keep them masked"
        ]

    def diff(self, policy: Policy, target: Path, config: AppConfig) -> DiffResult:
        """Compare the flags file (target) and the owned settings.json keys.

        With only copilot_settings configured, target is settings.json itself
        and no flags comparison happens.
        """
        missing: list[str] = []
        extra: list[str] = []
        if (
            config.copilot_output_path is not None
            or config.copilot_settings_path is None
        ):
            generated_text = self.generate_flags(policy, config)
            gen_lines = {
                line.strip().rstrip(" \\")
                for line in generated_text.strip().split("\n")
                if line.strip()
            }
            ext_lines = {
                line.strip().rstrip(" \\")
                for line in target.read_text().strip().split("\n")
                if line.strip()
            }
            missing += sorted(gen_lines - ext_lines)
            extra += sorted(ext_lines - gen_lines)

        settings_path = config.copilot_settings_path
        if settings_path is not None:
            existing = read_json_object(settings_path)
            for key, expected in self.generate_settings(policy, config).items():
                if existing.get(key) != expected:
                    missing.append(f"settings:{key}")
                    if key in existing:
                        extra.append(f"settings:{key}")

        return DiffResult(
            agent=self.name,
            missing=missing,
            extra=extra,
            matched=len(missing) == 0 and len(extra) == 0,
        )


def _credentials(policy: Policy, config: AppConfig) -> tuple[list, list[str], list]:
    """(masked credentials, denied names, findings) for Copilot CLI."""
    features = config.credential_features.get(TARGET, resolve_features(TARGET, None))
    flags_file = config.copilot_output_path is not None
    masked = []
    denied: list[str] = []
    findings: list[Finding] = []
    for credential in policy.credentials:
        if credential.mode == "mask" and "mask" in features:
            masked.append(credential)
            continue
        if "deny" in features and flags_file:
            denied.append(credential.name)
            if credential.mode == "mask":
                findings.append(
                    _finding(
                        "credential-mask-as-deny",
                        Fidelity.LOSSY_SAFE,
                        credential.name,
                        "mask is not active for Copilot; the variable is removed "
                        "instead",
                    )
                )
        else:
            reason = (
                "no [targets].copilot_output carries --secret-env-vars"
                if "deny" in features
                else "no active credential feature removes or masks it"
            )
            findings.append(
                _finding(
                    "credential-visible",
                    Fidelity.LOSSY_UNSAFE,
                    credential.name,
                    f"{reason} for Copilot CLI; the variable stays visible",
                )
            )
    if masked and is_experimental(TARGET, "mask"):
        findings.append(
            _finding(
                "credential-injection-unproven",
                Fidelity.APPROX,
                "mask",
                "Copilot mask is experimental: substitution at inject hosts is "
                "unproven (SC-006)",
            )
        )
    return masked, sorted(denied), findings


def _finding(code: str, fidelity: Fidelity, rule: str, message: str) -> Finding:
    return Finding(TARGET, code, fidelity, rule, message)
