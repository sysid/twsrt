"""Configuration models shared by the loader, the generators and the CLI."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SourceFragment:
    """One named canonical-source fragment."""

    name: str
    path: Path


@dataclass(frozen=True)
class Profile:
    """Named fragment selections, keyed by canonical source kind."""

    name: str
    extends: list[str] = field(default_factory=list)
    # Schema 2: fragment names of the one common schema (FR-070).
    fragments: list[str] = field(default_factory=list)


# The [targets] key whose presence configures each agent.
AGENT_TARGET_KEYS = {
    "srt": "srt_settings",
    "claude": "claude_settings",
    # Either key configures Copilot: flags-only stays supported (ADR 0009).
    "copilot": "copilot_output or copilot_settings",
    "codex": "codex_config",
    "copilot-jetbrains": "copilot_jetbrains_xml",
}


@dataclass
class AppConfig:
    # Schema 2: named fragments of the common schema (FR-070).
    fragments: dict[str, SourceFragment] = field(default_factory=dict)
    # Schema 2: the compiled policy written on every -w (FR-072).
    policy_output_path: Path | None = None
    # Schema 2: the srt target (FR-077); None = srt not configured.
    srt_settings_path: Path | None = None
    # Schema 2: [fidelity.accept] (U3).
    accept: Any = None
    # config.toml and every [sources] path as deny rules (absolute or ~/…),
    # captured at load: write-denied in every compile so an agent cannot
    # loosen the policy it runs under.
    policy_files: list[str] = field(default_factory=list)
    profiles: dict[str, Profile] = field(default_factory=dict)
    default_profile: str | None = None
    # Agent targets are opt-in: None = agent not configured ([targets] key unset).
    claude_settings_path: Path | None = None
    copilot_output_path: Path | None = None
    # Copilot CLI native sandbox: settings.json, independent of the flags file.
    copilot_settings_path: Path | None = None
    # One github-copilot.xml per JetBrains product and version; empty = unset.
    copilot_jetbrains_xml_paths: list[Path] = field(default_factory=list)
    codex_config_path: Path | None = None
    # None = escalation-rules generation disabled (codex_rules unset in config.toml)
    codex_rules_path: Path | None = None
    # Active credential features per target (FR-100); matrix defaults when empty.
    credential_features: dict[str, frozenset[str]] = field(default_factory=dict)

    def agent_target(self, agent: str) -> Path | None:
        """The agent's primary target; None means the agent is not configured."""
        return {
            "srt": self.srt_settings_path,
            "claude": self.claude_settings_path,
            "copilot": self.copilot_output_path or self.copilot_settings_path,
            "codex": self.codex_config_path,
            "copilot-jetbrains": next(iter(self.copilot_jetbrains_xml_paths), None),
        }[agent]

    def require_target(self, agent: str) -> Path:
        target = self.agent_target(agent)
        if target is None:
            raise ValueError(
                f"{agent} is not configured: set [targets].{AGENT_TARGET_KEYS[agent]} "
                "in config.toml"
            )
        return target


@dataclass
class DiffResult:
    agent: str
    missing: list[str]
    extra: list[str]
    matched: bool
