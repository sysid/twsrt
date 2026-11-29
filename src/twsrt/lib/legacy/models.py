"""The 4.x configuration model, read only by `twsrt migrate` (design MD7)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from twsrt.lib.models import AppConfig, SourceFragment


@dataclass(frozen=True)
class CanonicalSource:
    """A 4.x source kind (srt or bash), its compiled output and fragments."""

    name: str
    output_path: Path
    fragments: dict[str, SourceFragment]


@dataclass(frozen=True)
class LegacyProfile:
    """A 4.x profile: fragment names per source kind."""

    name: str
    extends: list[str] = field(default_factory=list)
    selections: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class LegacyConfig:
    """A loaded 4.x config.toml: source kinds, profiles and the target paths."""

    sources: dict[str, CanonicalSource]
    profiles: dict[str, LegacyProfile]
    default_profile: str
    policy_files: list[str]
    # The [targets] paths, in the schema-2 model (4.x had no srt target).
    targets: AppConfig = field(default_factory=AppConfig)
