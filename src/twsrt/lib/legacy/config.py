"""TOML configuration loading and validation for twsrt."""

from __future__ import annotations

import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from twsrt.lib.config import (
    TARGET_FIELDS,
    apply_target_paths,
    policy_files,
    reject_cycles,
    reject_unknown_keys as _reject_unknown_keys,
    require_table as _require_table,
    resolve_path as _resolve_path,
    string_list,
    validate_profile_name,
)
from twsrt.lib.models import (
    AppConfig,
    CanonicalSource,
    Profile,
    SourceFragment,
)

SCHEMA_VERSION = 1
SOURCE_KINDS = ("srt", "bash")
# srt is the sandbox itself. bash is optional: without it no command rules
# exist and every bash code path is skipped.
REQUIRED_SOURCE_KINDS = ("srt",)
# Canonical output file names: next to config.toml when [sources.<kind>].output
# is omitted, and inside ./.twsrt/<profile>/ under `generate --project`.
DEFAULT_OUTPUT_NAMES = {"srt": "srt-settings.json", "bash": "bash-rules.json"}


_TOP_LEVEL_KEYS = (
    "schema_version",
    "default_profile",
    "sources",
    "profiles",
    "targets",
)


def source_kind_error(kind: str, configured: Iterable[str]) -> str:
    """Why *kind* cannot be used: it is not a source kind at all.

    A known but unconfigured kind is not an error: the CLI reports it as Info.
    """
    available = ", ".join(sorted(configured))
    return f"Unknown source kind {kind!r}; available: {available}"


def load_config(config_path: Path) -> AppConfig:
    """Load and validate the canonical twsrt configuration."""
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    try:
        with open(config_path, "rb") as file:
            data = tomllib.load(file)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Invalid TOML in {config_path}: {exc}") from exc

    raw_sources = _require_table(data.get("sources", {}), "sources")
    if any(isinstance(value, str) for value in raw_sources.values()):
        raise ValueError(
            "The legacy [sources] path schema is not supported. Replace "
            "`sources.srt = ...` with `[sources.srt]`, `output = ...`, and "
            "`[sources.srt.fragments.<name>] path = ...`."
        )

    schema_version = data.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported schema_version {schema_version!r}; expected {SCHEMA_VERSION}"
        )

    _reject_unknown_keys(data, _TOP_LEVEL_KEYS, config_path.name)

    base_dir = config_path.parent
    sources = _build_sources(raw_sources, base_dir)
    profiles = _build_profiles(data.get("profiles", {}), sources)
    default_profile = data.get("default_profile")
    if not isinstance(default_profile, str) or not default_profile:
        raise ValueError("default_profile must name a configured profile")
    if default_profile not in profiles:
        raise ValueError(
            f"default_profile refers to unknown profile {default_profile!r}"
        )
    _validate_profiles(profiles, sources)

    targets = _require_table(data.get("targets", {}), "targets")
    config = AppConfig(
        sources=sources,
        policy_files=_policy_files(config_path, sources),
        profiles=profiles,
        default_profile=default_profile,
    )
    # These fields remain the agent-generation target model. Canonical-source
    # orchestration consumes config.sources instead of these compatibility
    # accessors.
    config.srt_path = sources["srt"].output_path
    if "bash" in sources:
        config.bash_rules_path = sources["bash"].output_path
    # 4.x has no srt target: srt is the [sources.srt] output.
    apply_target_paths(
        config,
        targets,
        base_dir,
        {k: v for k, v in TARGET_FIELDS.items() if k != "srt_settings"},
    )
    return config


def _build_sources(raw: dict[str, Any], base_dir: Path) -> dict[str, CanonicalSource]:
    if not raw:
        raise ValueError("At least one canonical source must be configured")

    sources: dict[str, CanonicalSource] = {}
    output_owners: dict[Path, str] = {}
    for kind, blob in raw.items():
        if kind not in SOURCE_KINDS:
            raise ValueError(
                f"unknown canonical source kind {kind!r}; available: "
                f"{', '.join(SOURCE_KINDS)}"
            )
        blob = _require_table(blob, f"sources.{kind}")
        _reject_unknown_keys(blob, ["output", "fragments"], f"sources.{kind}")
        output_path = _resolve_path(
            blob.get("output", DEFAULT_OUTPUT_NAMES[kind]), base_dir
        )
        if output_path in output_owners:
            raise ValueError(
                f"sources.{kind} and sources.{output_owners[output_path]} use the "
                f"same output path: {output_path}"
            )
        output_owners[output_path] = kind

        raw_fragments = _require_table(
            blob.get("fragments", {}), f"sources.{kind}.fragments"
        )
        if not raw_fragments:
            raise ValueError(f"sources.{kind} must define at least one fragment")
        fragments: dict[str, SourceFragment] = {}
        for name, fragment_blob in raw_fragments.items():
            if not isinstance(fragment_blob, dict) or "path" not in fragment_blob:
                raise ValueError(f"sources.{kind}.fragments.{name}.path is required")
            _reject_unknown_keys(
                fragment_blob, ["path"], f"sources.{kind}.fragments.{name}"
            )
            path = _resolve_path(fragment_blob["path"], base_dir)
            if path.suffix != ".jsonc":
                raise ValueError(
                    f"sources.{kind}.fragments.{name}.path must end in .jsonc: {path}"
                )
            if path == output_path:
                raise ValueError(
                    f"sources.{kind}.fragments.{name} must not overwrite its output"
                )
            fragments[name] = SourceFragment(name=name, path=path)
        sources[kind] = CanonicalSource(
            name=kind,
            output_path=output_path,
            fragments=fragments,
        )

    missing = [kind for kind in REQUIRED_SOURCE_KINDS if kind not in sources]
    if missing:
        raise ValueError(f"Missing canonical source kind(s): {', '.join(missing)}")
    return sources


def _policy_files(config_path: Path, sources: dict[str, CanonicalSource]) -> list[str]:
    """config.toml plus every [sources] output and fragment path, as rules."""
    paths = [config_path]
    for source in sources.values():
        paths.append(source.output_path)
        paths.extend(fragment.path for fragment in source.fragments.values())
    return policy_files(paths)


def _build_profiles(
    raw: Any, sources: dict[str, CanonicalSource]
) -> dict[str, Profile]:
    raw = _require_table(raw, "profiles")
    if not raw:
        raise ValueError("At least one profile must be configured")
    profiles: dict[str, Profile] = {}
    directory_owners: dict[str, str] = {}
    for name, blob in raw.items():
        validate_profile_name(name, directory_owners)
        profile_blob = _require_table(blob, f"profiles.{name}")
        unconfigured = set(profile_blob) & (set(SOURCE_KINDS) - set(sources))
        if unconfigured:
            kind = min(unconfigured)
            raise ValueError(
                f"profiles.{name}: source kind {kind!r} not configured; add "
                f"[sources.{kind}] or remove profiles.{name}.{kind}"
            )
        _reject_unknown_keys(profile_blob, ["extends", *sources], f"profiles.{name}")
        selections = {
            kind: string_list(profile_blob.get(kind, []), f"profiles.{name}.{kind}")
            for kind in sources
        }
        extends = string_list(
            profile_blob.get("extends", []), f"profiles.{name}.extends"
        )
        profiles[name] = Profile(name=name, extends=extends, selections=selections)
    return profiles


def _validate_profiles(
    profiles: dict[str, Profile], sources: dict[str, CanonicalSource]
) -> None:
    for profile in profiles.values():
        for parent in profile.extends:
            if parent not in profiles:
                raise ValueError(
                    f"profiles.{profile.name}: extends unknown profile {parent!r}"
                )
        for kind, names in profile.selections.items():
            for name in names:
                if name not in sources[kind].fragments:
                    raise ValueError(
                        f"profiles.{profile.name}: unknown {kind} fragment {name!r}"
                    )

    reject_cycles(profiles)
