"""`twsrt migrate`: convert a 4.x configuration into a schema-2 one (FR-058).

A converter and nothing more (design revision 7): it reads the 4.x config and
fragments, writes the common-schema fragments and a schema-2 config.toml into
an empty directory, and leaves every existing file alone (FR-061). Tom checks
the result by hand (SC-001).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import tomlkit

from twsrt.lib.config import tilde
from twsrt.lib.extensions import entries
from twsrt.lib.jsonc import load as load_jsonc
from twsrt.lib.legacy.config import load_config as load_4x_config
from twsrt.lib.legacy.convert import (
    READ_DEFAULT_FRAGMENT,
    convert_bash_fragment,
    convert_srt_fragment,
)
from twsrt.lib.schema import validate_fragment

FRAGMENT_DIR = "policy"
READ_DEFAULT = "read-default"


@dataclass
class MigrationResult:
    written: list[Path] = field(default_factory=list)
    # "<fragment>: <srt key> -> extensions.<vendor>, …" (FR-064)
    moved: list[str] = field(default_factory=list)


def migrate(old_config: Path, out_dir: Path) -> MigrationResult:
    """Write the schema-2 equivalent of *old_config* into the empty *out_dir*."""
    if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
        raise ValueError(
            f"{out_dir} is not empty; migrate writes only into a new or empty directory"
        )
    config = load_4x_config(old_config)
    result = MigrationResult()

    # Everything is converted in memory first: inexpressible input fails
    # before a single file is written (FR-058).
    files: dict[Path, str] = {
        out_dir / FRAGMENT_DIR / f"{READ_DEFAULT}.jsonc": _jsonc(
            READ_DEFAULT_FRAGMENT, "4.x reads everything it does not deny"
        )
    }
    names: dict[tuple[str, str], str] = {}
    for kind, source in config.sources.items():
        for name, fragment in source.fragments.items():
            new_name = f"{kind}-{name}"
            document = load_jsonc(fragment.path)
            if kind == "srt":
                converted = convert_srt_fragment(document, str(fragment.path))
                result.moved += _moved_keys(new_name, converted)
            else:
                converted = convert_bash_fragment(document)
            validate_fragment(converted, str(fragment.path))
            files[out_dir / FRAGMENT_DIR / f"{new_name}.jsonc"] = _jsonc(
                converted, f"migrated from {fragment.path}"
            )
            names[(kind, name)] = new_name

    files[out_dir / "config.toml"] = _config_toml(config, names, old_config)

    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        result.written.append(path)
    return result


def _config_toml(
    config: Any, names: dict[tuple[str, str], str], old_config: Path
) -> str:
    document = tomlkit.document()
    document.add(tomlkit.comment(f"Migrated from {old_config} by twsrt migrate."))
    document.add(tomlkit.comment("Review it, then run twsrt with -c pointing here."))
    document["schema_version"] = 2
    document["default_profile"] = config.default_profile

    fragments = tomlkit.table()
    fragments[READ_DEFAULT] = {"path": f"{FRAGMENT_DIR}/{READ_DEFAULT}.jsonc"}
    for new_name in names.values():
        fragments[new_name] = {"path": f"{FRAGMENT_DIR}/{new_name}.jsonc"}
    document["fragments"] = fragments

    profiles = tomlkit.table()
    for profile in config.profiles.values():
        table = tomlkit.table()
        if profile.extends:
            table["extends"] = list(profile.extends)
        selected = [] if profile.extends else [READ_DEFAULT]
        for kind, selection in profile.selections.items():
            selected += [names[(kind, name)] for name in selection]
        table["fragments"] = selected
        profiles[profile.name] = table
    document["profiles"] = profiles

    targets = tomlkit.table()
    # The 4.x srt output becomes the srt target; bash-rules.json is not
    # written any more (design MD5).
    targets["srt_settings"] = tilde(config.sources["srt"].output_path.resolve())
    for key, path in (
        ("claude_settings", config.targets.claude_settings_path),
        ("copilot_output", config.targets.copilot_output_path),
        ("copilot_settings", config.targets.copilot_settings_path),
        ("codex_config", config.targets.codex_config_path),
        ("codex_rules", config.targets.codex_rules_path),
    ):
        if path is not None:
            targets[key] = tilde(path.resolve())
    if config.targets.copilot_jetbrains_xml_paths:
        targets["copilot_jetbrains_xml"] = [
            tilde(path.resolve()) for path in config.targets.copilot_jetbrains_xml_paths
        ]
    document["targets"] = targets
    return tomlkit.dumps(document)


def _moved_keys(fragment: str, converted: dict[str, Any]) -> list[str]:
    """Each srt key without a core concept and the extensions it went to."""
    extensions = converted.get("extensions", {})
    claude = set(entries("claude", extensions.get("claude", {})))
    moved = []
    for path in entries("srt", extensions.get("srt", {})):
        vendors = ["extensions.srt"]
        if f"sandbox.{path}" in claude:
            vendors.append("extensions.claude")
        moved.append(f"{fragment}: {path} -> {', '.join(vendors)}")
    return moved


def _jsonc(document: dict[str, Any], note: str) -> str:
    return f"// {note}\n" + json.dumps(document, indent=2) + "\n"
