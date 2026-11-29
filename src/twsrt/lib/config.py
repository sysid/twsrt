"""Schema-2 configuration: named policy fragments, profiles, fidelity and targets.

There are no source kinds: a profile selects fragments of the one common
schema (FR-070). A schema-1 file fails with the way forward (FR-071).
"""

from __future__ import annotations

import os
import tomllib
import unicodedata
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, cast

from twsrt.lib.capabilities import TARGETS, resolve_features
from twsrt.lib.fidelity import AcceptList
from twsrt.lib.models import AppConfig, Profile, SourceFragment

SCHEMA_VERSION = 2
DEFAULT_POLICY_OUTPUT = "policy.json"
MIGRATE_HINT = (
    "run `twsrt migrate --out DIR` to convert a twsrt 4.x configuration, then "
    "point twsrt at DIR/config.toml"
)

_TOP_LEVEL_KEYS = (
    "schema_version",
    "default_profile",
    "policy_output",
    "fragments",
    "profiles",
    "fidelity",
    "credential_features",
    "targets",
)
# ADR 0010: keys of twsrt 3.x, with what replaced them.
REMOVED_KEYS = {
    "sandbox_overrides": "Claude's sandbox is always enabled; for one session "
    "without it use claude --settings",
    "claude_sync": "there is one settings.json, so nothing is left to sync",
    "claude_settings_yolo": "select a profile instead of a mode",
    "copilot_output_yolo": "select a profile instead of a mode",
}
TARGET_FIELDS = {
    "srt_settings": "srt_settings_path",
    "claude_settings": "claude_settings_path",
    "copilot_output": "copilot_output_path",
    "copilot_settings": "copilot_settings_path",
    "codex_config": "codex_config_path",
    "codex_rules": "codex_rules_path",
}
# A secondary path refines an agent; alone it would half-configure one.
_DEPENDENT_TARGETS = {"codex_rules": "codex_config"}


def load_config(config_path: Path) -> AppConfig:
    """Load and validate a schema-2 config.toml."""
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    try:
        with open(config_path, "rb") as file:
            data = tomllib.load(file)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Invalid TOML in {config_path}: {exc}") from exc

    version = data.get("schema_version")
    if "sources" in data or version != SCHEMA_VERSION:
        found = (
            "a [sources] table" if "sources" in data else f"schema_version {version!r}"
        )
        raise ValueError(
            f"{config_path}: {found} is the twsrt 4.x format; twsrt 5 reads "
            f"schema_version = {SCHEMA_VERSION}: {MIGRATE_HINT}"
        )
    reject_unknown_keys(data, _TOP_LEVEL_KEYS, config_path.name)

    base_dir = config_path.parent
    fragments = _build_fragments(data.get("fragments", {}), base_dir)
    profiles = _build_profiles(data.get("profiles", {}), fragments)
    default_profile = data.get("default_profile")
    if not isinstance(default_profile, str) or default_profile not in profiles:
        raise ValueError(
            f"default_profile must name a configured profile; got {default_profile!r}"
        )

    policy_output = resolve_path(
        data.get("policy_output", DEFAULT_POLICY_OUTPUT), base_dir
    )
    config = AppConfig(
        fragments=fragments,
        profiles=profiles,
        default_profile=default_profile,
        policy_output_path=policy_output,
        accept=_build_accept(data.get("fidelity", {})),
    )
    apply_target_paths(
        config, require_table(data.get("targets", {}), "targets"), base_dir
    )
    config.credential_features = _build_features(
        data.get("credential_features", {}), config
    )
    _reject_shared_paths(config)
    config.policy_files = policy_files(
        [
            config_path,
            *(fragment.path for fragment in fragments.values()),
            policy_output,
            *([config.srt_settings_path] if config.srt_settings_path else []),
        ]
    )
    return config


def resolve_profile(
    config: AppConfig, profile_name: str | None
) -> tuple[str, list[SourceFragment]]:
    """The profile's fragments, parents first, each once (ADR 0003 order)."""
    selected = profile_name or config.default_profile
    if selected is None or selected not in config.profiles:
        available = ", ".join(sorted(config.profiles)) or "(none configured)"
        raise ValueError(f"Unknown profile {selected!r}; available: {available}")
    names: list[str] = []
    visited: set[str] = set()

    def walk(name: str) -> None:
        if name in visited:
            return
        visited.add(name)
        profile = config.profiles[name]
        for parent in profile.extends:
            walk(parent)
        names.extend(n for n in profile.fragments if n not in names)

    walk(selected)
    if not names:
        raise ValueError(f"Profile {selected!r} selects no fragments")
    return selected, [config.fragments[name] for name in names]


def require_table(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{where} must be a table")
    return cast(dict[str, Any], value)


def reject_unknown_keys(
    table: dict[str, Any], known: Iterable[str], where: str
) -> None:
    """A misspelled key would otherwise drop the policy it was meant to set."""
    known = set(known)
    unknown = sorted(set(table) - known)
    removed = [
        f"{key} was removed: {REMOVED_KEYS[key]}"
        for key in unknown
        if key in REMOVED_KEYS
    ]
    if removed:
        raise ValueError(f"{where}: {'; '.join(removed)} (ADR 0010)")
    if unknown:
        raise ValueError(
            f"{where}: unknown key(s): {', '.join(unknown)}; "
            f"known: {', '.join(sorted(known))}"
        )


def validate_profile_name(name: str, directory_owners: dict[str, str]) -> None:
    """`generate --project` writes into ./.twsrt/<name>/."""
    if (
        not name
        or name.startswith(".")
        or "/" in name
        or "\\" in name
        or not name.isprintable()
    ):
        raise ValueError(
            f"profiles: {name!r} is not a valid profile name; it must be usable "
            "as a directory name and not start with a dot"
        )
    # APFS and NTFS ignore case, APFS also Unicode normalization.
    directory = unicodedata.normalize("NFC", name.casefold())
    if directory in directory_owners:
        raise ValueError(
            f"profiles: {directory_owners[directory]!r} and {name!r} would share "
            "the same directory under ./.twsrt on a case-insensitive filesystem"
        )
    directory_owners[directory] = name


def string_list(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{where} must be a list of names")
    return [str(v) for v in value]  # every item checked above


def reject_cycles(profiles: Mapping[str, Any]) -> None:
    """Profiles of either schema: anything with an `extends` list."""

    def visit(name: str, stack: list[str]) -> None:
        if name in stack:
            raise ValueError(
                f"profiles: cyclic extends chain: {' -> '.join([*stack, name])}"
            )
        for parent in profiles[name].extends:
            visit(parent, [*stack, name])

    for name in profiles:
        visit(name, [])


def policy_files(paths: Iterable[Path]) -> list[str]:
    """Paths every target write-denies (FR-037), as rules.

    Absolute, because srt anchors a relative entry at its launch cwd, not at
    the config: `--config config.toml` would protect nothing elsewhere. A
    symlinked path also carries its real path: srt keeps a link spelling whose
    target leaves the link's tree (a stow-managed ~/.config), while Seatbelt
    matches the real path, so the link spelling alone would deny nothing.
    The link spelling is normalized lexically: a configured `../shared/x.jsonc`
    keeps its `..` through absolute(), and the compiler rejects `..` in rules.
    """
    spellings = (
        tilde(spelling)
        for path in paths
        for spelling in (Path(os.path.normpath(path.absolute())), path.resolve())
    )
    return list(dict.fromkeys(spellings))


def tilde(path: Path) -> str:
    """Spell a path under the home directory as ~/…, like hand-written rules.

    srt and every agent translation expand ~ themselves.
    """
    home = Path.home()
    if path.is_relative_to(home):
        return f"~/{path.relative_to(home)}"
    return str(path)


def apply_target_paths(
    config: AppConfig,
    targets: dict[str, Any],
    base_dir: Path,
    fields: dict[str, str] = TARGET_FIELDS,
) -> None:
    reject_unknown_keys(targets, [*fields, "copilot_jetbrains_xml"], "targets")
    for dependent, primary in _DEPENDENT_TARGETS.items():
        if dependent in targets and primary not in targets:
            raise ValueError(f"targets.{dependent} requires {primary}")
    for key, field_name in fields.items():
        if key in targets:
            setattr(config, field_name, resolve_path(targets[key], base_dir))
    if "copilot_jetbrains_xml" in targets:
        config.copilot_jetbrains_xml_paths = resolve_path_list(
            "copilot_jetbrains_xml", targets["copilot_jetbrains_xml"], base_dir
        )
    if (
        config.claude_settings_path is not None
        and config.claude_settings_path.name != "settings.json"
    ):
        raise ValueError(
            "claude_settings must be named settings.json, the only file Claude Code "
            f"reads; got {config.claude_settings_path} (ADR 0010)"
        )


def resolve_path_list(key: str, value: Any, base_dir: Path) -> list[Path]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"targets.{key} must be a non-empty list of paths")
    try:
        return [resolve_path(item, base_dir) for item in value]
    except ValueError as exc:
        raise ValueError(f"targets.{key}: {exc}") from exc


def resolve_path(value: Any, base_dir: Path) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError(f"Expected a non-empty path string, got {value!r}")
    path = Path(value).expanduser()
    return path if path.is_absolute() else base_dir / path


def _build_fragments(raw: Any, base_dir: Path) -> dict[str, SourceFragment]:
    raw = require_table(raw, "fragments")
    if not raw:
        raise ValueError("At least one fragment must be configured under [fragments]")
    fragments: dict[str, SourceFragment] = {}
    for name, blob in raw.items():
        blob = require_table(blob, f"fragments.{name}")
        reject_unknown_keys(blob, ["path"], f"fragments.{name}")
        if "path" not in blob:
            raise ValueError(f"fragments.{name}.path is required")
        path = resolve_path(blob["path"], base_dir)
        if path.suffix != ".jsonc":
            raise ValueError(f"fragments.{name}.path must end in .jsonc: {path}")
        fragments[name] = SourceFragment(name=name, path=path)
    return fragments


def _build_profiles(
    raw: Any, fragments: dict[str, SourceFragment]
) -> dict[str, Profile]:
    raw = require_table(raw, "profiles")
    if not raw:
        raise ValueError("At least one profile must be configured")
    profiles: dict[str, Profile] = {}
    directory_owners: dict[str, str] = {}
    for name, blob in raw.items():
        validate_profile_name(name, directory_owners)
        blob = require_table(blob, f"profiles.{name}")
        reject_unknown_keys(blob, ["extends", "fragments"], f"profiles.{name}")
        selected = string_list(blob.get("fragments", []), f"profiles.{name}.fragments")
        for fragment in selected:
            if fragment not in fragments:
                raise ValueError(f"profiles.{name}: unknown fragment {fragment!r}")
        extends = string_list(blob.get("extends", []), f"profiles.{name}.extends")
        profiles[name] = Profile(name=name, extends=extends, fragments=selected)
    for profile in profiles.values():
        for parent in profile.extends:
            if parent not in profiles:
                raise ValueError(
                    f"profiles.{profile.name}: extends unknown profile {parent!r}"
                )
    reject_cycles(profiles)
    return profiles


def _build_accept(raw: Any) -> AcceptList:
    raw = require_table(raw, "fidelity")
    reject_unknown_keys(raw, ["accept"], "fidelity")
    return AcceptList.parse(require_table(raw.get("accept", {}), "fidelity.accept"))


def _build_features(raw: Any, config: AppConfig) -> dict[str, frozenset[str]]:
    raw = require_table(raw, "credential_features")
    reject_unknown_keys(raw, TARGETS, "credential_features")
    features = {}
    for target in TARGETS:
        selected = raw.get(target)
        if selected is not None:
            selected = string_list(selected, f"credential_features.{target}")
        features[target] = resolve_features(target, selected)
    if "mask" in features["copilot"] and config.copilot_settings_path is None:
        raise ValueError(
            "credential_features.copilot: mask needs [targets].copilot_settings, "
            "where Copilot reads masked variables (sandbox.credentials)"
        )
    return features


def _reject_shared_paths(config: AppConfig) -> None:
    owners: dict[Path, str] = {}
    candidates = [
        ("policy_output", config.policy_output_path),
        ("targets.srt_settings", config.srt_settings_path),
        *((f"fragments.{n}", f.path) for n, f in config.fragments.items()),
    ]
    for label, path in candidates:
        if path is None:
            continue
        if path in owners:
            raise ValueError(f"{owners[path]} and {label} use the same path: {path}")
        owners[path] = label
