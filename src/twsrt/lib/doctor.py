"""Configuration diagnostics: correctness, redundancy, and pattern traps.

Correctness reuses the real pipeline (JSONC loading, profile resolution,
compilation, every configured agent's generator) over every profile, so doctor
never disagrees with `generate`.
Redundancy and trap checks are lint: they flag rules that work but do less
than they look, or nothing at all. Pattern semantics follow
thoughts/research/2026-10-02-srt-wildcard-semantics.md.
"""

from __future__ import annotations

import os
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from twsrt.lib.agent import GENERATORS
from twsrt.lib.compile import MissingReadDefault, compile_policy
from twsrt.lib.config import resolve_profile
from twsrt.lib.fidelity import Fidelity
from twsrt.lib.fidelity import Finding as Translation
from twsrt.lib.jsonc import load as load_jsonc, split_comments
from twsrt.lib.models import AppConfig, SourceFragment
from twsrt.lib.schema import validate_fragment

SEVERITIES = ("error", "warning", "info")

# Lists compared for duplicates and subsumption, by what their entries are.
_LISTS = {
    "filesystem.read.deny": "path",
    "filesystem.read.allow": "path",
    "filesystem.write.deny": "path",
    "filesystem.write.allow": "path",
    "network.allow": "domain",
    "network.deny": "domain",
    "commands.deny": "command",
    "commands.ask": "command",
    "commands.allow": "command",
}
_PATH_LISTS = tuple(name for name, kind in _LISTS.items() if kind == "path")
_ALLOW_PATH_LISTS = ("filesystem.read.allow", "filesystem.write.allow")

# `// doctor-ignore` or `// doctor-ignore: free-text reason` after an entry.
_IGNORE_DIRECTIVE = re.compile(r"//\s*doctor-ignore\b")
# A JSON string literal that is a value, not an object key.
_STRING_VALUE = re.compile(r'"((?:[^"\\]|\\.)*)"(?!\s*:)')

# fragment -> entries whose findings are silenced.
Ignores = dict[Path, set[str]]


@dataclass(frozen=True)
class Finding:
    """One diagnostic, structured so output can group and list it.

    location is where to fix it: a fragment, `profile 'x'` or a settings file.
    items are the affected entries, one per output line; message summarises them.
    """

    severity: str
    code: str
    location: str
    message: str
    items: tuple[str, ...] = ()


def diagnose(
    config: AppConfig, base_dir: Path, claude_files: Sequence[Path] = ()
) -> list[Finding]:
    """Run every check; findings are deduplicated and ordered by severity.

    claude_files are Claude Code settings files to scan for relative
    sandbox.filesystem entries (the twsrt target and the repo's .claude/
    files); missing or unparseable files are skipped.
    """
    findings: list[Finding] = []
    loaded, broken, ignores = _load_fragments(config, base_dir, findings)
    resolved = _resolve_profiles(config, findings)
    _compile_profiles(config, resolved, loaded, broken, findings)
    _check_profile_structure(config, findings)
    _check_unused_fragments(config, base_dir, findings)
    for fragments in resolved.values():
        _check_profile_lists(fragments, loaded, ignores, base_dir, findings)
    _check_patterns(config, loaded, ignores, base_dir, findings)
    _check_symlinked_denies(config, loaded, ignores, base_dir, findings)
    _check_broad_allow_write(config, loaded, ignores, base_dir, findings)
    _check_claude_files(claude_files, findings)

    unique = list(dict.fromkeys(findings))
    return sorted(unique, key=lambda finding: SEVERITIES.index(finding.severity))


# --- A. correctness -------------------------------------------------------


def _load_fragments(
    config: AppConfig, base_dir: Path, findings: list[Finding]
) -> tuple[dict[Path, dict[str, Any]], set[Path], Ignores]:
    """Parse and validate every registered fragment once, used or not."""
    loaded: dict[Path, dict[str, Any]] = {}
    broken: set[Path] = set()
    ignores: Ignores = {}
    for fragment in config.fragments.values():
        where = _show(fragment.path, base_dir)
        try:
            document = load_jsonc(fragment.path)
            ignores[fragment.path] = _ignore_directives(fragment.path)
        except (OSError, ValueError) as exc:
            broken.add(fragment.path)
            findings.append(Finding("error", "fragment-load", where, str(exc)))
            continue
        loaded[fragment.path] = document
        try:
            # FR-018: schema and extension validation replace unknown-srt-key.
            validate_fragment(document, where)
        except ValueError as exc:
            broken.add(fragment.path)
            findings.append(Finding("error", "fragment-invalid", where, str(exc)))
    return loaded, broken, ignores


def _ignore_directives(path: Path) -> set[str]:
    """Entries on a line ending in `// doctor-ignore[: reason]`.

    ponytail: keyed by entry value, so the directive also covers the same
    string in another list of the same fragment; per-list scoping would need
    a location-aware JSON parser.
    """
    ignored: set[str] = set()
    for code, comment in split_comments(path.read_text(), path):
        if _IGNORE_DIRECTIVE.match(comment):
            ignored |= {json.loads(f'"{s}"') for s in _STRING_VALUE.findall(code)}
    return ignored


def _ignored(ignores: Ignores, origins: Sequence[Path], entry: str) -> bool:
    """True if any contributing fragment marks this entry doctor-ignore."""
    return any(entry in ignores.get(origin, set()) for origin in origins)


def _resolve_profiles(
    config: AppConfig, findings: list[Finding]
) -> dict[str, list[SourceFragment]]:
    resolved: dict[str, list[SourceFragment]] = {}
    for name in sorted(config.profiles):
        try:
            resolved[name] = resolve_profile(config, name)[1]
        except ValueError as exc:
            # A mixin meant only for `extends` is legitimate, but -p NAME fails.
            findings.append(
                Finding(
                    "warning",
                    "profile-incomplete",
                    f"profile {name!r}",
                    f"cannot be used on its own: {exc}",
                )
            )
    return resolved


# Translation findings (FR-017) as doctor severities: refusals are errors,
# because generate fails on them; the rest is what generate reports anyway.
_TRANSLATION_SEVERITY = {
    Fidelity.APPROX: "info",
    Fidelity.LOSSY_SAFE: "info",
    Fidelity.UNSUPPORTED: "info",
}


def _compile_profiles(
    config: AppConfig,
    resolved: dict[str, list[SourceFragment]],
    loaded: dict[Path, dict[str, Any]],
    broken: set[Path],
    findings: list[Finding],
) -> None:
    """Compile every profile and translate it for every configured target.

    Also reports accept entries no finding of any profile uses (FR-014).
    """
    translations: list[Translation] = []
    for name, fragments in resolved.items():
        if any(fragment.path in broken for fragment in fragments):
            continue  # already reported as fragment-load or fragment-invalid
        pairs = [(fragment, loaded[fragment.path]) for fragment in fragments]
        try:
            policy = compile_policy(name, pairs, config.policy_files).policy
        except MissingReadDefault as exc:
            # A mixin meant only for `extends` is legitimate, but -p NAME fails.
            findings.append(
                Finding(
                    "warning",
                    "profile-incomplete",
                    f"profile {name!r}",
                    f"cannot be used on its own: {exc}",
                )
            )
            continue
        except (OSError, ValueError) as exc:
            findings.append(
                Finding("error", "profile-compile", f"profile {name!r}", str(exc))
            )
            continue
        for target, generator in GENERATORS.items():
            if config.agent_target(target) is None:
                continue
            try:
                found = generator.findings(policy, config)
            except (OSError, ValueError) as exc:
                findings.append(
                    Finding(
                        "error",
                        "profile-generate",
                        f"profile {name!r}",
                        f"{target}: {exc}",
                    )
                )
                continue
            translations += found
            findings += [_translation(name, f, config) for f in found]
    for target, entry in config.accept.unused(translations):
        findings.append(
            Finding(
                "warning",
                "stale-accept",
                "config.toml",
                f"[fidelity.accept] {target}: {entry!r} matches no finding in any "
                "profile; remove it",
            )
        )


def _translation(profile: str, finding: Translation, config: AppConfig) -> Finding:
    if finding.fidelity is Fidelity.LOSSY_UNSAFE:
        accepted = config.accept.matches(finding)
        severity = "info" if accepted else "error"
        label = "lossy-unsafe (accepted)" if accepted else "lossy-unsafe"
    else:
        severity = _TRANSLATION_SEVERITY[finding.fidelity]
        label = finding.fidelity.value
    return Finding(
        severity,
        finding.code,
        f"profile {profile!r}: {finding.target}",
        f"{label} {finding.rule}: {finding.message}",
    )


# --- B. redundancy --------------------------------------------------------


def _check_profile_structure(config: AppConfig, findings: list[Finding]) -> None:
    for name in sorted(config.profiles):
        profile = config.profiles[name]
        for parent in profile.extends:
            via = [
                other
                for other in profile.extends
                if other != parent and parent in _ancestors(config, other)
            ]
            if via:
                findings.append(
                    Finding(
                        "warning",
                        "redundant-extends",
                        f"profile {name!r}",
                        f"extends {parent!r} is already inherited via {via[0]!r}",
                    )
                )
        inherited = _inherited_selections(config, name)
        for fragment in profile.fragments:
            owner = inherited.get(fragment)
            if owner is not None:
                findings.append(
                    Finding(
                        "warning",
                        "inherited-fragment",
                        f"profile {name!r}",
                        f"fragment {fragment!r} is already inherited from {owner!r}",
                    )
                )


def _ancestors(config: AppConfig, name: str) -> set[str]:
    found: set[str] = set()
    for parent in config.profiles[name].extends:
        found |= {parent, *_ancestors(config, parent)}
    return found


def _inherited_selections(config: AppConfig, name: str) -> dict[str, str]:
    """fragment -> the ancestor profile that selects it."""
    owners: dict[str, str] = {}
    for ancestor in sorted(_ancestors(config, name)):
        for fragment in config.profiles[ancestor].fragments:
            owners.setdefault(fragment, ancestor)
    return owners


def _check_unused_fragments(
    config: AppConfig, base_dir: Path, findings: list[Finding]
) -> None:
    used = {
        fragment
        for profile in config.profiles.values()
        for fragment in profile.fragments
    }
    for name, registered in config.fragments.items():
        if name not in used:
            findings.append(
                Finding(
                    "warning",
                    "unused-fragment",
                    _show(registered.path, base_dir),
                    f"fragment {name!r} is selected by no profile",
                )
            )


def _check_profile_lists(
    fragments: list[SourceFragment],
    loaded: dict[Path, dict[str, Any]],
    ignores: Ignores,
    base_dir: Path,
    findings: list[Finding],
) -> None:
    """Duplicates and subsumption within the union a profile compiles to."""
    lists = _profile_lists(fragments, loaded)
    for list_name, values in lists.items():
        key = list_name
        # Grouped per contributing fragment: one finding per file and list.
        covered: dict[Path, list[str]] = {}
        # (redundant copy, earlier copies) -> duplicated entries.
        duplicated: dict[tuple[Path, tuple[Path, ...]], list[str]] = {}
        for value, origins in values.items():
            if _ignored(ignores, origins, value):
                continue
            if len(origins) > 1:
                key_pair = (origins[-1], tuple(origins[:-1]))
                duplicated.setdefault(key_pair, []).append(repr(value))
            for other, other_origins in values.items():
                if _covers(key, other, value):
                    where = (
                        ""
                        if other_origins[0] == origins[0]
                        else f" ({_show(other_origins[0], base_dir)})"
                    )
                    covered.setdefault(origins[0], []).append(
                        f"{value!r} by {other!r}{where}"
                    )
                    break
        for (origin, earlier), items in duplicated.items():
            shown = ", ".join(_show(path, base_dir) for path in earlier)
            findings.append(
                Finding(
                    "warning",
                    "duplicate-rule",
                    _show(origin, base_dir),
                    f"{list_name}: {_count(items, 'entry', 'entries')} also in {shown}",
                    tuple(items),
                )
            )
        for origin, items in covered.items():
            findings.append(
                Finding(
                    "warning",
                    "subsumed-rule",
                    _show(origin, base_dir),
                    f"{list_name}: {_count(items, 'entry', 'entries')} already covered",
                    tuple(items),
                )
            )
        if key in _WILDCARD_APEX:
            _check_wildcard_apex(key, list_name, values, ignores, base_dir, findings)


def _profile_lists(
    fragments: list[SourceFragment], loaded: dict[Path, dict[str, Any]]
) -> dict[str, dict[str, list[Path]]]:
    """list name -> value -> fragments contributing it, in profile order."""
    lists: dict[str, dict[str, list[Path]]] = {}
    for fragment in fragments:
        document = loaded.get(fragment.path, {})
        for list_name in _LISTS:
            for entry in _entries(document, list_name):
                origins = lists.setdefault(list_name, {}).setdefault(entry, [])
                if fragment.path not in origins:
                    origins.append(fragment.path)
    return lists


def _entries(document: dict[str, Any], list_name: str) -> list[str]:
    """The string entries of a dotted list in a fragment; [] when absent."""
    node: Any = document
    for key in list_name.split("."):
        node = node.get(key, {}) if isinstance(node, dict) else {}
    return [e for e in node if isinstance(e, str)] if isinstance(node, list) else []


def _covers(key: str, parent: str, child: str) -> bool:
    if parent == child:
        return False
    if _LISTS[key] == "path":
        return _path_covers(parent, child)
    if _LISTS[key] == "domain":
        return _domain_covers(parent, child)
    # Claude emits Bash(cmd) and Bash(cmd *): a rule covers longer commands.
    return child.startswith(parent + " ")


def _path_covers(parent: str, child: str) -> bool:
    normal_parent, normal_child = _normalize_path(parent), _normalize_path(child)
    if "*" in normal_parent:
        return False  # ponytail: glob coverage is not modelled
    if normal_parent == normal_child:
        # `dir` and `dir/**` compile to the same rule: flag only the longer
        # spelling, so an equivalent pair yields one finding, not two.
        return (len(child), child) > (len(parent), parent)
    if normal_parent == ".":
        return not normal_child.startswith(("/", "~"))
    return normal_child.startswith(normal_parent.rstrip("/") + "/")


def _normalize_path(value: str) -> str:
    """srt strips one trailing /**; compare ~ and absolute forms alike."""
    value = value.removesuffix("/**").removeprefix("./") or "."
    return os.path.expanduser(value) if value.startswith("~") else value


def _domain_covers(parent: str, child: str) -> bool:
    if ":" in parent or ":" in child:
        return False  # ponytail: port-qualified entries are not compared
    if not child.startswith("*"):
        # A concrete host below a wildcard is never dead weight: `twsrt test`
        # probes the wildcard only via srt's filter decision for a made-up
        # subdomain; the concrete host is its only end-to-end probe (a real
        # connection, judged against a control run).
        return False
    if parent.startswith("**."):
        # **.x covers *.x and every *.sub.x.
        return child == f"*.{parent[3:]}" or child.endswith(parent[2:])
    # *.x.com matches subdomains at any depth, never the apex x.com.
    return parent.startswith("*.") and child.endswith(parent[1:])


# list key -> (severity, code, description after "<n> wildcards ").
_WILDCARD_APEX = {
    "network.allow": (
        "info",
        "wildcard-apex",
        "not matching the bare apex domain (add it, or write **.x)",
    ),
    # A deny leaves the apex open: Claude's WebFetch deny skips it, and srt
    # blocks it only while no allowed entry admits it. **.x covers the apex.
    "network.deny": (
        "warning",
        "wildcard-deny-apex",
        "leaving the bare apex domain not denied; list it too or write **.x",
    ),
}


def _check_wildcard_apex(
    key: str,
    list_name: str,
    values: dict[str, list[Path]],
    ignores: Ignores,
    base_dir: Path,
    findings: list[Finding],
) -> None:
    """Grouped by the wildcard's fragment, so profiles sharing it dedup."""
    severity, code, description = _WILDCARD_APEX[key]
    missing: dict[Path, list[str]] = {}
    for value, origins in values.items():
        if _ignored(ignores, origins, value):
            continue
        if value.startswith("*.") and ":" not in value and value[2:] not in values:
            missing.setdefault(origins[0], []).append(f"{value!r} ({value[2:]})")
    for origin, items in missing.items():
        findings.append(
            Finding(
                severity,
                code,
                _show(origin, base_dir),
                f"{list_name}: {_count(items, 'wildcard', 'wildcards')} {description}",
                tuple(items),
            )
        )


# --- C. pattern traps -----------------------------------------------------


# code -> (severity, description after "<n> entries ..."), in check order.
_PATTERN_TRAPS = {
    "cwd-anchored-glob": (
        "warning",
        "anchored at the launch directory, not global",
    ),
    "narrow-allow-glob": (
        "warning",
        "granting only exact matches on macOS (dir/* = direct children, "
        "a/*/b = the directory b itself) and dropped on Linux; list "
        "directories instead",
    ),
    "linux-drops-write-glob": (
        "info",
        "dropped by srt on Linux, so the deny holds on macOS only",
    ),
    "noop-glob-suffix": (
        "info",
        "ending in /**, which srt strips; the bare directory is the same rule",
    ),
}


def _check_patterns(
    config: AppConfig,
    loaded: dict[Path, dict[str, Any]],
    ignores: Ignores,
    base_dir: Path,
    findings: list[Finding],
) -> None:
    """One finding per fragment, list and trap, naming every affected entry."""
    for fragment in config.fragments.values():
        document = loaded.get(fragment.path, {})
        where = _show(fragment.path, base_dir)
        for key in _PATH_LISTS:
            hits: dict[str, list[str]] = {}
            for entry in _entries(document, key):
                code = _path_trap(key, entry)
                if code is not None and not _ignored(ignores, [fragment.path], entry):
                    hits.setdefault(code, []).append(repr(entry))
            for code, (severity, description) in _PATTERN_TRAPS.items():
                if code in hits:
                    findings.append(
                        Finding(
                            severity,
                            code,
                            where,
                            f"{key}: "
                            f"{_count(hits[code], 'entry', 'entries')} {description}",
                            tuple(hits[code]),
                        )
                    )


def _path_trap(key: str, entry: str) -> str | None:
    stem = entry.removesuffix("/**")
    if entry.startswith("**/"):
        return "cwd-anchored-glob"
    if "*" in stem and key in _ALLOW_PATH_LISTS:
        return "narrow-allow-glob"
    if "*" in stem and key == "filesystem.write.deny":
        return "linux-drops-write-glob"
    if entry.endswith("/**"):
        return "noop-glob-suffix"
    return None


def _count(items: list[str], singular: str, plural: str) -> str:
    return f"{len(items)} {singular if len(items) == 1 else plural}"


# --- D. checks added with ADR 0002 ----------------------------------------


def _fragment_entries(
    config: AppConfig, loaded: dict[Path, dict[str, Any]], key: str
) -> list[tuple[Path, str]]:
    """(fragment path, entry) for one list across all fragments."""
    found: list[tuple[Path, str]] = []
    for fragment in config.fragments.values():
        found += [
            (fragment.path, e) for e in _entries(loaded.get(fragment.path, {}), key)
        ]
    return found


def _concrete_path(entry: str) -> str | None:
    """Absolute expanded path of a non-glob ~ or / entry; None otherwise."""
    if "*" in entry or "?" in entry or "[" in entry:
        return None
    if not entry.startswith(("/", "~")):
        return None  # relative: anchored at a launch cwd unknown here
    return os.path.normpath(os.path.expanduser(entry.removesuffix("/**")))


def _check_symlinked_denies(
    config: AppConfig,
    loaded: dict[Path, dict[str, Any]],
    ignores: Ignores,
    base_dir: Path,
    findings: list[Finding],
) -> None:
    """A deny on a symlinked path is a no-op unless its real path is denied too.

    srt keeps the unresolved spelling while Seatbelt matches the real vnode
    path (bkmr 3686); Claude folds the same paths into the same library.
    """
    for key in ("filesystem.read.deny", "filesystem.write.deny"):
        entries = _fragment_entries(config, loaded, key)
        listed = {path for _, e in entries if (path := _concrete_path(e))}
        hits: dict[Path, list[str]] = {}
        for origin, entry in entries:
            path = _concrete_path(entry)
            if path is None or _ignored(ignores, [origin], entry):
                continue
            real = os.path.realpath(path)
            if real == path:
                continue
            if any(real == item or real.startswith(item + "/") for item in listed):
                continue
            hits.setdefault(origin, []).append(f"{entry!r} (-> {real})")
        for origin, items in hits.items():
            findings.append(
                Finding(
                    "warning",
                    "symlinked-deny-path",
                    _show(origin, base_dir),
                    f"{key}: {_count(items, 'entry', 'entries')} "
                    "through a symlink; the sandbox matches the real path, so "
                    "list it too",
                    tuple(items),
                )
            )


def _broad_roots() -> list[str]:
    home = os.path.expanduser("~")
    return ["/", home, os.path.join(home, ".config"), os.path.join(home, "Library")]


def _check_broad_allow_write(
    config: AppConfig,
    loaded: dict[Path, dict[str, Any]],
    ignores: Ignores,
    base_dir: Path,
    findings: list[Finding],
) -> None:
    """A write grant on or above a broad root: with Claude Code (ADR 0002) every
    write grant also auto-approves Claude's edit tools."""
    roots = _broad_roots()
    hits: dict[Path, list[str]] = {}
    for origin, entry in _fragment_entries(config, loaded, "filesystem.write.allow"):
        path = _concrete_path(entry)
        if path is None or _ignored(ignores, [origin], entry):
            continue
        if any(
            root == path or root.startswith(path.rstrip("/") + "/") for root in roots
        ):
            hits.setdefault(origin, []).append(repr(entry))
    for origin, items in hits.items():
        findings.append(
            Finding(
                "warning",
                "broad-allow-write",
                _show(origin, base_dir),
                f"filesystem.write.allow: {_count(items, 'entry', 'entries')} "
                "covering home, / or a config root; in Claude Code they also "
                "auto-approve edits (ADR 0002)",
                tuple(items),
            )
        )


def _check_claude_files(claude_files: Sequence[Path], findings: list[Finding]) -> None:
    """Relative sandbox.filesystem entries anchor at the settings-file root.

    In ~/.claude/settings.json "." means ~/.claude, in a --settings file its
    directory (bkmr 3742). Read()/Edit() rules anchor at the launch cwd.
    """
    for path in dict.fromkeys(claude_files):
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        sandbox = data.get("sandbox", {}) if isinstance(data, dict) else {}
        filesystem = sandbox.get("filesystem", {}) if isinstance(sandbox, dict) else {}
        if not isinstance(filesystem, dict):
            continue
        for key in ("allowWrite", "denyWrite", "denyRead", "allowRead"):
            entries = filesystem.get(key, [])
            if not isinstance(entries, list):
                continue
            relative = [
                repr(e)
                for e in entries
                if isinstance(e, str) and not e.startswith(("/", "~"))
            ]
            if relative:
                findings.append(
                    Finding(
                        "warning",
                        "claude-relative-sandbox-path",
                        str(path),
                        f"sandbox.filesystem.{key}: "
                        f"{_count(relative, 'entry', 'entries')} anchored at the "
                        "settings-file root, not the launch directory; use "
                        "Read()/Edit() rules instead",
                        tuple(relative),
                    )
                )


def _show(path: Path, base_dir: Path) -> str:
    try:
        return str(path.relative_to(base_dir))
    except ValueError:
        return str(path)
