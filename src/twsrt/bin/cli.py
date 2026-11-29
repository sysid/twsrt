"""twsrt CLI — agent security configuration generator."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import shlex
import subprocess
import tempfile
from dataclasses import replace
from pathlib import Path

import typer

from twsrt.lib.models import (
    AGENT_TARGET_KEYS,
    AppConfig,
    CompilationResult,
)

__version__ = "4.0.1"

app = typer.Typer(
    name="twsrt",
    help="Agent security configuration generator.\n\n"
    "Two stages. (1) A profile's fragments compile into the canonical config "
    "(the \\[sources] outputs, srt settings and bash rules): the single source "
    "of truth, read by SRT and the input for every agent translation. "
    "(2) Each agent's native config (Claude settings, Codex config/rules, "
    "Copilot flags) is translated from it. Inspect stage 1 with `show`, "
    "stage 2 with `generate <agent>`.",
    no_args_is_help=True,
)
log = logging.getLogger("twsrt")


def _error(message: str) -> None:
    typer.secho(f"Error: {message}", fg=typer.colors.RED, bold=True, err=True)


def _warning(message: str, urgent: bool = False) -> None:
    """urgent: still a Warning (exit 0), but red, for a target left on an old
    policy; red alone does not mean failure, the "Error:" label does."""
    color = typer.colors.RED if urgent else typer.colors.YELLOW
    typer.secho(f"Warning: {message}", fg=color, bold=urgent, err=True)


def _info(message: str) -> None:
    typer.secho(message, fg=typer.colors.CYAN)


def _success(message: str) -> None:
    typer.secho(message, fg=typer.colors.GREEN)


def _note(message: str, bold: bool = False) -> None:
    """Info on stderr: nothing failed, but the user should know.

    Labelled like _error and _warning, so a skipped optional item never reads
    as a failure. stdout carries only a command's result.
    """
    typer.secho(f"Info: {message}", fg=typer.colors.CYAN, bold=bold, err=True)


def _would_write(message: str) -> None:
    """Narrate a file the preview would write, on stderr."""
    typer.secho(message, fg=typer.colors.CYAN, err=True)


def _wrote(message: str) -> None:
    """Report a completed write on stderr, so -w leaves stdout capturable."""
    typer.secho(message, fg=typer.colors.GREEN, err=True)


def _drift(message: str) -> None:
    typer.secho(message, fg=typer.colors.YELLOW)


def _extra(message: str) -> None:
    typer.secho(message, fg=typer.colors.RED)


def _debug(message: str) -> None:
    typer.secho(f"Debug: {message}", fg=typer.colors.CYAN, dim=True, err=True)


def _console():
    """Rich console on stdout, created per call so it binds the current
    sys.stdout (CliRunner swaps it) and honours NO_COLOR.

    Pass user data as rich.text.Text, never as a plain str: rich parses a
    `[...]` in a rule or path as markup and silently drops it. Print lines with
    soft_wrap=True so a piped line is never broken at 80 columns.
    """
    from rich.console import Console

    # NO_COLOR counts when set at all, as in main(); rich alone ignores "".
    return Console(color_system=None if "NO_COLOR" in os.environ else "auto")


class _CliLogHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        _debug(self.format(record))


def _configure_logging(verbose: bool) -> None:
    log.handlers.clear()
    log.propagate = False
    if verbose:
        log.setLevel(logging.DEBUG)
        log.addHandler(_CliLogHandler())
    else:
        log.setLevel(logging.WARNING)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"twsrt version: {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable DEBUG logging"),
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Print version and exit",
    ),
    config: Path = typer.Option(
        Path("~/.config/twsrt/config.toml"),
        "--config",
        "-c",
        help="Config file path",
    ),
) -> None:
    if "NO_COLOR" in os.environ:
        ctx.color = False
    _configure_logging(verbose)
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config.expanduser()


DEFAULT_CONFIG_TOML = """\
# twsrt canonical-source registry and generation targets.
#
# Human-maintained policy lives in the registered *.jsonc fragments. twsrt
# resolves one profile, composes its fragments, and writes strict canonical JSON
# plus agent-specific configuration. Relative paths below resolve from this file.

# Required configuration schema. Unsupported versions fail instead of guessing.
schema_version = 1

# Profile used by generate/diff when --profile is omitted.
default_profile = "default"


# -----------------------------------------------------------------------------
# Canonical source kinds
# -----------------------------------------------------------------------------
# srt is required; bash is optional. Each kind has one generated strict-JSON
# output and one or more named JSONC fragments. Output paths must be distinct
# and must not be the same path as any input fragment.
# `output` is optional and defaults to a file next to this config.toml.

[sources.srt]
# Compiled Sandbox Runtime configuration. This is generated; do not hand-edit it.
# Default: srt-settings.json next to this file. srt itself reads only
# ~/.srt-settings.json, and without it runs with no deny rules at all: launch
# `srt -s <output>`, or set output = "~/.srt-settings.json".
# output = "~/.srt-settings.json"

[sources.srt.fragments.base]
# Fragment names are arbitrary profile-facing identifiers.
path = "srt/base.jsonc"

# Additional SRT fragment example:
# [sources.srt.fragments.work]
# path = "srt/work.jsonc"

# Optional agent command policy (allow/ask/deny Bash rules). Without it, no
# command rules are generated. To enable, uncomment this table, its base
# fragment and `bash = ["base"]` in [profiles.default]; the values shown are
# the defaults.
# [sources.bash]
# # Compiled command-policy JSON consumed by the agent generators.
# # Default: bash-rules.json next to this file.
# # output = "bash-rules.json"
#
# [sources.bash.fragments.base]
# path = "bash/base.jsonc"

# Additional Bash fragment example:
# [sources.bash.fragments.work]
# path = "bash/work.jsonc"


# -----------------------------------------------------------------------------
# Profiles
# -----------------------------------------------------------------------------
# A resolved profile must select at least one fragment for every configured
# source kind, and may name only configured kinds.
# Parents resolve before children; repeated fragment names are deduplicated.
# Inheritance adds compatible fragments—it does not override conflicting values.

[profiles.default]
srt = ["base"]
# bash = ["base"]

# Profile inheritance and additional selection example:
# [profiles.work]
# extends = ["default"]
# srt = ["work"]
# bash = ["work"]

# Multiple-parent example; parent order is significant and stable:
# [profiles.combined]
# extends = ["default", "work"]
# srt = []
# bash = []


# -----------------------------------------------------------------------------
# Generated agent targets
# -----------------------------------------------------------------------------
# Agents are opt-in: an agent is configured only when its primary key is set.
# `generate`/`diff` skip unconfigured agents with a note, whether named or
# covered by `all`. With no agent configured, `generate -w` writes only the
# canonical outputs above.
# Uncomment a key to enable its agent; the values shown are sensible defaults.
# Home-relative and absolute paths are supported. Relative paths resolve from
# the directory containing config.toml.

[targets]
# Claude Code: the file it reads. twsrt merges its own sections into it (ADR
# 0010) and keeps hooks, plugins, model and every other key.
# claude_settings = "~/.claude/settings.json"

# GitHub Copilot CLI native sandbox (ADR 0009): twsrt owns the keys sandbox,
# allowedUrls and deniedUrls in this file and always writes enabled = true.
# copilot_settings = "~/.copilot/settings.json"

# GitHub Copilot CLI flags file. Independent of copilot_settings; without
# copilot_settings it also carries --allow-url/--deny-url (SRT-wrapper mode).
# copilot_output = "copilot-flags.txt"

# Copilot in JetBrains IDEs: one github-copilot.xml per product and version.
# Add new IDE versions by hand. Files of a running IDE are skipped by -w.
# copilot_jetbrains_xml = [
#   "~/Library/Application Support/JetBrains/IntelliJIdea2026.2/options/github-copilot.xml",
# ]

# Codex user config; twsrt merges only its own permission profile into it.
# codex_config = "~/.codex/config.toml"

# Optional, requires codex_config: sandbox-escape escalation rules.
# codex_rules = "~/.codex/rules/twsrt.rules"

"""
DEFAULT_SRT_JSONC = """\
{
  // Canonical Sandbox Runtime policy. Add more fragments in config.toml.
  "enabled": true,
  "filesystem": {
    "allowWrite": [],
    "denyWrite": [],
    "denyRead": []
  },
  "network": {
    "allowedDomains": [],
    "deniedDomains": []
  }
}
"""
DEFAULT_BASH_JSONC = """\
{
  // Agent command policy.
  "allow": [],
  "ask": [],
  "deny": []
}
"""


@app.command(name="config")
def config_command(
    ctx: typer.Context,
    init: bool = typer.Option(
        False,
        "--init",
        help="Create a commented starter configuration before opening it.",
    ),
) -> None:
    """Open the canonical configuration in $EDITOR."""
    target: Path = ctx.obj["config_path"]
    if not target.exists():
        if not init:
            _error(f"Config not found: {target}. Use --init to create.")
            raise typer.Exit(2)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(DEFAULT_CONFIG_TOML)
        starters = {
            target.parent / "srt/base.jsonc": DEFAULT_SRT_JSONC,
            target.parent / "bash/base.jsonc": DEFAULT_BASH_JSONC,
        }
        for path, content in starters.items():
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)

    editor = _resolve_editor()
    try:
        result = subprocess.run([*editor, str(target)])
    except FileNotFoundError:
        log.debug("Opening config in editor failed", exc_info=True)
        _error(f"Editor not found: {shlex.join(editor)}")
        raise typer.Exit(1)
    raise typer.Exit(result.returncode)


@app.command()
def edit(
    ctx: typer.Context,
    kind: str = typer.Argument("all", help="Source kind to edit: srt, bash, or all"),
    profile: str | None = typer.Option(
        None, "--profile", "-p", help="Canonical-source profile"
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", "-n", help="Name the fragments, open nothing"
    ),
) -> None:
    """Open canonical-source fragments in $EDITOR.

    Without --profile every registered fragment opens; with it, only the
    fragments that profile resolves to (inherited ones included).

    The complement of `config`: that opens the registry, this opens the policy.
    Fragments are never compiled before opening, so one with a syntax error
    still opens -- that is exactly when you need an editor.
    """
    from twsrt.lib.legacy.config import SOURCE_KINDS, load_config, source_kind_error
    from twsrt.lib.legacy.profiles import resolve_profile

    config_path: Path = ctx.obj["config_path"]
    try:
        config = load_config(config_path)
        if profile is None:
            fragments_by_kind = {
                source_kind: list(source.fragments.values())
                for source_kind, source in config.sources.items()
            }
        else:
            fragments_by_kind = resolve_profile(config, profile).fragments
    except (OSError, ValueError) as exc:
        log.debug("Edit setup failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    if kind in SOURCE_KINDS and kind not in config.sources:
        _note(f"nothing to edit: {_unconfigured_kind(kind)}")
        return
    if kind != "all" and kind not in config.sources:
        _error(source_kind_error(kind, config.sources))
        raise typer.Exit(1)

    # config.sources order, so srt precedes bash exactly as config.toml reads.
    paths: list[Path] = []
    for source_kind in config.sources:
        if kind not in ("all", source_kind):
            continue
        for fragment in fragments_by_kind.get(source_kind, []):
            if fragment.path not in paths:
                paths.append(fragment.path)

    log.debug("Editing profile %r kind=%s fragments=%d", profile, kind, len(paths))
    for path in paths:
        try:
            absent = not path.exists()
        except OSError as exc:
            # exists() raises rather than returning False when the path cannot
            # be stat'ed at all -- a sandbox deny, or a TCC-protected directory.
            _warning(f"Cannot check fragment {path}: {exc.strerror or exc}")
            continue
        if absent:
            # Registered but absent: opening it is how a new fragment is created.
            _note(f"fragment does not exist yet, the editor creates it: {path}")

    editor = _resolve_editor()
    argv = _editor_argv(editor, paths)
    # Logged before the dry-run exit, so `-v -n` shows the exact command line.
    log.debug("Opening %d fragments: %s", len(paths), shlex.join(argv))

    if dry_run:
        for path in paths:
            _info(str(path))
        return

    try:
        result = subprocess.run(argv)
    except FileNotFoundError:
        log.debug("Opening fragments in editor failed", exc_info=True)
        _error(f"Editor not found: {shlex.join(editor)}")
        raise typer.Exit(1)

    _report_stale_targets(config_path, profile)
    raise typer.Exit(result.returncode)


@app.command()
def migrate(
    ctx: typer.Context,
    out: Path = typer.Option(
        ...,
        "--out",
        help="New or empty directory for the schema-2 config.toml and fragments",
    ),
) -> None:
    """Convert a twsrt 4.x configuration (-c) into schema 2 under --out.

    Writes one common-schema fragment per 4.x fragment (policy/<kind>-<name>.jsonc),
    a read-default fragment and a config.toml with the same profiles and
    targets. Nothing outside --out is touched. Lists on stderr every srt key
    that became a vendor extension. Review the result, then run twsrt with
    -c DIR/config.toml.
    """
    from twsrt.lib.migrate import migrate as convert

    try:
        result = convert(ctx.obj["config_path"], out)
    except (OSError, ValueError) as exc:
        log.debug("Migration failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)
    for line in result.moved:
        _note(f"moved into an extension: {line}")
    for path in result.written:
        _wrote(f"Wrote: {path}")
    typer.echo(str(out / "config.toml"))


@app.command()
def profiles(ctx: typer.Context) -> None:
    """List the configured profiles and the fragments each one resolves to.

    `*` marks default_profile. Fragments a profile selects itself are shown
    plain, inherited ones dimmed. A profile that cannot be used on its own
    (e.g. a mixin selecting no fragment for some source kind) is listed as
    invalid instead of failing the whole listing.
    """
    from rich.table import Table
    from rich.text import Text

    from twsrt.lib.legacy.config import load_config
    from twsrt.lib.legacy.profiles import resolve_profile

    try:
        config = load_config(ctx.obj["config_path"])
    except (OSError, ValueError) as exc:
        log.debug("Loading config failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    table = Table(caption="* default profile", caption_justify="left")
    table.add_column("Profile", style="bold cyan", no_wrap=True)
    table.add_column("Extends", style="magenta")
    # config.sources order, so srt precedes bash as in config.toml.
    for kind in config.sources:
        table.add_column(kind)

    for name in sorted(config.profiles):
        profile = config.profiles[name]
        label = (
            Text(f"{name} *", style="bold green")
            if name == config.default_profile
            else Text(name)
        )
        extends = ", ".join(profile.extends)
        try:
            resolved = resolve_profile(config, name)
        except ValueError as exc:
            invalid = Text(f"invalid: {exc}", style="red")
            table.add_row(label, extends, invalid, *[""] * (len(config.sources) - 1))
            continue
        cells = []
        for kind in config.sources:
            own = profile.selections.get(kind, [])
            cell = Text()
            for index, fragment in enumerate(resolved.fragments[kind]):
                if index:
                    cell.append(", ")
                cell.append(fragment.name, style="" if fragment.name in own else "dim")
            cells.append(cell)
        table.add_row(label, extends, *cells)

    _console().print(table)


@app.command()
def doctor(
    ctx: typer.Context,
    show_error: bool = typer.Option(False, "--error", help="Show errors"),
    show_warn: bool = typer.Option(False, "--warn", help="Show warnings"),
    show_info: bool = typer.Option(False, "--info", help="Show info"),
    show_all: bool = typer.Option(False, "--all", help="Show every level"),
) -> None:
    """Check every profile and fragment for errors, redundancy and pattern traps.

    Errors: a fragment that does not parse, a profile that does not compile.
    Warnings: rules covered by another rule, duplicates across fragments,
    redundant extends/selections, unused fragments, globs that grant less
    than they look. Info: harmless no-ops and platform caveats.
    Shows errors and warnings unless level options are given; they combine.
    The summary counts every level, shown or not. Exit 1 on any error.
    Writes nothing; drift is `diff`, enforcement `test`.
    """
    from twsrt.lib.legacy.config import load_config
    from twsrt.lib.doctor import diagnose

    config_path: Path = ctx.obj["config_path"]
    try:
        config = load_config(config_path)
    except (OSError, ValueError) as exc:
        log.debug("Loading config failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    # The twsrt Claude target plus the repo's own settings, which Claude also
    # loads and which twsrt never writes (relative-path trap, bkmr 3742).
    project = Path.cwd() / ".claude"
    claude_files = [project / "settings.json", project / "settings.local.json"]
    if config.claude_settings_path is not None:
        claude_files.insert(0, config.claude_settings_path)
    findings = diagnose(config, config_path.parent, claude_files)
    if not findings:
        _success("doctor: no findings")
        return

    levels = {
        "error": show_error,
        "warning": show_warn,
        "info": show_info,
    }
    if show_all:
        shown = set(levels)
    elif any(levels.values()):
        shown = {severity for severity, wanted in levels.items() if wanted}
    else:
        shown = {"error", "warning"}
    # The filter is display only: counts and the exit code see every finding.
    _print_findings([finding for finding in findings if finding.severity in shown])
    counts = {
        severity: sum(finding.severity == severity for finding in findings)
        for severity in _SEVERITY_STYLES
    }
    errors, warnings = counts["error"], counts["warning"]
    typer.secho(
        f"doctor: {errors} error{'' if errors == 1 else 's'}, "
        f"{warnings} warning{'' if warnings == 1 else 's'}, {counts['info']} info",
        fg=typer.colors.RED
        if errors
        else typer.colors.YELLOW
        if warnings
        else typer.colors.GREEN,
        bold=bool(errors),
    )
    if errors:
        raise typer.Exit(1)


_SEVERITY_STYLES = {"error": "bold red", "warning": "yellow", "info": "cyan"}


def _print_findings(findings: list) -> None:
    """Grouped by location (where to fix it), most severe location first.

    findings arrive ordered by severity, so first appearance orders the groups.
    Each affected entry gets its own line, aligned under the message.
    """
    from rich.text import Text

    console = _console()
    groups: dict[str, list] = {}
    for finding in findings:
        groups.setdefault(finding.location, []).append(finding)
    width = max((len(finding.code) for finding in findings), default=0)
    indent = " " * (2 + len("warning") + 2 + width + 2)
    for location, group in groups.items():
        console.print(Text(location, style="bold"), soft_wrap=True)
        for finding in group:
            line = Text("  ")
            line.append(
                f"{finding.severity:<7}", style=_SEVERITY_STYLES[finding.severity]
            )
            line.append(f"  {finding.code:<{width}}  ", style="dim")
            line.append(finding.message)
            console.print(line, soft_wrap=True)
            for item in finding.items:
                console.print(Text(f"{indent}• {item}"), soft_wrap=True)
        console.print()


def _report_stale_targets(config_path: Path, profile: str | None) -> None:
    """After editing, say whether the generated targets still match the sources.

    A fragment that no longer compiles exits non-zero: you just broke the policy
    and should hear it now, not at the next agent launch. Drift only warns --
    it is the expected outcome of an edit.
    """
    try:
        _, compiled = _compile(config_path, profile)
    except (OSError, ValueError) as exc:
        log.debug("Post-edit compile failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    drifted = _canonical_drift(compiled)
    if not drifted:
        _success("canonical: no drift")
        return
    for kind in drifted:
        _drift(f"{kind} canonical: drift")
    _drift("run `twsrt generate -w` to apply fragment changes")


@app.command()
def generate(
    ctx: typer.Context,
    agent: str = typer.Argument(
        "all",
        help="claude, copilot, codex, copilot-jetbrains, or all "
        "(every agent set in \\[targets])",
    ),
    write: bool = typer.Option(
        False,
        "--write",
        "-w",
        help="Write every file the preview lists. Without -w nothing is written",
    ),
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="Profile to compile (default: default_profile in config.toml)",
    ),
    project: bool = typer.Option(
        False,
        "--project",
        help="Claude only: target ./.twsrt/<profile>/ in the current directory instead "
        "of the global paths. With -w, stdout is that directory",
    ),
) -> None:
    """Compile the policy and translate it into agent configs.

    Without -w (preview): print each agent's config to stdout, list on stderr
    every file -w would write, and write nothing.

    Both modes stage first. Staging builds in memory the exact files -w writes:
    each agent's managed sections merged into its existing target file (your
    hooks, MCP servers and other keys are kept). Staging only reads, so an
    unparsable target fails the preview before -w would write anything.

    With -w: write those files, the canonical outputs (\\[sources] srt and bash
    output) and the agent targets (\\[targets]). The canonical outputs are
    rewritten whichever agent is named: `generate copilot -w` also rewrites the
    srt settings, overwriting hand edits there.

    Agent configs are translated from the canonical config; the agent argument
    only picks which translations run. An agent without a \\[targets] key is
    skipped with an Info note, whether named or covered by `all`. The preview
    does not print the canonical outputs: use `twsrt show`.

    The profile decides which commands ask before they run; the agent's own
    launch flags decide who answers. twsrt never skips prompts for an agent.

    --project: write into ./.twsrt/<profile>/ and add ./.twsrt to denyWrite.
    Launch with `claude --setting-sources project,local --settings
    DIR/claude-settings.json` or `srt -s DIR/srt-settings.json`, where DIR is
    the directory -w prints. Refused while ./.twsrt is a symlink or holds policy
    files of twsrt 3.x.
    """
    try:
        twsrt_dir = Path.cwd().resolve() / ".twsrt" if project else None
        if twsrt_dir is not None:
            agent = _project_agent(agent)
        config, compiled = _compile(ctx.obj["config_path"], profile, twsrt_dir)
        if twsrt_dir is not None:
            # Not optional here: --project copies hooks from the global target.
            config.require_target("claude")
            _check_project_directory(twsrt_dir, compiled.profile_name)
        generators = _select_generators(agent, config)
        log.debug(
            "Generating agents=%s write=%s",
            ",".join(generator.name for generator in generators),
            write,
        )
        rendered = {
            generator.name: generator.generate(
                _generator_input(generator, compiled, config), config
            )
            for generator in generators
        }
        # Staged in both modes: the preview hits every error -w would.
        if twsrt_dir is not None:
            staged = _stage_project_claude(
                rendered, config, twsrt_dir / compiled.profile_name
            )
        else:
            staged = _stage_agent_files(generators, rendered, compiled, config)
    except (OSError, ValueError) as exc:
        log.debug("Generation failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    log.debug("Prepared generated artifacts: staged_targets=%d", len(staged))
    _print_generator_warnings(generators, compiled, config)

    if write and twsrt_dir is not None:
        for document in compiled.documents.values():
            _atomic_write(document.output_path, _serialize(document.document))
            _wrote(f"Wrote canonical: {document.output_path}")
        for path, content in staged.items():
            _atomic_write(path, content)
            _wrote(f"Wrote: {path}")
        # The files hold absolute paths and the user's hooks: never commit them.
        _atomic_write(twsrt_dir / ".gitignore", "*\n")
        typer.echo(str(twsrt_dir / compiled.profile_name))
        return

    locked = _locked_jetbrains_files(staged, config)
    for path in locked:
        _warning(
            f"JetBrains IDE is running (lock found), so -w will skip {path}; "
            "close the IDE and re-run generate -w (a stale lock left by a "
            f"crashed IDE must be removed: {path.parent.parent / '.lock'})",
            urgent=True,
        )
        del staged[path]

    if write:
        for document in compiled.documents.values():
            _atomic_write(document.output_path, _serialize(document.document))
            _wrote(f"Wrote canonical: {document.output_path}")
        for path, content in staged.items():
            _atomic_write(path, content)
            _wrote(f"Wrote: {path}")
        if "codex" in rendered:
            _note("Restart Codex to load the updated permission profile and rules.")
        return

    for name, output in rendered.items():
        if len(rendered) > 1:
            _info(f"--- {name} ---")
        typer.echo(output)

    for document in compiled.documents.values():
        _would_write(f"Would write canonical: {document.output_path}")
    for path in staged:
        _would_write(f"Would write agent target: {path}")
    _note(
        "nothing written (preview only). "
        "Re-run with -w/--write to write the files above.",
        bold=True,
    )


@app.command()
def show(
    ctx: typer.Context,
    kind: str = typer.Argument("srt", help="Source kind to show: srt or bash"),
    profile: str | None = typer.Option(
        None, "--profile", "-p", help="Canonical-source profile"
    ),
) -> None:
    """Print the compiled canonical document (e.g. ~/.srt-settings.json).

    The canonical config is what SRT reads and the input for every agent
    translation. Writes nothing. Prints exactly what `generate -w` would
    write for the profile. The agent does not change canonical documents, so
    it is not accepted here.
    """
    from twsrt.lib.legacy.config import SOURCE_KINDS, source_kind_error

    try:
        _, compiled = _compile(ctx.obj["config_path"], profile)
    except (OSError, ValueError) as exc:
        log.debug("Show setup failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    if kind in SOURCE_KINDS and kind not in compiled.documents:
        _note(f"nothing to show: {_unconfigured_kind(kind)}")
        return
    if kind not in compiled.documents:
        _error(source_kind_error(kind, compiled.documents))
        raise typer.Exit(1)

    typer.echo(_serialize(compiled.documents[kind].document), nl=False)


@app.command()
def diff(
    ctx: typer.Context,
    agent: str = typer.Argument(
        "all", help="Target agent: claude, copilot, codex, copilot-jetbrains, or all"
    ),
    profile: str | None = typer.Option(
        None, "--profile", "-p", help="Canonical-source profile"
    ),
) -> None:
    """Compare compiled canonical and agent configuration with disk."""
    try:
        config, compiled = _compile(ctx.obj["config_path"], profile)
        generators = _select_generators(agent, config)
    except (OSError, ValueError) as exc:
        log.debug("Diff setup failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    log.debug(
        "Diffing agents=%s",
        ",".join(generator.name for generator in generators),
    )
    drifted = _canonical_drift(compiled)
    has_drift = bool(drifted)
    agent_drift = False
    for kind in compiled.documents:
        if kind in drifted:
            _drift(f"{kind} canonical: drift")
        else:
            _success(f"{kind} canonical: no drift")

    for generator in generators:
        target = config.require_target(generator.name)
        # copilot-jetbrains reports each missing file as drift (FR-030).
        if generator.name != "copilot-jetbrains" and not target.exists():
            _error(f"Target file not found for {generator.name}: {target}")
            raise typer.Exit(2)
        if (
            generator.name == "codex"
            and config.codex_rules_path is not None
            and not config.codex_rules_path.exists()
        ):
            _error(f"Target file not found for codex: {config.codex_rules_path}")
            raise typer.Exit(2)
        try:
            result = generator.diff(
                _generator_input(generator, compiled, config), target, config
            )
        except ValueError as exc:
            log.debug("Diff for agent %s failed", generator.name, exc_info=True)
            _error(str(exc))
            raise typer.Exit(1)
        log.debug(
            "Diff result agent=%s missing=%d extra=%d",
            generator.name,
            len(result.missing),
            len(result.extra),
        )
        if result.matched:
            _success(f"{generator.name}: no drift")
        else:
            has_drift = agent_drift = True
            _print_agent_drift(generator.name, target, result)

    if agent_drift:
        from rich.text import Text

        _console().print(
            Text.assemble(
                ("+ missing from target", "green"),
                "   ",
                ("- in target, not in sources", "red"),
            ),
            soft_wrap=True,
        )
    _print_generator_warnings(generators, compiled, config)

    if has_drift:
        raise typer.Exit(1)


def _print_agent_drift(name: str, target: Path, result) -> None:
    """Header naming the drifted file, then one bare entry per line; the
    +/- legend is printed once after all targets."""
    from rich.text import Text

    console = _console()
    console.print(
        Text.assemble(
            (f"{name}: ", "bold"),
            (f"{len(result.missing)} missing, {len(result.extra)} extra", "yellow"),
            "  ",
            (str(target), "dim"),
        ),
        soft_wrap=True,
    )
    for entry in result.missing:
        console.print(Text(f"  + {entry}", style="green"), soft_wrap=True)
    for entry in result.extra:
        console.print(Text(f"  - {entry}", style="red"), soft_wrap=True)
    console.print()


@app.command(name="test")
def test_command(
    ctx: typer.Context,
    profile: str | None = typer.Option(
        None, "--profile", "-p", help="Canonical-source profile"
    ),
    keyword: str | None = typer.Option(
        None, "--keyword", "-k", help="Run only probes whose kind or rule contains this"
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Print a JSON report instead of the table"
    ),
    timeout: float = typer.Option(30.0, "--timeout", help="Seconds per command"),
    deny_read: bool = typer.Option(False, "--denyRead", help="Probe denyRead"),
    deny_write: bool = typer.Option(False, "--denyWrite", help="Probe denyWrite"),
    allow_write: bool = typer.Option(False, "--allowWrite", help="Probe allowWrite"),
    allowed_domains: bool = typer.Option(
        False, "--allowedDomains", help="Probe allowedDomains and the allowlist canary"
    ),
    denied_domains: bool = typer.Option(
        False, "--deniedDomains", help="Probe deniedDomains"
    ),
) -> None:
    """Prove the effective SRT settings are enforced by probing the sandbox.

    Section options (named after the .srt-settings.json keys) combine; without
    any, every section is probed.
    """
    from twsrt.lib.probe import (
        SECTIONS,
        ProbeError,
        derive_probes,
        preflight,
        run_probe,
        scratch_root,
    )
    from twsrt.lib.legacy.sources import read_srt

    try:
        config, compiled = _compile(ctx.obj["config_path"], profile)
        settings = config.srt_path
        if not settings.exists():
            raise FileNotFoundError(
                f"SRT settings not found: {settings}. Run `twsrt generate -w` first."
            )
        srt = read_srt(settings)
        if "srt" in _canonical_drift(compiled):
            _warning(
                f"srt canonical drift: probing the on-disk {settings}; "
                "run `twsrt generate -w` to apply fragment changes"
            )
        else:
            log.debug("settings %s match the compiled srt document", settings)
        version = preflight(settings)
    except (OSError, ValueError, ProbeError) as exc:
        log.debug("Test setup failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(2)

    cwd, home = Path.cwd(), Path.home()
    with (
        tempfile.TemporaryDirectory(
            dir=scratch_root(srt, cwd, home), prefix=".twsrt-test-"
        ) as scratch,
        contextlib.ExitStack() as witness_dirs,
    ):
        log.debug("scratch dir %s (cwd %s, home %s)", scratch, cwd, home)
        # Absolute and ~ deny globs need a witness below their own root; one
        # temp dir per root, all removed when the run ends.
        created: dict[Path, Path] = {}

        def scratch_in(base: Path) -> Path:
            if base not in created:
                created[base] = Path(
                    witness_dirs.enter_context(
                        tempfile.TemporaryDirectory(dir=base, prefix=".twsrt-test-")
                    )
                )
                log.debug("witness dir %s", created[base])
            return created[base]

        probes = derive_probes(srt, cwd, home, Path(scratch), scratch_in=scratch_in)
        log.debug("derived %d probes", len(probes))
        sections = {
            section
            for section, wanted in zip(
                SECTIONS,
                (deny_read, deny_write, allow_write, allowed_domains, denied_domains),
            )
            if wanted
        }
        if sections:
            probes = [p for p in probes if p.section in sections]
            log.debug("sections %s kept %d probes", sorted(sections), len(probes))
        if keyword:
            derived = len(probes)
            probes = [p for p in probes if keyword in p.kind or keyword in p.rule]
            log.debug("keyword %r kept %d of %d probes", keyword, len(probes), derived)
        widths = _probe_widths(probes)
        if not json_output:
            _info(f"srt {version}, settings {settings}, {len(probes)} probes")
            typer.echo(
                _probe_row(
                    "STATUS", "KIND", "RULE", "CTL", "SBX", "MS", "PROBE", widths
                )
            )
        results = []
        for index, probe in enumerate(probes, start=1):
            log.debug(
                "probe %d/%d %s %s expect=%s%s",
                index,
                len(probes),
                probe.kind,
                probe.rule,
                probe.expect.value,
                " (skipped)" if probe.skip_reason else "",
            )
            result = run_probe(probe, settings, timeout)
            log.debug(
                "verdict %s %s %s control=%s sandbox=%s %dms%s",
                result.status.value,
                probe.kind,
                probe.rule,
                result.control_exit,
                result.sandbox_exit,
                result.duration_ms,
                f": {result.reason}" if result.reason else "",
            )
            results.append(result)
            if not json_output:
                _print_probe_result(result, widths)

    summary = _summarize(results)
    if json_output:
        typer.echo(
            json.dumps(_probe_report(version, settings, summary, results), indent=2)
        )
    else:
        _print_probe_details(results)
        _print_probe_summary(results, widths)
        line = " ".join(
            f"{key}={value}" for key, value in summary.items() if key != "total"
        )
        (_success if _probes_clean(summary) else _extra)(line)
    if not _probes_clean(summary):
        raise typer.Exit(1)


_PROBE_STATUS_COLORS = {
    "PASS": typer.colors.GREEN,
    "SKIP": typer.colors.YELLOW,
    "FAIL": typer.colors.RED,
    "INVALID": typer.colors.RED,
    "ERROR": typer.colors.RED,
}


_PROBE_RULE_WIDTH_CAP = 48


def _probe_widths(probes: list) -> tuple[int, int]:
    """Column widths for the table; a long absolute rule overflows its own row
    instead of widening every row."""
    kind = max([len("KIND"), *(len(p.kind) for p in probes)])
    rule = max([len("RULE"), *(len(p.rule) for p in probes)])
    return kind, min(rule, _PROBE_RULE_WIDTH_CAP)


def _probe_row(
    status: str,
    kind: str,
    rule: str,
    control: str,
    sandbox: str,
    duration: str,
    probe: str,
    widths: tuple[int, int],
) -> str:
    kind_width, rule_width = widths
    return (
        f"{status:<8} {kind:<{kind_width}} {rule:<{rule_width}} "
        f"{control:>3} {sandbox:>3} {duration:>6}  {probe}"
    )


def _print_probe_result(result, widths: tuple[int, int]) -> None:
    from twsrt.lib.probe import Status

    probe = result.probe
    status = result.status.value
    if result.status is Status.SKIP:
        row = _probe_row(
            status, probe.kind, probe.rule, "-", "-", "-", result.reason, widths
        )
    else:
        row = _probe_row(
            status,
            probe.kind,
            probe.rule,
            "-" if result.control_exit is None else str(result.control_exit),
            "-" if result.sandbox_exit is None else str(result.sandbox_exit),
            str(result.duration_ms),
            probe.command,
            widths,
        )
    colored = typer.style(row[: len(status)], fg=_PROBE_STATUS_COLORS[status])
    typer.echo(colored + row[len(status) :])


def _print_probe_details(results: list) -> None:
    """One block per failed probe. Deliberately unboxed and soft-wrapped: the
    command line must copy-paste intact to reproduce the verdict by hand."""
    from rich.text import Text

    from twsrt.lib.probe import Status

    console = _console()
    for result in results:
        if result.status in (Status.PASS, Status.SKIP):
            continue
        probe = result.probe
        status = result.status.value
        console.print()
        console.print(
            Text.assemble(
                (status, f"bold {_PROBE_STATUS_COLORS[status]}"),
                (f" {probe.kind} ", "dim"),
                (probe.rule, "bold"),
            ),
            soft_wrap=True,
        )
        fields = [("reason", result.reason), ("command", probe.command)]
        if result.sandbox_stderr.strip():
            fields.append(("stderr", result.sandbox_stderr.strip()))
        for label, value in fields:
            console.print(Text.assemble((f"  {label}: ", "dim"), value), soft_wrap=True)


def _print_probe_summary(results: list, widths: tuple[int, int]) -> None:
    """One line per probe that did not pass, so a long table needs no scrolling."""
    from twsrt.lib.probe import Status

    flagged = [result for result in results if result.status is not Status.PASS]
    if not flagged:
        return
    kind_width, rule_width = widths
    _info("--- summary ---")
    for result in flagged:
        status = result.status.value
        probe = result.probe
        line = (
            f"{status:<8} {probe.kind:<{kind_width}} {probe.rule:<{rule_width}}  "
            f"{result.reason}"
        )
        typer.echo(
            typer.style(status, fg=_PROBE_STATUS_COLORS[status]) + line[len(status) :]
        )


def _summarize(results: list) -> dict[str, int]:
    from twsrt.lib.probe import Status

    def count(status: Status) -> int:
        return sum(1 for result in results if result.status is status)

    return {
        "total": len(results),
        "passed": count(Status.PASS),
        "failed": count(Status.FAIL),
        "invalid": count(Status.INVALID),
        "error": count(Status.ERROR),
        "skipped": count(Status.SKIP),
    }


def _probes_clean(summary: dict[str, int]) -> bool:
    return summary["failed"] + summary["invalid"] + summary["error"] == 0


def _probe_report(
    version: str, settings: Path, summary: dict[str, int], results: list
) -> dict:
    return {
        "srt_version": version,
        "settings": str(settings),
        "summary": summary,
        "results": [
            {
                "kind": result.probe.kind,
                "section": result.probe.section,
                "rule": result.probe.rule,
                "command": result.probe.command,
                "expect": result.probe.expect.value,
                "status": result.status.value,
                "control_exit": result.control_exit,
                "sandbox_exit": result.sandbox_exit,
                "control_stderr": result.control_stderr,
                "sandbox_stderr": result.sandbox_stderr,
                "duration_ms": result.duration_ms,
                "reason": result.reason,
            }
            for result in results
        ],
    }


def _compile(
    config_path: Path,
    profile_name: str | None,
    twsrt_dir: Path | None = None,
) -> tuple[AppConfig, CompilationResult]:
    """Load, resolve and compile.

    With twsrt_dir, canonical outputs move to its <profile> subdirectory, so
    sessions with different profiles do not overwrite each other's policy.
    """
    from twsrt.lib.legacy.config import DEFAULT_OUTPUT_NAMES, load_config
    from twsrt.lib.legacy.profiles import resolve_profile
    from twsrt.lib.legacy.sources import compile_sources

    config = load_config(config_path)
    resolved = resolve_profile(config, profile_name)
    extra_deny_write: list[str] = []
    if twsrt_dir is not None:
        for kind, source in list(config.sources.items()):
            config.sources[kind] = replace(
                source,
                output_path=twsrt_dir / resolved.name / DEFAULT_OUTPUT_NAMES[kind],
            )
        # An agent able to write here could loosen the policy of a later launch.
        extra_deny_write.append(str(twsrt_dir))
    compiled = compile_sources(config, resolved, extra_deny_write)
    log.debug(
        "Compiled profile %r: fragments=%d documents=%d rules=%d",
        resolved.name,
        sum(len(fragments) for fragments in resolved.fragments.values()),
        len(compiled.documents),
        len(compiled.rules),
    )
    srt = compiled.srt_result
    config.network_config = srt.network_config
    config.filesystem_config = srt.filesystem_config
    config.sandbox_config = srt.sandbox_config
    # The srt file is rendered from the policy model (plan S08); findings
    # reach the output with the schema-2 CLI (S14).
    from twsrt.lib.legacy.convert import apply_bridge

    apply_bridge(config, compiled)
    return config, compiled


def _generator_input(generator, compiled: CompilationResult, config: AppConfig):
    from twsrt.lib.legacy.convert import generator_input

    return generator_input(generator.name, compiled, config)


def _select_generators(agent: str, config: AppConfig) -> list:
    """The configured agents among those requested ("all" or one name).

    Agents are optional: an unconfigured one is skipped with an Info note,
    whether named or covered by "all". An agent is configured by its [targets]
    key alone, so preview, write and diff all see the same set: an unset key
    never falls back to a real path.
    """
    from twsrt.lib.agent import GENERATORS

    if agent != "all" and agent not in GENERATORS:
        raise ValueError(f"Unknown agent {agent!r}. Available: {', '.join(GENERATORS)}")
    requested = list(GENERATORS) if agent == "all" else [agent]
    configured = [name for name in requested if config.agent_target(name) is not None]
    if agent == "all" and not configured:
        _note(
            "no agent targets set in [targets] of config.toml, so only the "
            "canonical outputs are handled. To add an agent, set "
            "claude_settings, copilot_settings, copilot_output, codex_config or "
            "copilot_jetbrains_xml."
        )
        return []
    for name in requested:
        if name not in configured:
            _note(
                f"{name} skipped: [targets].{AGENT_TARGET_KEYS[name]} "
                "is not set in config.toml"
            )
    return [GENERATORS[name] for name in configured]


def _unconfigured_kind(kind: str) -> str:
    return (
        f"source kind {kind!r} is not configured "
        f"(add [sources.{kind}] to config.toml to enable it)"
    )


def _stage_agent_files(
    generators: list,
    rendered: dict[str, str],
    compiled: CompilationResult,
    config: AppConfig,
) -> dict[Path, str]:
    from twsrt.lib.claude import selective_merge
    from twsrt.lib.codex import CodexGenerator
    from twsrt.lib.copilot import CopilotGenerator
    from twsrt.lib.copilot_jetbrains import CopilotJetbrainsGenerator

    staged: dict[Path, str] = {}
    for generator in generators:
        if generator.name == "claude":
            target = config.require_target("claude")
            document = selective_merge(target, json.loads(rendered[generator.name]))
            staged[target] = json.dumps(document, indent=2) + "\n"
        elif generator.name == "copilot":
            assert isinstance(generator, CopilotGenerator)
            if config.copilot_output_path is not None:
                target = config.require_target("copilot")
                staged[target] = (
                    generator.generate_flags(
                        _generator_input(generator, compiled, config), config
                    )
                    + "\n"
                )
            staged.update(
                generator.render_settings(
                    _generator_input(generator, compiled, config), config
                )
            )
        elif generator.name == "codex":
            assert isinstance(generator, CodexGenerator)
            staged.update(
                generator.render_write_files(
                    _generator_input(generator, compiled, config), config
                )
            )
        elif generator.name == "copilot-jetbrains":
            assert isinstance(generator, CopilotJetbrainsGenerator)
            staged.update(
                generator.render_write_files(
                    _generator_input(generator, compiled, config), config
                )
            )
    return staged


def _locked_jetbrains_files(staged: dict[Path, str], config: AppConfig) -> list[Path]:
    """Staged JetBrains XML files whose IDE is running (ADR 0009 decision 5)."""
    from twsrt.lib.copilot_jetbrains import locked

    return [
        path
        for path in config.copilot_jetbrains_xml_paths
        if path in staged and locked(path)
    ]


def _project_agent(agent: str) -> str:
    """Project mode serves agents that take a settings file per launch."""
    if agent in ("codex", "copilot", "copilot-jetbrains"):
        raise ValueError(
            f"agent {agent!r} is not supported with --project: only Claude "
            "(--settings) and srt (-s) read a per-launch settings file"
        )
    return "claude" if agent == "all" else agent


# Written directly into ./.twsrt by twsrt 3.x.
_3X_PROJECT_FILES = (
    "srt-settings.json",
    "bash-rules.json",
    "claude-settings.json",
    "claude-settings.yolo.json",
)


def _check_project_directory(twsrt_dir: Path, profile: str) -> None:
    """Refuse a ./.twsrt that would misdirect this write or a later launch."""
    # A repository can ship the link: the policy would land outside ./.twsrt,
    # on the global files or where the agent may write.
    for path in (twsrt_dir, twsrt_dir / profile):
        if path.is_symlink():
            raise ValueError(
                f"{path} is a symlink; --project writes only into a real directory. "
                "Remove it and re-run."
            )
    # A launcher on the 3.x path would keep loading a frozen policy.
    stale = [
        str(twsrt_dir / name)
        for name in _3X_PROJECT_FILES
        if (twsrt_dir / name).is_file()
    ]
    if stale:
        raise ValueError(
            f"policy files of twsrt 3.x are never updated: {', '.join(stale)}. "
            f"Delete them and launch from {twsrt_dir / profile} "
            "(the directory -w prints)."
        )


def _stage_project_claude(
    rendered: dict[str, str], config: AppConfig, directory: Path
) -> dict[Path, str]:
    """Merge the project policy onto the global Claude target.

    The project file is launched with --setting-sources project,local, which
    skips ~/.claude/settings.json, so hooks, plugins and model must be carried
    over from the global target. Nothing global changes. The premise and its
    failure modes are recorded in
    doc/REFERENCE.md#claude-per-project-launch-premise.
    """
    from twsrt.lib.claude import selective_merge

    base = config.require_target("claude")
    if not base.exists():
        raise FileNotFoundError(
            f"{base} not found: --project copies hooks, plugins and model from "
            f"it. Run `twsrt generate claude -w` first."
        )
    document = selective_merge(base, json.loads(rendered["claude"]))
    return {directory / "claude-settings.json": json.dumps(document, indent=2) + "\n"}


def _print_generator_warnings(
    generators: list, compiled: CompilationResult, config: AppConfig
) -> None:
    # Both Copilot generators share build_policy, hence its warnings: print once.
    seen: set[str] = set()
    for generator in generators:
        source = _generator_input(generator, compiled, config)
        warnings = generator.compatibility_warnings(source, config)
        if hasattr(generator, "findings"):
            # ponytail: findings as plain warnings until FR-017 output (S14).
            warnings = [
                f.message for f in generator.findings(source, config)
            ] + warnings
        log.debug(
            "Compatibility warnings agent=%s count=%d", generator.name, len(warnings)
        )
        for warning in warnings:
            if warning not in seen:
                seen.add(warning)
                _warning(warning)


# Editors that take one tab per file. `vi` is deliberately absent: it is the
# portable fallback and a genuine POSIX vi has no -p.
_TAB_PER_FILE_EDITORS = frozenset({"vim", "nvim", "gvim", "mvim"})


def _editor_argv(editor: list[str], paths: list[Path]) -> list[str]:
    """Build the editor command line, one tab per file where that is supported.

    An $EDITOR that already carries arguments is a stated preference and is
    passed through untouched; only a bare vim-family binary is augmented.
    """
    argv = list(editor)
    if len(argv) == 1 and Path(argv[0]).name in _TAB_PER_FILE_EDITORS:
        argv.append("-p")
    return [*argv, *(str(path) for path in paths)]


def _resolve_editor() -> list[str]:
    """Resolve the editor exactly like twagent: $EDITOR, then vi.

    Split with shlex: the conventional `EDITOR="code -w"` or `EDITOR="nvim -p"`
    is argv, and passing it as one string makes exec hunt for a binary whose
    name contains a space.
    """
    return shlex.split(os.environ.get("EDITOR") or "vi")


def _serialize(document: dict) -> str:
    from twsrt.lib.legacy.sources import serialize_document

    return serialize_document(document)


def _canonical_drift(compiled: CompilationResult) -> list[str]:
    """Source kinds whose compiled document no longer matches its output file."""
    return [
        kind
        for kind, document in compiled.documents.items()
        if _read_json_object(document.output_path) != document.document
    ]


def _read_json_object(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        value = json.loads(path.read_text())
    except json.JSONDecodeError:
        log.debug("Canonical target is not valid JSON: %s", path)
        return None
    return value if isinstance(value, dict) else None


def _atomic_write(path: Path, content: str) -> None:
    log.debug("Writing target path=%s", path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "w") as file:
            file.write(content)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


@app.command(hidden=True)
def version() -> None:
    """Print version string."""
    typer.echo(f"twsrt version: {__version__}")


if __name__ == "__main__":
    app()
