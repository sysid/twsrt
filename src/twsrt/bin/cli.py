"""twsrt CLI — agent security configuration generator."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

import typer

from twsrt.lib.compile import CompiledPolicy
from twsrt.lib.models import AGENT_TARGET_KEYS, AppConfig

__version__ = "5.4.0"

app = typer.Typer(
    name="twsrt",
    help="Agent security configuration generator.\n\n"
    "Two stages. (1) A profile's fragments compile into the policy: one "
    "vendor-neutral document, the single source of truth. (2) Each target's "
    "native config (srt settings, Claude settings, Codex config and rules, "
    "Copilot settings and flags) is translated from it, with a finding for "
    "every rule a target cannot express exactly. Inspect stage 1 with `show`, "
    "stage 2 with `generate <target>`.",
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
# twsrt configuration (schema 2): policy fragments, profiles and targets.
#
# The policy lives in the registered *.jsonc fragments, one common schema for
# every agent. twsrt resolves one profile, composes its fragments into the
# compiled policy and translates it into each target's native configuration.
# Relative paths below resolve from this file.

schema_version = 2

# Profile used by generate/diff/show/test when --profile is omitted.
default_profile = "default"

# The compiled policy, written on every `generate -w` (default: next to this file).
# policy_output = "policy.json"


# -----------------------------------------------------------------------------
# Fragments
# -----------------------------------------------------------------------------
# Names are arbitrary profile-facing identifiers; paths must end in .jsonc.

[fragments.base]
path = "policy/base.jsonc"

# [fragments.work]
# path = "policy/work.jsonc"


# -----------------------------------------------------------------------------
# Profiles
# -----------------------------------------------------------------------------
# Parents resolve before children; repeated fragments are deduplicated.
# Inheritance adds compatible fragments, it never overrides conflicting values.

[profiles.default]
fragments = ["base"]

# [profiles.work]
# extends = ["default"]
# fragments = ["work"]


# -----------------------------------------------------------------------------
# Fidelity: translations a target cannot express without loosening the policy
# -----------------------------------------------------------------------------
# generate refuses a target with an unaccepted lossy-unsafe finding and names
# the entry that accepts it: "code:rule", or "code:*" for every rule.
# [fidelity.accept]
# copilot-jetbrains = ["command-rules-missing:*"]


# -----------------------------------------------------------------------------
# Credential features per target (default: deny; JetBrains: none)
# -----------------------------------------------------------------------------
# [credential_features]
# srt = ["deny", "mask", "tls-terminate"]
# copilot = ["deny", "mask"]


# -----------------------------------------------------------------------------
# Targets
# -----------------------------------------------------------------------------
# A target is configured only when its key is set; generate/diff skip the
# others with a note. Home-relative and absolute paths are supported.

[targets]
# Sandbox Runtime settings. srt reads only ~/.srt-settings.json unless launched
# with `srt -s <file>`.
# srt_settings = "~/.srt-settings.json"

# Claude Code: twsrt merges its own sections and keeps every other key.
# claude_settings = "~/.claude/settings.json"

# GitHub Copilot CLI native sandbox (ADR 0009).
# copilot_settings = "~/.copilot/settings.json"

# GitHub Copilot CLI flags file (--deny-tool, --secret-env-vars).
# copilot_output = "copilot-flags.txt"

# Copilot in JetBrains IDEs: one github-copilot.xml per product and version.
# copilot_jetbrains_xml = [
#   "~/Library/Application Support/JetBrains/IntelliJIdea2026.2/options/github-copilot.xml",
# ]

# Codex user config; twsrt merges only its own permission profile into it.
# codex_config = "~/.codex/config.toml"
# codex_rules = "~/.codex/rules/twsrt.rules"
"""
DEFAULT_POLICY_JSONC = """\
{
  // The policy every target is translated from. Add fragments in config.toml.
  "filesystem": {
    "read": { "default": "allow", "deny": [] },
    "write": { "allow": ["."], "deny": [] }
  },
  "network": { "allow": [], "deny": [] },
  "commands": { "deny": [], "ask": [] }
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
    """Open the configuration in $EDITOR."""
    target: Path = ctx.obj["config_path"]
    if not target.exists():
        if not init:
            _error(f"Config not found: {target}. Use --init to create.")
            raise typer.Exit(2)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(DEFAULT_CONFIG_TOML)
        starter = target.parent / "policy/base.jsonc"
        if not starter.exists():
            starter.parent.mkdir(parents=True, exist_ok=True)
            starter.write_text(DEFAULT_POLICY_JSONC)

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
    profile: str | None = typer.Option(
        None, "--profile", "-p", help="Open only the fragments of this profile"
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", "-n", help="Name the fragments, open nothing"
    ),
) -> None:
    """Open policy fragments in $EDITOR.

    Without --profile every registered fragment opens; with it, only the
    fragments that profile resolves to (inherited ones included).

    The complement of `config`: that opens the registry, this opens the policy.
    Fragments are never compiled before opening, so one with a syntax error
    still opens -- that is exactly when you need an editor.
    """
    from twsrt.lib.config import load_config, resolve_profile

    config_path: Path = ctx.obj["config_path"]
    try:
        config = load_config(config_path)
        if profile is None:
            fragments = list(config.fragments.values())
        else:
            fragments = resolve_profile(config, profile)[1]
    except (OSError, ValueError) as exc:
        log.debug("Edit setup failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    paths = list(dict.fromkeys(fragment.path for fragment in fragments))
    log.debug("Editing profile %r fragments=%d", profile, len(paths))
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
    (e.g. a mixin selecting no fragment) is listed as invalid instead of
    failing the whole listing.
    """
    from rich.table import Table
    from rich.text import Text

    from twsrt.lib.config import load_config, resolve_profile

    try:
        config = load_config(ctx.obj["config_path"])
    except (OSError, ValueError) as exc:
        log.debug("Loading config failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    table = Table(caption="* default profile", caption_justify="left")
    table.add_column("Profile", style="bold cyan", no_wrap=True)
    table.add_column("Extends", style="magenta")
    table.add_column("Fragments")

    for name in sorted(config.profiles):
        profile = config.profiles[name]
        label = (
            Text(f"{name} *", style="bold green")
            if name == config.default_profile
            else Text(name)
        )
        extends = ", ".join(profile.extends)
        try:
            fragments = resolve_profile(config, name)[1]
        except ValueError as exc:
            table.add_row(label, extends, Text(f"invalid: {exc}", style="red"))
            continue
        cell = Text()
        for index, fragment in enumerate(fragments):
            if index:
                cell.append(", ")
            own = fragment.name in profile.fragments
            cell.append(fragment.name, style="" if own else "dim")
        table.add_row(label, extends, cell)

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
    from twsrt.lib.config import load_config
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
    """After editing, say whether the compiled policy on disk is still current.

    A fragment that no longer compiles exits non-zero: you just broke the policy
    and should hear it now, not at the next agent launch. Drift only warns --
    it is the expected outcome of an edit.
    """
    try:
        config, compiled = _compile(config_path, profile)
    except (OSError, ValueError) as exc:
        log.debug("Post-edit compile failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    if not _policy_drift(config, compiled):
        _success("policy: no drift")
        return
    _drift("policy: drift")
    _drift("run `twsrt generate -w` to apply fragment changes")


@app.command()
def generate(
    ctx: typer.Context,
    agent: str = typer.Argument(
        "all",
        help="srt, claude, copilot, codex, copilot-jetbrains, or all "
        "(every target set in \\[targets])",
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
        help="Claude and srt only: target ./.twsrt/<profile>/ in the current directory instead "
        "of the global paths. With -w, stdout is that directory",
    ),
    show_findings: bool = typer.Option(
        False,
        "--findings",
        help="List every translation finding, also with -w",
    ),
) -> None:
    """Compile the policy and translate it into each target's configuration.

    Without -w (preview): print each target's config to stdout and every
    translation finding to stderr, list every file -w would write, and write
    nothing.

    Both modes stage first. Staging builds in memory the exact files -w writes:
    each target's managed sections merged into its existing file (your hooks,
    MCP servers and other keys are kept). A target that would loosen the
    policy without an accept entry in \\[fidelity.accept] fails the run, and
    nothing is written.

    With -w: write the compiled policy (policy_output) and the selected
    targets, then print one finding summary line per target. srt is a target
    like the agents: `generate claude -w` does not rewrite the srt settings.

    The profile decides which commands ask before they run; the agent's own
    launch flags decide who answers. twsrt never skips prompts for an agent.

    --project: write policy.json, srt-settings.json and claude-settings.json
    into ./.twsrt/<profile>/ and add ./.twsrt to every write deny. Launch with
    `claude --setting-sources project,local --settings DIR/claude-settings.json`
    or `srt -s DIR/srt-settings.json`, where DIR is the directory -w prints.
    Refused while ./.twsrt is a symlink or holds policy files of twsrt 3.x.
    """
    try:
        twsrt_dir = Path.cwd().resolve() / ".twsrt" if project else None
        project_generators = _project_generators(agent) if project else None
        config, compiled = _compile(ctx.obj["config_path"], profile, twsrt_dir)
        policy = compiled.policy
        if twsrt_dir is not None:
            # Not optional here: --project copies hooks from the global target.
            config.require_target("claude")
            _check_project_directory(twsrt_dir, compiled.profile_name)
        generators = project_generators or _select_generators(agent, config)
        log.debug(
            "Generating targets=%s write=%s",
            ",".join(generator.name for generator in generators),
            write,
        )
        rendered = {
            generator.name: generator.generate(policy, config)
            for generator in generators
        }
        # Staged in both modes: the preview hits every error -w would.
        if twsrt_dir is not None:
            staged = _stage_project(rendered, config, compiled, twsrt_dir)
        else:
            staged = _stage_targets(generators, config, policy)
    except (OSError, ValueError) as exc:
        log.debug("Generation failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    log.debug("Prepared generated artifacts: staged_targets=%d", len(staged))
    refused = _report_findings(
        generators, policy, config, full=show_findings or not write
    )
    _print_generator_warnings(generators, policy, config)
    if refused:
        count = sum(len(findings) for findings in refused.values())
        _error(
            f"{count} lossy-unsafe finding{'' if count == 1 else 's'} not "
            "accepted; nothing written. Fix the policy, or accept them in "
            "config.toml:"
        )
        typer.echo(_accept_suggestion(refused), err=True)
        raise typer.Exit(1)

    if write and twsrt_dir is not None:
        for path, content in staged.items():
            _atomic_write(path, content)
            _wrote(f"Wrote: {path}")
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

    policy_output = _policy_output(config)
    if write:
        _atomic_write(policy_output, compiled.serialize())
        _wrote(f"Wrote policy: {policy_output}")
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

    # Per-project mode writes its own policy.json, staged with the rest.
    if twsrt_dir is None:
        _would_write(f"Would write policy: {policy_output}")
    for path in staged:
        _would_write(f"Would write target: {path}")
    _note(
        "nothing written (preview only). "
        "Re-run with -w/--write to write the files above.",
        bold=True,
    )


@app.command()
def show(
    ctx: typer.Context,
    what: str = typer.Argument(
        "policy", help="policy (the compiled policy) or srt (its srt rendering)"
    ),
    profile: str | None = typer.Option(
        None, "--profile", "-p", help="Profile to compile"
    ),
) -> None:
    """Print the compiled policy, or its srt rendering (FR-075).

    The compiled policy is the input for every target translation and exactly
    what `generate -w` writes to policy_output. `show srt` prints the srt
    settings for the profile, whether or not the srt target is configured.
    Writes nothing.
    """
    from twsrt.lib.srt import SrtGenerator

    if what not in ("policy", "srt"):
        _error(f"Unknown document {what!r}; available: policy, srt")
        raise typer.Exit(1)
    try:
        config, compiled = _compile(ctx.obj["config_path"], profile)
    except (OSError, ValueError) as exc:
        log.debug("Show setup failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    if what == "policy":
        typer.echo(compiled.serialize(), nl=False)
    else:
        typer.echo(SrtGenerator().generate(compiled.policy, config))


@app.command()
def diff(
    ctx: typer.Context,
    agent: str = typer.Argument(
        "all",
        help="Target: srt, claude, copilot, codex, copilot-jetbrains, or all",
    ),
    profile: str | None = typer.Option(
        None, "--profile", "-p", help="Profile to compile"
    ),
) -> None:
    """Compare the compiled policy and each target's configuration with disk.

    Compiles the fragments fresh on every run: no `generate` is needed first.
    Drift shows what `generate -w` would change.
    """
    try:
        config, compiled = _compile(ctx.obj["config_path"], profile)
        generators = _select_generators(agent, config)
    except (OSError, ValueError) as exc:
        log.debug("Diff setup failed", exc_info=True)
        _error(str(exc))
        raise typer.Exit(1)

    log.debug(
        "Diffing targets=%s",
        ",".join(generator.name for generator in generators),
    )
    has_drift = _policy_drift(config, compiled)
    agent_drift = False
    if has_drift:
        _drift("policy: drift")
    else:
        _success("policy: no drift")

    policy = compiled.policy
    for generator in generators:
        target = config.require_target(generator.name)
        # copilot-jetbrains reports each missing file as drift (FR-030).
        if generator.name not in ("copilot-jetbrains", "srt") and not target.exists():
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
            result = generator.diff(policy, target, config)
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
                ("- in target, not in the policy", "red"),
            ),
            soft_wrap=True,
        )
    _print_generator_warnings(generators, policy, config)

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
        None, "--profile", "-p", help="Profile to compile"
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
    credentials: bool = typer.Option(
        False,
        "--credentials",
        help="Probe credentials.envVars (removed or masked inside the sandbox)",
    ),
) -> None:
    """Prove the profile's srt rendering is enforced by probing the sandbox.

    The srt settings are rendered in memory from the compiled policy, whether
    or not the srt target is configured or written (FR-077). Section options
    (named after the srt settings keys) combine; without any, every section is
    probed.
    """
    from twsrt.lib.probe import (
        SECTIONS,
        ProbeError,
        derive_probes,
        preflight,
        run_probe,
        scratch_root,
    )
    from twsrt.lib.srt import SrtGenerator

    with tempfile.TemporaryDirectory(prefix="twsrt-test-settings-") as settings_dir:
        try:
            config, compiled = _compile(ctx.obj["config_path"], profile)
            rendering = SrtGenerator().render(compiled.policy, config).document
            settings = Path(settings_dir) / "srt-settings.json"
            settings.write_text(json.dumps(rendering, indent=2) + "\n")
            srt = rendering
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
                    (
                        deny_read,
                        deny_write,
                        allow_write,
                        allowed_domains,
                        denied_domains,
                        credentials,
                    ),
                )
                if wanted
            }
            if sections:
                probes = [p for p in probes if p.section in sections]
                log.debug("sections %s kept %d probes", sorted(sections), len(probes))
            if keyword:
                derived = len(probes)
                probes = [p for p in probes if keyword in p.kind or keyword in p.rule]
                log.debug(
                    "keyword %r kept %d of %d probes", keyword, len(probes), derived
                )
            widths = _probe_widths(probes)
            if not json_output:
                _info(
                    f"srt {version}, profile {compiled.profile_name}, "
                    f"{len(probes)} probes"
                )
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
            json.dumps(
                _probe_report(version, compiled.profile_name, summary, results),
                indent=2,
            )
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
    version: str, profile: str, summary: dict[str, int], results: list
) -> dict:
    # The settings file is a temporary rendering, gone when the report prints.
    return {
        "srt_version": version,
        "profile": profile,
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
) -> tuple[AppConfig, CompiledPolicy]:
    """Load schema 2, resolve the profile and compile its fragments.

    With twsrt_dir (per-project mode), the directory joins every write deny:
    an agent able to write there could loosen the policy of a later launch.
    """
    from twsrt.lib.compile import compile_policy
    from twsrt.lib.config import load_config, resolve_profile
    from twsrt.lib.jsonc import load as load_jsonc

    config = load_config(config_path)
    name, fragments = resolve_profile(config, profile_name)
    loaded = [(fragment, load_jsonc(fragment.path)) for fragment in fragments]
    extra = [*config.policy_files, *([str(twsrt_dir)] if twsrt_dir else [])]
    compiled = compile_policy(name, loaded, extra)
    log.debug("Compiled profile %r: fragments=%d", name, len(fragments))
    return config, compiled


def _select_generators(agent: str, config: AppConfig) -> list:
    """The configured targets among those requested ("all" or one name).

    Targets are optional: an unconfigured one is skipped with an Info note,
    whether named or covered by "all". A target is configured by its [targets]
    key alone, so preview, write and diff all see the same set: an unset key
    never falls back to a real path.
    """
    from twsrt.lib.agent import GENERATORS

    if agent != "all" and agent not in GENERATORS:
        raise ValueError(
            f"Unknown target {agent!r}. Available: {', '.join(GENERATORS)}"
        )
    requested = list(GENERATORS) if agent == "all" else [agent]
    configured = [name for name in requested if config.agent_target(name) is not None]
    if agent == "all" and not configured:
        _note(
            "no targets set in [targets] of config.toml, so only the compiled "
            "policy is handled. To add a target, set srt_settings, "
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


def _stage_targets(generators: list, config: AppConfig, policy) -> dict[Path, str]:
    staged: dict[Path, str] = {}
    for generator in generators:
        staged.update(generator.render_write_files(policy, config))
    return staged


def _locked_jetbrains_files(staged: dict[Path, str], config: AppConfig) -> list[Path]:
    """Staged JetBrains XML files whose IDE is running (ADR 0009 decision 5)."""
    from twsrt.lib.copilot_jetbrains import locked

    return [
        path
        for path in config.copilot_jetbrains_xml_paths
        if path in staged and locked(path)
    ]


def _project_generators(agent: str) -> list:
    """Project mode serves agents that take a settings file per launch."""
    from twsrt.lib.agent import GENERATORS

    if agent not in ("all", "srt", "claude"):
        raise ValueError(
            f"agent {agent!r} is not supported with --project: only Claude "
            "(--settings) and srt (-s) read a per-launch settings file"
        )
    # Both files are written either way: the Claude file is launched with the
    # srt settings of the same profile, so both renderings' findings count.
    return [GENERATORS["srt"], GENERATORS["claude"]]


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


def _stage_project(
    rendered: dict[str, str],
    config: AppConfig,
    compiled: CompiledPolicy,
    twsrt_dir: Path,
) -> dict[Path, str]:
    """The per-project files: compiled policy, srt rendering and Claude settings.

    The Claude file is launched with --setting-sources project,local, which
    skips ~/.claude/settings.json, so hooks, plugins and model are carried
    over from the global target. Nothing global changes. The premise and its
    failure modes are recorded in
    doc/REFERENCE.md#claude-per-project-launch-premise.
    """
    from twsrt.lib.claude import selective_merge

    directory = twsrt_dir / compiled.profile_name
    base = config.require_target("claude")
    if not base.exists():
        raise FileNotFoundError(
            f"{base} not found: --project copies hooks, plugins and model from "
            f"it. Run `twsrt generate claude -w` first."
        )
    document = selective_merge(base, json.loads(rendered["claude"]))
    return {
        # The files hold absolute paths and the user's hooks: never commit them.
        twsrt_dir / ".gitignore": "*\n",
        directory / "policy.json": compiled.serialize(),
        directory / "srt-settings.json": rendered["srt"] + "\n",
        directory / "claude-settings.json": json.dumps(document, indent=2) + "\n",
    }


def _print_generator_warnings(generators: list, policy, config: AppConfig) -> None:
    """What a write would change in a target beyond the policy itself."""
    seen: set[str] = set()
    for generator in generators:
        for warning in generator.compatibility_warnings(policy, config):
            if warning not in seen:
                seen.add(warning)
                _warning(warning)


_CLASS_STYLES = {
    "approx": "yellow",
    "lossy-safe": "yellow",
    "lossy-unsafe": "bold red",
    "unsupported": "cyan",
}


def _report_findings(
    generators: list, policy, config: AppConfig, full: bool
) -> dict[str, list]:
    """Print translation findings (FR-017); return the refused ones per target
    (FR-012).

    full: every finding grouped by target (preview, --findings); otherwise one
    summary line per target, followed by its refused findings, which are
    always listed.
    """
    from rich.console import Console
    from rich.text import Text

    from twsrt.lib.fidelity import partition

    console = Console(
        stderr=True, color_system=None if "NO_COLOR" in os.environ else "auto"
    )
    refused_by_target: dict[str, list] = {}
    for generator in generators:
        findings = generator.findings(policy, config)
        refused, accepted, _ = partition(findings, config.accept)
        if refused:
            refused_by_target[generator.name] = refused
        if full:
            if findings:
                console.print(Text(f"{generator.name}:", style="bold"), soft_wrap=True)
            listed = findings
        else:
            counts: dict[str, int] = {}
            for finding in findings:
                label = finding.fidelity.value
                if finding in accepted:
                    label = "accepted lossy-unsafe"
                counts[label] = counts.get(label, 0) + 1
            summary = ", ".join(f"{n} {label}" for label, n in counts.items())
            console.print(
                Text(f"{generator.name}: {summary or 'exact'}"), soft_wrap=True
            )
            listed = refused
        labels = [
            finding.fidelity.value + (" (accepted)" if finding in accepted else "")
            for finding in listed
        ]
        # Widths from this target's own rows keep the rule column aligned.
        label_width = max((len(label) for label in labels), default=0) + 2
        code_width = max((len(finding.code) for finding in listed), default=0) + 2
        for finding, label in zip(listed, labels):
            line = Text("  ")
            line.append(
                f"{label:<{label_width}}", style=_CLASS_STYLES[finding.fidelity.value]
            )
            line.append(f"{finding.code:<{code_width}}", style="dim")
            line.append(f"{finding.rule}: {finding.message}")
            console.print(line, soft_wrap=True)
    return refused_by_target


def _accept_suggestion(refused_by_target: dict[str, list]) -> str:
    """The `[fidelity.accept]` block that would accept every refused finding.

    A code refused for one rule is suggested as `code:rule`; one refused for
    several rules as `code:*`, which keeps a refusal of 125 rules readable but
    also accepts that code's future rules, so the block says so.
    """
    lines = ["[fidelity.accept]"]
    code_wide = False
    for target, refused in refused_by_target.items():
        rules: dict[str, set[str]] = {}
        for finding in refused:
            rules.setdefault(finding.code, set()).add(finding.rule)
        entries = [
            (f'"{code}:{next(iter(names))}"', "")
            if len(names) == 1
            else (f'"{code}:*"', f"  # {len(names)} rules")
            for code, names in rules.items()
        ]
        code_wide = code_wide or any(comment for _, comment in entries)
        if len(entries) == 1 and not entries[0][1]:
            lines.append(f"{target} = [{entries[0][0]}]")
        else:
            lines.append(f"{target} = [")
            lines += [f"  {entry},{comment}" for entry, comment in entries]
            lines.append("]")
    if code_wide:
        lines.append(
            "# code:* also accepts future findings of that code; list the rules "
            "one by one to decide each"
        )
    return "\n".join(lines)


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


def _policy_output(config: AppConfig) -> Path:
    assert config.policy_output_path is not None  # always set by the loader
    return config.policy_output_path


def _policy_drift(config: AppConfig, compiled: CompiledPolicy) -> bool:
    """Whether the compiled policy on disk differs from the fresh compile."""
    return _read_json_object(_policy_output(config)) != json.loads(compiled.serialize())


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
