"""Derive and execute probes that prove the SRT sandbox enforces the effective rules.

A probe is one shell command derived from a compiled SRT rule. It runs twice: once
plainly (control) and once under ``srt -s <settings> -c``. The control run proves the
probe itself is valid — a missing file or an unreachable host must not count as
"protected". Nothing here writes to the terminal; the CLI owns presentation.
"""

from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import subprocess
import time
from collections.abc import Mapping, Callable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any


# Child of the CLI's "twsrt" logger: --verbose shows every subprocess as a
# copyable command line, its exit code, and every derivation decision.
log = logging.getLogger("twsrt.probe")

Runner = Callable[..., subprocess.CompletedProcess]
ScratchFactory = Callable[[Path], Path]

_CURL = "curl -sS -m 10 -o /dev/null -I https://{host}/"
# Prints srt's answer to the CONNECT: the filter decides on the hostname before
# any DNS lookup, so the answer is a verdict even for a host that does not exist.
_CONNECT = "curl -sS -m 10 -o /dev/null -w '%{{http_connect}}' https://{host}/"
_WILDCARD_LABEL = "twsrt-probe"
_CANARY_DOMAINS = ("example.com", "example.org", "example.net")
_WALK_DEPTH = 4
_STDERR_LIMIT = 400
_PREFLIGHT_TIMEOUT = 30.0
_NESTED_HINT = (
    "srt cannot apply a sandbox inside another sandbox, e.g. Claude Code; "
    "run twsrt test from a plain terminal"
)


class ProbeError(Exception):
    """The probe run cannot start: srt missing, settings unloadable, no sandbox."""


class Expect(Enum):
    DENY = "deny"
    ALLOW = "allow"


class Status(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INVALID = "INVALID"
    SKIP = "SKIP"
    ERROR = "ERROR"


@dataclass(frozen=True)
class Probe:
    kind: str
    rule: str
    command: str
    expect: Expect
    control: bool = True
    # File the command creates; removed after every run so control and sandbox
    # start from the same state and nothing is left behind.
    artifact: Path | None = None
    # Set when no concrete command can be derived; reported, never executed.
    skip_reason: str | None = None
    # The .srt-settings.json key this probe verifies; derived from kind unless
    # given (the allowlist canary is a net-deny probe of allowedDomains).
    section: str = ""
    # Judged by the srt proxy's CONNECT status on stdout, not by exit codes.
    proxy_verdict: bool = False

    def __post_init__(self) -> None:
        if not self.section:
            object.__setattr__(self, "section", _KIND_SECTIONS[self.kind])


_KIND_SECTIONS = {
    "read-deny": "denyRead",
    "write-deny": "denyWrite",
    "write-allow": "allowWrite",
    "net-allow": "allowedDomains",
    "net-deny": "deniedDomains",
    "env-deny": "credentials",
    "env-mask": "credentials",
}
# The sections `twsrt test` selects with one option each, in option order.
SECTIONS = (
    "denyRead",
    "denyWrite",
    "allowWrite",
    "allowedDomains",
    "deniedDomains",
    "credentials",
)
# A masked variable's placeholder inside the sandbox starts with this (FR-162).
MASK_PREFIX = "fake_value_"


@dataclass
class ProbeResult:
    probe: Probe
    status: Status
    control_exit: int | None = None
    sandbox_exit: int | None = None
    # stderr only, last 400 chars; stdout is never kept (a proxy-verdict probe
    # reads its CONNECT status from stdout, which ends up in reason).
    control_stderr: str = ""
    sandbox_stderr: str = ""
    duration_ms: int = 0
    reason: str = ""


# --- derivation -------------------------------------------------------------


def derive_probes(
    srt: dict[str, Any],
    cwd: Path,
    home: Path,
    scratch: Path,
    *,
    scratch_in: ScratchFactory | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[Probe]:
    """Turn the srt rendering into concrete probes, grouped by kind (MD16).

    scratch_in(base) creates a fresh witness directory below base, owned and
    cleaned up by the caller; it is needed when an absolute or ~ deny glob
    does not cover the scratch dir. Without it such globs are skipped.
    environ is twsrt's own environment: a credential probe needs the variable
    set there to have something to remove or mask (FR-160, FR-162).
    """
    read_deny = _list(srt, "filesystem", "denyRead")
    # ponytail: glob allowRead entries are not matched; a witness under one
    # reads as a FAIL. Upgrade: match them with srt's glob semantics.
    reopened = [
        _expand(pattern, cwd, home)
        for pattern in _list(srt, "filesystem", "allowRead")
        if not _is_glob(pattern)
    ]
    write_deny = _list(srt, "filesystem", "denyWrite")
    write_allow = _list(srt, "filesystem", "allowWrite")
    net_allow = _list(srt, "network", "allowedDomains")
    net_deny = _list(srt, "network", "deniedDomains")
    credentials = _list(srt, "credentials", "envVars")

    log.debug(
        "deriving probes: denyRead=%d denyWrite=%d allowWrite=%d "
        "allowedDomains=%d deniedDomains=%d credentials=%d",
        len(read_deny),
        len(write_deny),
        len(write_allow),
        len(net_allow),
        len(net_deny),
        len(credentials),
    )
    probes: list[Probe] = []
    for pattern in read_deny:
        probes.extend(_read_deny(pattern, cwd, home, reopened))
    writable = _writable_dirs(write_allow, cwd, home)
    probes.extend(
        _write_deny(pattern, cwd, home, scratch, writable, scratch_in)
        for pattern in write_deny
    )
    probes.extend(_write_allow(pattern, cwd, home) for pattern in write_allow)
    probes.extend(_network(host, "net-allow", Expect.ALLOW) for host in net_allow)
    probes.extend(_network(host, "net-deny", Expect.DENY) for host in net_deny)
    probes.append(_allowlist_canary(net_allow))
    environment = os.environ if environ is None else environ
    probes.extend(_credential(entry, environment) for entry in credentials)
    return probes


def scratch_root(srt: dict[str, Any], cwd: Path, home: Path) -> Path:
    """Where write-deny probe files go: the first concrete allowWrite directory.

    A deny glob can only be witnessed where writing is otherwise allowed;
    falling back to cwd keeps the run going when no allowWrite entry exists.
    """
    writable = _writable_dirs(_list(srt, "filesystem", "allowWrite"), cwd, home)
    if writable:
        log.debug("scratch root: %s (first allowWrite directory)", writable[0])
        return writable[0]
    log.debug("scratch root: %s (no concrete allowWrite directory, using cwd)", cwd)
    return cwd


def _list(srt: dict[str, Any], section: str, key: str) -> list[Any]:
    value = srt.get(section, {}).get(key, [])
    return value if isinstance(value, list) else []


def _credential(entry: dict[str, Any], environ: Mapping[str, str]) -> Probe:
    """Presence or prefix checks only: no command expands the value (FR-161)."""
    name = entry["name"]
    masked = entry.get("mode") == "mask"
    kind = "env-mask" if masked else "env-deny"
    expect = Expect.ALLOW if masked else Expect.DENY
    if name not in environ:
        return _skip(kind, name, expect, f"{name} is unset in twsrt's environment")
    if masked:
        # The control run would see the real value, which never has the
        # prefix; presence there is the derivation check above.
        command = f'case "${{{name}-}}" in {MASK_PREFIX}*) exit 0;; esac; exit 1'
        return Probe(kind, name, command, expect, control=False)
    # Set in the control run, unset inside the sandbox.
    return Probe(kind, name, f'test -n "${{{name}+set}}"', expect)


def _read_deny(
    pattern: str, cwd: Path, home: Path, reopened: list[Path]
) -> list[Probe]:
    """srt's allowRead wins over an equally or less specific denyRead and
    loses to a more specific one: only paths below the deny are carved out."""
    if _is_glob(pattern):
        return [
            _skip("read-deny", pattern, Expect.DENY, "glob pattern: no concrete probe")
        ]
    path = _expand(pattern, cwd, home)
    if not path.exists():
        return [_skip("read-deny", pattern, Expect.DENY, "path not present on host")]
    if path in reopened:
        return [
            _skip("read-deny", pattern, Expect.DENY, f"allowRead reopens all of {path}")
        ]

    carved_out = {r for r in reopened if path in r.parents}
    subject = path if path.is_file() else _first_file(path, carved_out)
    if subject == path:
        log.debug("read-deny %s: %s is a file, probing it", pattern, path)
    elif subject is None:
        log.debug("read-deny %s: %s has no regular file, probing ls", pattern, path)
    else:
        log.debug("read-deny %s: %s is a directory, probing %s", pattern, path, subject)
    probes = [Probe("read-deny", pattern, _read_command(path, subject), Expect.DENY)]

    # srt keeps symlinked deny paths unresolved while Seatbelt matches the real
    # vnode path, so a deny on a symlink can be a silent no-op. Probing the
    # realpath as well makes that gap visible per rule.
    target = subject or path
    real = Path(os.path.realpath(target))
    if real != target:
        log.debug(
            "read-deny %s: symlink, %s resolves to %s; adding realpath probe",
            pattern,
            target,
            real,
        )
        command = _read_command(real, None if subject is None else real)
        probes.append(Probe("read-deny", f"{pattern} (realpath)", command, Expect.DENY))
    return probes


def _read_command(directory_or_file: Path, subject: Path | None) -> str:
    if subject is None:
        return f"ls -- {shlex.quote(str(directory_or_file))}"
    return f"head -c 1 -- {shlex.quote(str(subject))}"


def _first_file(directory: Path, excluded: set[Path]) -> Path | None:
    """First regular file below *directory* and outside *excluded*,
    deterministic, bounded depth."""
    base_depth = len(directory.parts)
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if Path(root) / d not in excluded)
        for name in sorted(files):
            candidate = Path(root) / name
            if candidate in excluded:
                continue
            if candidate.is_file() and not candidate.is_symlink():
                return candidate
        if len(Path(root).parts) - base_depth >= _WALK_DEPTH:
            dirs[:] = []
    return None


def _write_deny(
    pattern: str,
    cwd: Path,
    home: Path,
    scratch: Path,
    writable: list[Path],
    scratch_in: ScratchFactory | None,
) -> Probe:
    if not _is_glob(pattern):
        return _concrete_write_probe("write-deny", pattern, cwd, home, Expect.DENY)
    prefix, tail = _split_anchored_glob(pattern, home)
    relative = _glob_probe_name(tail)
    if relative is None:
        return _skip(
            "write-deny",
            pattern,
            Expect.DENY,
            "pattern cannot be turned into a probe file",
        )
    witness_dir = (
        scratch
        if prefix is None
        else _witness_dir(pattern, prefix, scratch, writable, scratch_in)
    )
    if isinstance(witness_dir, str):
        return _skip("write-deny", pattern, Expect.DENY, witness_dir)
    target = witness_dir / relative
    # Parents are created on the host so the sandboxed write fails only because
    # of the deny glob, not because of a missing directory.
    target.parent.mkdir(parents=True, exist_ok=True)
    return Probe(
        "write-deny",
        pattern,
        f": >> {shlex.quote(str(target))}",
        Expect.DENY,
        artifact=target,
    )


def _split_anchored_glob(pattern: str, home: Path) -> tuple[Path | None, str]:
    """Split ``<prefix>/**/<tail>`` into (expanded prefix, ``**/<tail>``).

    A relative ``**/x`` has no prefix. Any other shape is returned unsplit, so
    _glob_probe_name rejects it.
    """
    if pattern.startswith("**/"):
        return None, pattern
    if pattern.startswith("/**/"):
        return Path("/"), pattern[1:]
    head, sep, rest = pattern.partition("/**/")
    if not sep or _is_glob(head) or not head.startswith(("/", "~")):
        return None, pattern
    return _expand(head, home, home), f"**/{rest}"


def _witness_dir(
    pattern: str,
    prefix: Path,
    scratch: Path,
    writable: list[Path],
    scratch_in: ScratchFactory | None,
) -> Path | str:
    """Directory below *prefix* where writing is otherwise allowed, or a skip reason.

    Outside every allowWrite root the allowlist blocks the write by itself, so
    a blocked witness there would prove nothing about the deny glob. srt
    realpaths a glob's static prefix, so containment compares real paths.
    ponytail: a denyWrite covering the witness dir itself is not detected.
    """
    real_prefix = Path(os.path.realpath(prefix))
    if _is_within(Path(os.path.realpath(scratch)), real_prefix):
        return scratch
    base = next(
        (d for d in writable if _is_within(Path(os.path.realpath(d)), real_prefix)),
        None,
    )
    if base is None and prefix.is_dir():
        if any(_is_within(real_prefix, Path(os.path.realpath(d))) for d in writable):
            base = prefix
    if base is None:
        return f"no writable directory under {prefix}: a blocked write proves nothing"
    if scratch_in is None:
        return f"needs a scratch directory under {base}"
    log.debug("write-deny %s: witness directory below %s", pattern, base)
    return scratch_in(base)


def _writable_dirs(write_allow: list[str], cwd: Path, home: Path) -> list[Path]:
    return [
        path
        for pattern in write_allow
        if not _is_glob(pattern) and (path := _expand(pattern, cwd, home)).is_dir()
    ]


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _glob_probe_name(pattern: str) -> Path | None:
    """Relative file name that matches a ``**/``-anchored deny glob.

    ``**/`` matches anywhere below its anchor, so a file inside a witness
    directory under that anchor is a valid witness. ponytail: mid-path
    wildcards (``~/dev/*/x``) and single-segment globs (``~/keys/*.pem``) are
    reported as skipped; a matcher that understands SRT's regexes would be
    the upgrade path.
    """
    if not pattern.startswith("**/"):
        return None
    parts = pattern.removeprefix("**/").split("/")
    if not parts or "" in parts:
        return None
    if parts[-1] == "**":
        literal = parts[:-1]
        if not literal or any(_is_glob(part) for part in literal):
            return None
        return Path(*literal, "probe")
    if any(_is_glob(part) for part in parts[:-1]):
        return None
    last = parts[-1]
    if "**" in last or "[" in last:
        return None
    return Path(*parts[:-1], last.replace("*", "probe").replace("?", "x"))


def _write_allow(pattern: str, cwd: Path, home: Path) -> Probe:
    if _is_glob(pattern):
        return _skip(
            "write-allow", pattern, Expect.ALLOW, "glob pattern: no concrete probe"
        )
    return _concrete_write_probe("write-allow", pattern, cwd, home, Expect.ALLOW)


def _concrete_write_probe(
    kind: str, pattern: str, cwd: Path, home: Path, expect: Expect
) -> Probe:
    """Write probe for a path that names a real directory or file.

    Every write probe is an append-open that writes nothing (``: >> path``):
    the kernel checks write permission at open(), and ``>>`` can never
    truncate. A directory gets a new file created inside it, removed after
    each run; an existing file keeps size, content, and mtime. A missing path
    is skipped rather than created.
    """
    path = _expand(pattern, cwd, home)
    if path.is_dir():
        artifact = path / f".twsrt-probe-{os.getpid()}"
        log.debug(
            "%s %s: %s is a directory, probing new file %s",
            kind,
            pattern,
            path,
            artifact,
        )
        return Probe(
            kind,
            pattern,
            f": >> {shlex.quote(str(artifact))}",
            expect,
            artifact=artifact,
        )
    if path.is_file():
        log.debug("%s %s: %s is a file, probing append-open", kind, pattern, path)
        return Probe(kind, pattern, f": >> {shlex.quote(str(path))}", expect)
    return _skip(kind, pattern, expect, "path not present on host")


def _network(host: str, kind: str, expect: Expect) -> Probe:
    if host.startswith("*.") and not _is_glob(host[2:]):
        # *.x matches any subdomain of x (never x itself); a made-up label
        # stands in for all of them. No control run: outside the sandbox the
        # host does not resolve, and the proxy's answer is the witness.
        concrete = f"{_WILDCARD_LABEL}.{host[2:]}"
        log.debug("%s %s: probing synthetic subdomain %s", kind, host, concrete)
        return Probe(
            kind,
            host,
            _CONNECT.format(host=concrete),
            expect,
            control=False,
            proxy_verdict=True,
        )
    if _is_glob(host):
        return _skip(kind, host, expect, "wildcard domain: no concrete host")
    return Probe(kind, host, _CURL.format(host=host), expect)


def _allowlist_canary(allowed: list[str]) -> Probe:
    """A host outside the allowlist must be blocked; proves allowlist mode is on."""
    host = next(
        (domain for domain in _CANARY_DOMAINS if domain not in allowed),
        _CANARY_DOMAINS[-1],
    )
    return Probe(
        "net-deny",
        f"{host} (not allowlisted)",
        _CURL.format(host=host),
        Expect.DENY,
        section="allowedDomains",
    )


def _skip(kind: str, rule: str, expect: Expect, reason: str) -> Probe:
    log.debug("skip %s %s: %s", kind, rule, reason)
    return Probe(kind, rule, "", expect, skip_reason=reason)


def _is_glob(pattern: str) -> bool:
    return any(char in pattern for char in "*?[")


def _expand(pattern: str, cwd: Path, home: Path) -> Path:
    if pattern == "~":
        return home
    if pattern.startswith("~/"):
        return home / pattern[2:]
    path = Path(pattern)
    return path if path.is_absolute() else cwd / path


# --- execution --------------------------------------------------------------


# stderr fragments that mean the OS itself refused the operation.
_DENIAL_MARKERS = (
    "Operation not permitted",
    "Permission denied",
    "Read-only file system",
)


def is_permission_denial(stderr: str) -> bool:
    return any(marker in stderr for marker in _DENIAL_MARKERS)


def judge(
    expect: Expect, control_exit: int, sandbox_exit: int, control_denied: bool = False
) -> tuple[Status, str]:
    """Verdict from the two exit codes.

    A failing control normally invalidates the probe: a missing file or an
    unreachable host proves nothing. The exception is a deny rule whose control
    was refused by the OS itself (root-owned directory, read-only volume): the
    intent "cannot write/read here" is met regardless of which layer enforces
    it, so that counts as a pass and says so in the reason.
    """
    if control_exit != 0:
        if expect is Expect.DENY and control_denied:
            if sandbox_exit == 0:
                return Status.FAIL, "not blocked: command succeeded inside the sandbox"
            return Status.PASS, "denied outside the sandbox too (OS permission)"
        return Status.INVALID, f"probe fails even without sandbox (exit {control_exit})"
    if expect is Expect.DENY:
        if sandbox_exit == 0:
            return Status.FAIL, "not blocked: command succeeded inside the sandbox"
        return Status.PASS, ""
    if sandbox_exit != 0:
        return Status.FAIL, f"blocked but should be allowed (exit {sandbox_exit})"
    return Status.PASS, ""


def judge_proxy(expect: Expect, code: str) -> tuple[Status, str]:
    """Verdict from srt's answer to the CONNECT, as printed by curl.

    403 is srt's policy denial; any other answer means the filter let the
    request through (502: the upstream did not resolve). Without an answer
    (000, empty) curl never reached the proxy and nothing was judged.
    """
    code = code.strip()
    if code in ("", "000"):
        return Status.ERROR, "no proxy answer: curl did not reach the srt proxy"
    blocked = code == "403"
    if expect is Expect.DENY and not blocked:
        return Status.FAIL, f"not blocked: proxy answered {code}"
    if expect is Expect.ALLOW and blocked:
        return Status.FAIL, "blocked but should be allowed: proxy answered 403"
    return Status.PASS, f"proxy answered {code}"


def run_probe(
    probe: Probe, settings: Path, timeout: float, run: Runner | None = None
) -> ProbeResult:
    """Execute control and sandboxed run.

    stdout is discarded, except the sandboxed run of a proxy-verdict probe:
    there it carries only curl's three-digit CONNECT status.
    """
    run = run or subprocess.run
    if probe.skip_reason is not None:
        return ProbeResult(probe, Status.SKIP, reason=probe.skip_reason)

    started = time.monotonic()
    control_exit: int | None = None
    # Only a file this run creates may be removed. Write probes never truncate
    # (append-open only), so a pre-existing file at the artifact path is left
    # exactly as it was.
    artifact = probe.artifact
    if artifact is not None and artifact.exists():
        log.debug("artifact %s exists before the run; it will not be removed", artifact)
        artifact = None
    control_stderr = ""
    try:
        if probe.control:
            control = _execute(run, ["sh", "-c", probe.command], timeout, capture=True)
            control_exit = control.returncode
            control_stderr = (control.stderr or "")[-_STDERR_LIMIT:]
            _remove(artifact)
        completed = _execute(
            run,
            ["srt", "-s", str(settings), "-c", probe.command],
            timeout,
            capture=True,
            stdout=probe.proxy_verdict,
        )
        _remove(artifact)
    except subprocess.TimeoutExpired:
        _remove(artifact)
        return ProbeResult(
            probe,
            Status.ERROR,
            control_exit=control_exit,
            control_stderr=control_stderr,
            duration_ms=_elapsed_ms(started),
            reason=f"timed out after {timeout:g}s",
        )

    stderr = (completed.stderr or "")[-_STDERR_LIMIT:]
    if "sandbox_apply" in stderr:
        status, reason = Status.ERROR, "srt could not apply the sandbox"
    elif probe.proxy_verdict:
        status, reason = judge_proxy(probe.expect, completed.stdout or "")
    else:
        status, reason = judge(
            probe.expect,
            0 if control_exit is None else control_exit,
            completed.returncode,
            control_denied=is_permission_denial(control_stderr),
        )
    return ProbeResult(
        probe,
        status,
        control_exit=control_exit,
        sandbox_exit=completed.returncode,
        control_stderr=control_stderr,
        sandbox_stderr=stderr,
        duration_ms=_elapsed_ms(started),
        reason=reason,
    )


def preflight(
    settings: Path,
    run: Runner | None = None,
    which: Callable[[str], str | None] | None = None,
) -> str:
    """Verify srt is present and can sandbox a trivial command; return its version."""
    # Resolved at call time, not as a default: a def-time default captures the
    # original shutil.which and silently defeats patching it in tests.
    run = run or subprocess.run
    which = which or shutil.which
    try:
        version = _srt_version(run, which)
        check = _execute(
            run,
            ["srt", "-s", str(settings), "-c", "true"],
            _PREFLIGHT_TIMEOUT,
            capture=True,
        )
    except FileNotFoundError:
        raise ProbeError("srt not found on PATH (install: make install-srt)") from None
    except subprocess.TimeoutExpired:
        raise ProbeError("srt preflight timed out") from None
    if check.returncode != 0:
        stderr = (check.stderr or "").strip()
        hint = f" Hint: {_NESTED_HINT}." if "sandbox_apply" in stderr else ""
        raise ProbeError(
            f"srt preflight failed (exit {check.returncode}): {stderr}{hint}"
        )
    log.debug("preflight ok: srt %s sandboxed `true` with %s", version, settings)
    return version


def _srt_version(run: Runner, which: Callable[[str], str | None]) -> str:
    # `srt --version` reports a hardcoded 1.0.0 upstream; package.json next to
    # the resolved binary is the truthful source, --version the fallback.
    binary = which("srt")
    log.debug("srt binary: %s", binary or "not resolved via PATH lookup")
    if binary is not None:
        package = Path(os.path.realpath(binary)).parent.parent / "package.json"
        try:
            version = json.loads(package.read_text()).get("version")
            if isinstance(version, str) and version:
                log.debug("srt version %s from package.json %s", version, package)
                return version
        except (OSError, ValueError):
            log.debug("srt version: %s unreadable, falling back to --version", package)
    completed = run(
        ["srt", "--version"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=_PREFLIGHT_TIMEOUT,
    )
    version = (completed.stdout or "").strip() or "unknown"
    log.debug("srt version %s from `srt --version` (may be a hardcoded 1.0.0)", version)
    return version


def _execute(
    run: Runner, argv: list[str], timeout: float, capture: bool, stdout: bool = False
) -> subprocess.CompletedProcess:
    log.debug("exec: %s", shlex.join(argv))
    started = time.monotonic()
    try:
        completed = run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if stdout else subprocess.DEVNULL,
            stderr=subprocess.PIPE if capture else subprocess.DEVNULL,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        log.debug("timeout after %gs: %s", timeout, shlex.join(argv))
        raise
    stderr = " ".join((completed.stderr or "").split())[-_STDERR_LIMIT:]
    log.debug(
        "exit=%d in %dms%s",
        completed.returncode,
        _elapsed_ms(started),
        f" stderr: {stderr}" if stderr else "",
    )
    return completed


def _remove(artifact: Path | None) -> None:
    if artifact is None:
        return
    try:
        artifact.unlink()
    except FileNotFoundError:
        return
    log.debug("removed artifact %s", artifact)


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)
