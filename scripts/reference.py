"""Render the control register, the capability matrix and the findings into doc/REFERENCE.md.

The tables between `<!-- generated: NAME -->` and `<!-- end generated -->`
are rendered from twsrt.lib.controls and twsrt.lib.fidelity; text outside the markers is
hand-written. tests/scripts/test_reference.py fails when a section is stale.
Run inside the project env (`make reference`), not as a uv --script: it
imports twsrt to read the data it renders.
Usage: uv run python scripts/reference.py [--write]

Without --write it only checks, and exits 1 naming each stale section.
"""

import argparse
import re
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path

from twsrt.lib.controls import CASES, CONTROLS, FLAGS_ONLY, SETUPS, Case, Value
from twsrt.lib.fidelity import CODES

REFERENCE = Path(__file__).parents[1] / "doc" / "REFERENCE.md"
COLUMNS = (
    ("srt", "srt"),
    ("claude", "Claude Code"),
    ("codex", "Codex"),
    ("copilot", "Copilot CLI"),
    ("copilot-jetbrains", "Copilot JetBrains"),
)
GROUPS = ("posture", "filesystem", "network", "commands", "credentials")
BOLD = {"lossy-unsafe", "gap"}
LONG_NOTE = 50
# No control owns extensions (controls.UNCONTROLLED_CODES), so no case names this.
EXTENSION_FINDING = {"extension-skipped": ("lossy-safe", "srt")}


def render_controls() -> str:
    lines = [
        "| Control | Priority | Objectives | Kind | Best-practice default |",
        "|---|---|---|---|---|",
    ]
    for c in CONTROLS:
        objectives = ", ".join(c.objectives) or "—"
        lines.append(
            f"| `{c.id}` | {c.priority} | {objectives} | {c.kind} | {c.default} |"
        )
    return "\n".join(lines) + "\n"


def _value(value: Value, notes: list[str]) -> str:
    text = f"**{value.cls}**" if value.cls in BOLD else value.cls
    if value.native:
        text += f" → {value.native}"
    if value.codes:
        text += " (" + ", ".join(f"`{code}`" for code in value.codes) + ")"
    if value.note in notes:
        text += f" (note {notes.index(value.note) + 1})"
    elif value.note:
        text += f": {value.note}"
    if value.setup != "default":
        text = f"{SETUPS[value.setup].label}: {text}"
    return text


def _values(case: Case, target: str) -> list[Value]:
    """The cell's values without the flags-only default, which the text states once."""
    return [
        value
        for cell in case.cells
        if cell.target == target
        for value in cell.values
        if value != FLAGS_ONLY
    ]


def _group_table(group: str) -> str:
    cases = [case for case in CASES if case.control.split(".")[0] == group]
    count = Counter(
        value.note for case in cases for t, _ in COLUMNS for value in _values(case, t)
    )
    notes = [note for note, n in count.items() if n > 1 and len(note) >= LONG_NOTE]
    header = " | ".join(["Control", "Shape", *(title for _, title in COLUMNS)])
    lines = [
        f"### {group.capitalize()}",
        "",
        f"| {header} |",
        "|" + "---|" * (2 + len(COLUMNS)),
    ]
    for case in cases:
        cells = [
            "; ".join(_value(v, notes) for v in _values(case, t)) for t, _ in COLUMNS
        ]
        lines.append(f"| `{case.control}` | {case.shape} | " + " | ".join(cells) + " |")
    if notes:
        lines += ["", "Notes:", "", *(f"{i}. {n}" for i, n in enumerate(notes, 1))]
    return "\n".join(lines) + "\n"


def render_translation_table() -> str:
    return "\n" + "\n".join(_group_table(group) for group in GROUPS) + "\n"


def render_findings() -> str:
    lines = ["| Code | Class | Targets | Meaning |", "|---|---|---|---|"]
    for code, meaning in CODES.items():
        reported = [
            (value.cls, cell.target)
            for case in CASES
            for cell in case.cells
            for value in cell.values
            if code in value.codes
        ] or [EXTENSION_FINDING[code]]
        classes = ", ".join(f"`{cls}`" for cls in sorted({cls for cls, _ in reported}))
        reporting = {target for _, target in reported}
        targets = ", ".join(title for name, title in COLUMNS if name in reporting)
        lines.append(f"| `{code}` | {classes} | {targets} | {meaning} |")
    return "\n".join(lines) + "\n"


RENDER: dict[str, Callable[[], str]] = {
    "controls": render_controls,
    "findings": render_findings,
    "translation-table": render_translation_table,
}


def _pattern(name: str) -> re.Pattern[str]:
    return re.compile(
        rf"(<!-- generated: {re.escape(name)} -->\n)(.*?)(<!-- end generated -->)",
        re.DOTALL,
    )


def section(text: str, name: str) -> str:
    match = _pattern(name).search(text)
    if match is None:
        raise ValueError(f"no generated section {name!r}")
    return match.group(2)


def replace(text: str, name: str, body: str) -> str:
    section(text, name)  # raises when the markers are missing
    return _pattern(name).sub(lambda m: m.group(1) + body + m.group(3), text, count=1)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render controls into REFERENCE.md")
    parser.add_argument("--write", action="store_true", help="rewrite stale sections")
    args = parser.parse_args(argv)
    text = REFERENCE.read_text()
    stale = [name for name, render in RENDER.items() if section(text, name) != render()]
    if args.write:
        for name in stale:
            text = replace(text, name, RENDER[name]())
        REFERENCE.write_text(text)
        print(f"rewrote: {', '.join(stale) or 'nothing (all current)'}")
        return 0
    for name in stale:
        print(f"stale: {name} (run `make reference`)", file=sys.stderr)
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
