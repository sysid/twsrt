"""Render the control register and the capability matrix into doc/REFERENCE.md.

The tables between `<!-- generated: NAME -->` and `<!-- end generated -->`
are rendered from twsrt.lib.controls; text outside the markers is
hand-written. tests/scripts/test_reference.py fails when a section is stale.
Run inside the project env (`make reference`), not as a uv --script: it
imports twsrt to read the data it renders.
Usage: uv run python scripts/reference.py [--write]

Without --write it only checks, and exits 1 naming each stale section.
"""

import argparse
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from twsrt.lib.controls import CASES, CONTROLS, SETUPS, Value

REFERENCE = Path(__file__).parents[1] / "doc" / "REFERENCE.md"
OBJECTIVES = "../SECURITY_CONCEPT.md#2-threat-model"
COLUMNS = (
    ("srt", "srt"),
    ("claude", "Claude Code"),
    ("codex", "Codex"),
    ("copilot", "Copilot CLI"),
    ("copilot-jetbrains", "Copilot JetBrains"),
)
BOLD = {"lossy-unsafe", "gap"}


def render_controls() -> str:
    lines = [
        "| Control | Priority | Objectives | Kind | Best-practice default |",
        "|---|---|---|---|---|",
    ]
    for c in CONTROLS:
        objectives = ", ".join(f"[{o}]({OBJECTIVES})" for o in c.objectives) or "—"
        lines.append(
            f"| `{c.id}` | {c.priority} | {objectives} | {c.kind} | {c.default} |"
        )
    return "\n".join(lines) + "\n"


def _value(value: Value) -> str:
    text = f"**{value.cls}**" if value.cls in BOLD else value.cls
    if value.native:
        text += f" → {value.native}"
    if value.codes:
        text += " (" + ", ".join(f"`{code}`" for code in value.codes) + ")"
    if value.note:
        text += f": {value.note}"
    if value.setup != "default":
        text = f"{SETUPS[value.setup].label}: {text}"
    return text


def render_translation_table() -> str:
    header = " | ".join(["Control", "Shape", *(title for _, title in COLUMNS)])
    lines = [f"| {header} |", "|" + "---|" * (2 + len(COLUMNS))]
    for case in CASES:
        by_target = {cell.target: cell for cell in case.cells}
        cells = ["; ".join(_value(v) for v in by_target[t].values) for t, _ in COLUMNS]
        lines.append(f"| `{case.control}` | {case.shape} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


RENDER: dict[str, Callable[[], str]] = {
    "controls": render_controls,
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
