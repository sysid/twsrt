"""Tests for scripts/reference.py: doc/REFERENCE.md shows the register and the matrix."""

import importlib.util
import re
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[2] / "scripts" / "reference.py"
REFERENCE = Path(__file__).parents[2] / "doc" / "REFERENCE.md"
_spec = importlib.util.spec_from_file_location("reference", SCRIPT)
assert _spec is not None and _spec.loader is not None
reference = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(reference)


@pytest.mark.parametrize("section", ["controls", "findings", "translation-table"])
def test_the_generated_section_is_current(section: str) -> None:
    """Stale? Run `make reference` and review the diff."""
    text = REFERENCE.read_text()
    assert reference.section(text, section) == reference.RENDER[section]()


def test_a_stale_section_is_replaced_and_the_text_around_it_kept() -> None:
    text = (
        "intro\n<!-- generated: controls -->\nold table\n<!-- end generated -->\n"
        "outro\n"
    )
    updated = reference.replace(text, "controls", "| new |\n")
    assert updated == (
        "intro\n<!-- generated: controls -->\n| new |\n<!-- end generated -->\noutro\n"
    )


def test_a_document_without_the_markers_is_refused() -> None:
    with pytest.raises(ValueError, match="no generated section 'controls'"):
        reference.replace("no markers here\n", "controls", "| new |\n")


def test_the_register_renders_one_row_per_control_with_its_objectives() -> None:
    rendered = reference.RENDER["controls"]()
    assert (
        "| `posture.persistence-paths` | P0 | O3, O4 | invariant | write-denied |"
    ) in rendered


def test_a_cell_names_its_class_codes_and_each_setup_value() -> None:
    rendered = reference.RENDER["translation-table"]()
    row = next(
        line for line in rendered.splitlines() if line.startswith("| `commands.deny`")
    )
    codex = row.split(" | ")[4]
    assert codex == (
        "exact → `forbidden`; without `codex_rules`: **lossy-unsafe** "
        "(`command-rules-missing`)"
    )


def test_the_translation_table_has_one_table_per_control_group() -> None:
    rendered = reference.RENDER["translation-table"]()
    headings = [line for line in rendered.splitlines() if line.startswith("### ")]
    assert headings == [
        "### Posture",
        "### Filesystem",
        "### Network",
        "### Commands",
        "### Credentials",
    ]
    assert rendered.count("| Control | Shape |") == 5


def test_what_srt_enforces_in_flags_only_mode_is_not_repeated_per_cell() -> None:
    """The text above the table states the rule once."""
    assert "srt enforces it" not in reference.RENDER["translation-table"]()


def test_a_long_note_used_twice_becomes_a_numbered_note_below_its_table() -> None:
    rendered = reference.RENDER["translation-table"]()
    filesystem = rendered.split("### Filesystem", 1)[1].split("### Network", 1)[0]
    note = "the sandbox on Linux skips a write glob; twsrt reports nothing"
    assert filesystem.count(note) == 1
    assert re.search(rf"^\d+\. {re.escape(note)}$", filesystem, re.MULTILINE)


def test_a_finding_row_names_its_classes_and_the_targets_that_report_it() -> None:
    rendered = reference.RENDER["findings"]()
    assert (
        "| `write-deny-glob-widened` | `lossy-safe` | Codex | "
        "a write-deny glob also denies reading |"
    ) in rendered


def test_every_finding_row_names_a_class() -> None:
    rows = reference.RENDER["findings"]().splitlines()[2:]
    assert [row for row in rows if row.split(" | ")[1] in ("", "—")] == []
