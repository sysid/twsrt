"""Tests for scripts/reference.py: doc/REFERENCE.md shows the register and the matrix."""

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[2] / "scripts" / "reference.py"
REFERENCE = Path(__file__).parents[2] / "doc" / "REFERENCE.md"
_spec = importlib.util.spec_from_file_location("reference", SCRIPT)
assert _spec is not None and _spec.loader is not None
reference = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(reference)


@pytest.mark.parametrize("section", ["controls", "translation-table"])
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


def test_the_register_renders_one_row_per_control_with_linked_objectives() -> None:
    rendered = reference.RENDER["controls"]()
    assert (
        "| `posture.persistence-paths` | P0 | "
        "[O3](../SECURITY_CONCEPT.md#2-threat-model), "
        "[O4](../SECURITY_CONCEPT.md#2-threat-model) | invariant | write-denied |"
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
