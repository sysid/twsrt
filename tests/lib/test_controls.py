"""The control register and the capability matrix: their shape, not the generators.

The register lists the controls twsrt compiles, with priority, objective, kind
and best-practice default. Whether the generators agree with the matrix is
tests/lib/test_matrix.py.
"""

import re
from pathlib import Path

from twsrt.lib.capabilities import TARGETS
from twsrt.lib.controls import (
    CASES,
    CLASSES,
    CONTROLS,
    SETUPS,
    UNCONTROLLED_CODES,
    Case,
    Cell,
    Value,
)
from twsrt.lib.fidelity import CODES
from twsrt.lib.schema import validate_fragment

SECURITY_CONCEPT = Path(__file__).parents[2] / "SECURITY_CONCEPT.md"


def test_the_register_lists_every_control_with_priority_objective_kind_and_default() -> (
    None
):
    assert [(c.id, c.priority, c.objectives, c.kind, c.default) for c in CONTROLS] == [
        ("posture.enabled", "P0", ("O6",), "invariant", "on"),
        ("posture.fail-closed", "P0", ("O6",), "invariant", "closed"),
        ("posture.no-escape-hatch", "P0", ("O6",), "invariant", "off"),
        ("posture.persistence-paths", "P0", ("O3", "O4"), "invariant", "write-denied"),
        ("posture.in-process-tools", "P0", ("O1", "O2"), "invariant", "mirrored"),
        ("posture.keychain-off", "P1", ("O7",), "invariant", "off"),
        ("posture.confine-mcp-lsp-hooks", "P1", ("O1", "O2", "O3"), "invariant", "on"),
        ("filesystem.read.default", "P0", ("O1",), "tunable", "explicit"),
        ("filesystem.read.deny", "P0", ("O1",), "tunable", "credential dirs"),
        ("filesystem.read.allow", "P1", (), "tunable", "—"),
        ("filesystem.write.allow", "P0", ("O5",), "tunable", "workspace + tmp"),
        ("filesystem.write.deny", "P1", ("O3", "O5"), "tunable", "—"),
        ("network.mode", "P0", ("O2",), "tunable", "explicit"),
        ("network.allow", "P0", ("O2",), "tunable", "allowlist"),
        ("network.deny", "P1", ("O2",), "tunable", "—"),
        ("network.localBinding", "P2", ("O7",), "tunable", "off"),
        ("network.unixSockets", "P2", ("O7",), "tunable", "none"),
        ("network.allUnixSockets", "P2", ("O7",), "tunable", "off"),
        ("commands.deny", "P1", ("O5",), "tunable", "—"),
        ("commands.ask", "P1", ("O5",), "tunable", "push, publish, install"),
        ("commands.allow", "P2", ("O6",), "tunable", "—"),
        ("credentials.envVars", "P0", ("O1",), "tunable", "deny"),
    ]


def test_every_invariant_is_a_posture_control_and_every_posture_control_an_invariant() -> (
    None
):
    mismatched = [
        c.id for c in CONTROLS if (c.kind == "invariant") != c.id.startswith("posture.")
    ]
    assert mismatched == []


def unknown_schema_key(control_id: str) -> str | None:
    """The validator's 'unknown key' error for *control_id* as a policy path, if any.

    The placeholder value is invalid on purpose: only an unknown key means the
    path does not exist; a type error means it does.
    """
    *parents, leaf = control_id.split(".")
    fragment: dict = {leaf: None}
    for key in reversed(parents):
        fragment = {key: fragment}
    try:
        validate_fragment(fragment, control_id)
    except ValueError as error:
        return str(error) if "unknown key" in str(error) else None
    return None


def test_every_tunable_control_is_a_path_of_the_policy_schema() -> None:
    unknown = [
        message
        for c in CONTROLS
        if c.kind == "tunable" and (message := unknown_schema_key(c.id)) is not None
    ]
    assert unknown == []


def test_a_tunable_control_outside_the_policy_schema_is_reported() -> None:
    assert "unknown key" in (unknown_schema_key("filesystem.read.bogus") or "")


def defined_objectives(security_concept: str) -> set[str]:
    """Objective ids of the objectives table in SECURITY_CONCEPT §2."""
    threat_model = security_concept.split("## 2. Threat model", 1)[1].split("\n## ", 1)[
        0
    ]
    return set(re.findall(r"^\| (O\d+) \|", threat_model, flags=re.MULTILINE))


def test_every_objective_of_the_register_is_defined_in_the_threat_model() -> None:
    defined = defined_objectives(SECURITY_CONCEPT.read_text())
    undefined = sorted({o for c in CONTROLS for o in c.objectives} - defined)
    assert undefined == []


def test_an_objective_missing_from_the_threat_model_is_not_defined() -> None:
    text = "## 2. Threat model\n\n| O1 | secrets |\n\n## 3. Security principles\n| O2 | x |\n"
    assert defined_objectives(text) == {"O1"}


# --- capability matrix structure (the generators are tests/lib/test_matrix.py) ---

NO_CODES = {"exact", "n/a", "gap"}


def matrix_problems(cases, controls=CONTROLS, codes=CODES) -> list[str]:
    """Every structural defect of *cases*, one line each, naming case and target."""
    known = {c.id for c in controls}
    found: list[str] = []
    ids = [case.id for case in cases]
    found += [
        f"{i}: case id used twice" for i in sorted({i for i in ids if ids.count(i) > 1})
    ]
    for case in cases:
        if case.control not in known:
            found.append(f"{case.id}: unknown control {case.control!r}")
        if case.control.startswith(
            ("filesystem.", "network.", "commands.", "credentials.")
        ):
            section, *path = case.control.split(".")
            node = case.fixture.get(section)
            for key in path:
                node = node.get(key) if isinstance(node, dict) else None
            if node is None:
                found.append(f"{case.id}: fixture does not set {case.control}")
        targets = [cell.target for cell in case.cells]
        if sorted(targets) != sorted(TARGETS):
            found.append(f"{case.id}: cells for {targets}, expected one per {TARGETS}")
        for cell in case.cells:
            setups = [value.setup for value in cell.values]
            if len(setups) != len(set(setups)):
                found.append(f"{case.id}/{cell.target}: a setup appears twice")
            for value in cell.values:
                where = f"{case.id}/{cell.target}/{value.setup}"
                if value.setup not in SETUPS:
                    found.append(f"{where}: unknown setup")
                if value.cls not in CLASSES:
                    found.append(f"{where}: unknown class {value.cls!r}")
                if value.cls in NO_CODES and value.codes:
                    found.append(f"{where}: {value.cls} names codes {value.codes}")
                if value.cls not in NO_CODES and not value.codes:
                    found.append(f"{where}: {value.cls} without a finding code")
                found += [
                    f"{where}: unregistered code {c!r}"
                    for c in value.codes
                    if c not in codes
                ]
                if value.cls == "gap" and not value.note:
                    found.append(
                        f"{where}: gap without a note naming the missing handling"
                    )
    covered = {
        code
        for case in cases
        for cell in case.cells
        for v in cell.values
        for code in v.codes
    }
    found += [
        f"{code}: named by no cell"
        for code in codes
        if code not in covered | set(UNCONTROLLED_CODES)
    ]
    found += [
        f"{code}: uncontrolled but unregistered"
        for code in UNCONTROLLED_CODES
        if code not in codes
    ]
    with_case = {case.control for case in cases}
    found += [
        f"{c.id}: {c.priority} control without a case"
        for c in controls
        if c.priority in ("P0", "P1") and c.id not in with_case
    ]
    return found


def test_the_matrix_has_no_structural_defect() -> None:
    assert matrix_problems(CASES) == []


def cell(target: str, *values: Value) -> Cell:
    return Cell(target, values)


def complete_case(**changes) -> Case:
    """A well-formed case; each negative test breaks one thing."""
    fields = {
        "id": "read-deny-literal",
        "control": "filesystem.read.deny",
        "shape": "literal path",
        "fixture": {"filesystem": {"read": {"deny": ["/x"]}}},
        "owns": (),
        "cells": tuple(cell(t, Value("exact")) for t in TARGETS),
    }
    return Case(**(fields | changes))


def problems_of(case: Case) -> list[str]:
    """Defects of one case, ignoring the matrix-wide coverage checks."""
    return [p for p in matrix_problems((case,)) if p.startswith(case.id)]


def test_a_well_formed_case_has_no_defect() -> None:
    assert problems_of(complete_case()) == []


def test_a_missing_target_cell_is_reported() -> None:
    case = complete_case(cells=tuple(cell(t, Value("exact")) for t in TARGETS[:-1]))
    assert any("expected one per" in p for p in problems_of(case))


def test_an_unknown_control_is_reported() -> None:
    case = complete_case(control="filesystem.read.bogus")
    assert any("unknown control" in p for p in problems_of(case))


def test_a_tunable_case_without_its_fixture_rule_is_reported() -> None:
    case = complete_case(fixture={})
    assert any(
        "fixture does not set filesystem.read.deny" in p for p in problems_of(case)
    )


def test_an_unregistered_code_and_a_lossy_class_without_code_are_reported() -> None:
    cells = tuple(cell(t, Value("exact")) for t in TARGETS[1:]) + (
        cell(
            TARGETS[0],
            Value("approx", ("no-such-code",)),
            Value("lossy-safe", setup="linux"),
        ),
    )
    found = problems_of(complete_case(cells=cells))
    assert any("unregistered code 'no-such-code'" in p for p in found)
    assert any("lossy-safe without a finding code" in p for p in found)


def test_a_gap_without_a_note_is_reported() -> None:
    cells = tuple(cell(t, Value("exact")) for t in TARGETS[1:]) + (
        cell(TARGETS[0], Value("gap")),
    )
    assert any(
        "gap without a note" in p for p in problems_of(complete_case(cells=cells))
    )


def test_a_registered_code_no_cell_names_is_reported() -> None:
    found = matrix_problems((complete_case(),), codes={"path-glob-dropped": "x"})
    assert "path-glob-dropped: named by no cell" in found
