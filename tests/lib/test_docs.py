"""The reference documents every registered finding code (plan S18)."""

from pathlib import Path

from twsrt.lib.fidelity import CODES

REFERENCE = Path(__file__).parent.parent.parent / "doc" / "REFERENCE.md"


def test_every_finding_code_is_documented() -> None:
    text = REFERENCE.read_text()
    missing = [code for code in CODES if f"`{code}`" not in text]
    assert missing == []
