"""Fidelity: every non-exact translation is a classified finding.

FR-010 (finding shape), FR-012 (unaccepted lossy-unsafe refuses), FR-013
(accepted ones translate), FR-016 (unsupported never refuses), U3 (accept
entry format), FR-014 support (unused accept entries).
"""

from pathlib import Path

import pytest

from twsrt.lib.fidelity import CODES, AcceptList, Fidelity, Finding, partition


def _finding(
    code: str, fidelity: Fidelity, rule: str = "**/.twsrt", target: str = "copilot"
):
    return Finding(target=target, code=code, fidelity=fidelity, rule=rule, message="m")


def test_fidelity_classes_are_the_five_of_the_design() -> None:
    assert [f.value for f in Fidelity] == [
        "exact",
        "approx",
        "lossy-safe",
        "lossy-unsafe",
        "unsupported",
    ]


def test_a_finding_needs_a_registered_code() -> None:
    with pytest.raises(ValueError, match="no-such-code"):
        _finding("no-such-code", Fidelity.APPROX)


class TestAcceptList:
    def test_per_rule_entry_matches_only_that_rule(self) -> None:
        accept = AcceptList.parse({"copilot": ["path-glob-dropped:**/.twsrt"]})
        assert accept.matches(_finding("path-glob-dropped", Fidelity.LOSSY_UNSAFE))
        assert not accept.matches(
            _finding("path-glob-dropped", Fidelity.LOSSY_UNSAFE, rule="/**/*.pem")
        )

    def test_code_wide_entry_matches_every_rule(self) -> None:
        accept = AcceptList.parse({"copilot-jetbrains": ["credential-visible:*"]})
        finding = _finding(
            "credential-visible",
            Fidelity.LOSSY_UNSAFE,
            rule="OPENAI_API_KEY",
            target="copilot-jetbrains",
        )
        assert accept.matches(finding)

    def test_entries_are_per_target(self) -> None:
        accept = AcceptList.parse({"codex": ["path-glob-dropped:*"]})
        assert not accept.matches(_finding("path-glob-dropped", Fidelity.LOSSY_UNSAFE))

    def test_a_rule_may_contain_colons(self) -> None:
        accept = AcceptList.parse(
            {"copilot": ["host-port-widened:api.example.com:443"]}
        )
        finding = _finding(
            "host-port-widened", Fidelity.LOSSY_UNSAFE, rule="api.example.com:443"
        )
        assert accept.matches(finding)

    @pytest.mark.parametrize(
        ("raw", "message"),
        [
            ({"copilot": ["no-such-code:*"]}, "no-such-code"),
            ({"copilot": ["path-glob-dropped"]}, "code:rule"),
            ({"gemini": ["path-glob-dropped:*"]}, "gemini"),
            ({"copilot": "path-glob-dropped:*"}, "list"),
        ],
    )
    def test_malformed_entries_fail(self, raw: dict, message: str) -> None:
        with pytest.raises(ValueError, match=message):
            AcceptList.parse(raw)

    def test_unused_entries_are_reported(self) -> None:
        accept = AcceptList.parse(
            {"copilot": ["path-glob-dropped:**/.twsrt", "host-port-widened:*"]}
        )
        used = [_finding("path-glob-dropped", Fidelity.LOSSY_UNSAFE)]
        assert accept.unused(used) == [("copilot", "host-port-widened:*")]


class TestPartition:
    def test_unaccepted_lossy_unsafe_is_refused(self) -> None:
        unsafe = _finding("path-glob-dropped", Fidelity.LOSSY_UNSAFE)
        refused, accepted, other = partition([unsafe], AcceptList.parse({}))
        assert (refused, accepted, other) == ([unsafe], [], [])

    def test_accepted_lossy_unsafe_is_not_refused(self) -> None:
        unsafe = _finding("path-glob-dropped", Fidelity.LOSSY_UNSAFE)
        accept = AcceptList.parse({"copilot": ["path-glob-dropped:*"]})
        refused, accepted, other = partition([unsafe], accept)
        assert (refused, accepted, other) == ([], [unsafe], [])

    def test_unsupported_approx_and_lossy_safe_never_refuse(self) -> None:
        findings = [
            _finding("command-rules-unsupported", Fidelity.UNSUPPORTED, target="srt"),
            _finding("host-apex-split", Fidelity.APPROX),
            _finding("host-deny-subdomains", Fidelity.LOSSY_SAFE),
        ]
        refused, accepted, other = partition(findings, AcceptList.parse({}))
        assert (refused, accepted, other) == ([], [], findings)


def test_every_code_has_a_description() -> None:
    assert all(isinstance(text, str) and text for text in CODES.values())


def test_every_registered_code_is_emitted_by_some_generator() -> None:
    """A registered but never emitted code documents a finding users never see."""
    lib = Path(__file__).parent.parent.parent / "src" / "twsrt" / "lib"
    sources = "".join(
        path.read_text() for path in lib.glob("*.py") if path.name != "fidelity.py"
    )
    unused = [code for code in CODES if f'"{code}"' not in sources]
    assert unused == []
