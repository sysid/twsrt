"""Credential features per target: the capability matrix is the single record.

FR-100 (defaults), FR-101 (unsupported or unknown features), FR-102
(tls-terminate needs mask), FR-106 (experimental cells).
"""

import pytest

from twsrt.lib.capabilities import TARGETS, is_experimental, resolve_features


@pytest.mark.parametrize(
    ("target", "default"),
    [
        ("srt", {"deny"}),
        ("claude", {"deny"}),
        ("codex", {"deny"}),
        ("copilot", {"deny"}),
        ("copilot-jetbrains", set()),
    ],
)
def test_an_unconfigured_target_uses_the_matrix_default(
    target: str, default: set
) -> None:
    assert resolve_features(target, None) == frozenset(default)


@pytest.mark.parametrize(
    ("target", "selected"),
    [
        ("srt", ["deny", "mask", "tls-terminate"]),
        ("claude", ["deny", "mask", "tls-terminate"]),
        ("claude", ["deny"]),
        ("codex", ["deny"]),
        ("copilot", ["deny", "mask"]),
        ("copilot-jetbrains", []),
        ("srt", []),
    ],
)
def test_supported_selections_are_accepted(target: str, selected: list[str]) -> None:
    assert resolve_features(target, selected) == frozenset(selected)


@pytest.mark.parametrize(
    ("target", "selected", "supported"),
    [
        ("codex", ["mask"], "deny"),
        ("copilot", ["tls-terminate", "mask"], "deny, mask"),
        ("copilot-jetbrains", ["deny"], "none"),
        ("claude", ["inject"], "deny, mask, tls-terminate"),
    ],
)
def test_unsupported_or_unknown_features_fail_naming_supported_ones(
    target: str, selected: list[str], supported: str
) -> None:
    with pytest.raises(ValueError) as error:
        resolve_features(target, selected)
    assert target in str(error.value) and supported in str(error.value)


@pytest.mark.parametrize("target", ["srt", "claude"])
def test_tls_terminate_without_mask_fails(target: str) -> None:
    with pytest.raises(ValueError, match="tls-terminate requires mask"):
        resolve_features(target, ["deny", "tls-terminate"])


def test_unknown_target_fails() -> None:
    with pytest.raises(ValueError, match="gemini"):
        resolve_features("gemini", None)


def test_experimental_cells_are_srt_and_copilot_mask() -> None:
    experimental = {
        (target, feature)
        for target in TARGETS
        for feature in ("deny", "mask", "tls-terminate")
        if is_experimental(target, feature)
    }
    assert experimental == {("srt", "mask"), ("copilot", "mask")}


def test_srt_mask_requires_tls_terminate() -> None:
    """FR-107: srt 0.0.83 refuses masked variables without network.tlsTerminate."""
    with pytest.raises(ValueError, match="srt.*mask requires tls-terminate"):
        resolve_features("srt", ["deny", "mask"])


def test_other_targets_mask_without_tls_terminate() -> None:
    assert resolve_features("claude", ["deny", "mask"]) == {"deny", "mask"}
