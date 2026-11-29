"""Schema-2 configuration: fragments, profiles, fidelity, credential features, targets.

FR-070 (fragments by name, profiles select them), FR-071 (v1 or [sources] fails
naming `twsrt migrate`), FR-100–FR-102 and FR-133 (credential features),
FR-037 (policy files), FR-077 (srt_settings target).
"""

from pathlib import Path

import pytest

from twsrt.lib.compile import compile_policy
from twsrt.lib.config import load_config, resolve_profile
from twsrt.lib.fidelity import AcceptList

FULL = """\
schema_version = 2
default_profile = "default"
policy_output = "out/policy.json"

[fragments.base]
path = "policy/base.jsonc"
[fragments.work]
path = "policy/work.jsonc"

[profiles.default]
fragments = ["base"]

[profiles.work]
extends = ["default"]
fragments = ["work"]

[fidelity.accept]
copilot = ["path-glob-dropped:**/.twsrt"]
copilot-jetbrains = ["credential-visible:*"]

[credential_features]
srt = ["deny", "mask", "tls-terminate"]
copilot = ["deny", "mask"]

[targets]
srt_settings = "out/srt-settings.json"
claude_settings = "claude/settings.json"
copilot_settings = "copilot/settings.json"
"""


def write(tmp_path: Path, text: str) -> Path:
    config = tmp_path / "config.toml"
    config.write_text(text)
    return config


class TestLoad:
    def test_a_full_configuration_loads(self, tmp_path: Path) -> None:
        config = load_config(write(tmp_path, FULL))

        assert sorted(config.fragments) == ["base", "work"]
        assert config.fragments["base"].path == tmp_path / "policy/base.jsonc"
        assert config.profiles["work"].extends == ["default"]
        assert config.profiles["work"].fragments == ["work"]
        assert config.default_profile == "default"
        assert config.policy_output_path == tmp_path / "out/policy.json"
        assert config.srt_settings_path == tmp_path / "out/srt-settings.json"
        assert config.claude_settings_path == tmp_path / "claude/settings.json"
        assert isinstance(config.accept, AcceptList)
        assert config.accept.entries["copilot"] == (("path-glob-dropped", "**/.twsrt"),)

    def test_credential_features_default_per_target(self, tmp_path: Path) -> None:
        config = load_config(write(tmp_path, FULL))

        assert config.credential_features == {
            "srt": frozenset({"deny", "mask", "tls-terminate"}),
            "claude": frozenset({"deny"}),
            "codex": frozenset({"deny"}),
            "copilot": frozenset({"deny", "mask"}),
            "copilot-jetbrains": frozenset(),
        }

    def test_policy_output_defaults_next_to_config(self, tmp_path: Path) -> None:
        text = FULL.replace('policy_output = "out/policy.json"\n', "")
        config = load_config(write(tmp_path, text))

        assert config.policy_output_path == tmp_path / "policy.json"

    def test_srt_is_unconfigured_without_srt_settings(self, tmp_path: Path) -> None:
        text = FULL.replace('srt_settings = "out/srt-settings.json"\n', "")
        assert load_config(write(tmp_path, text)).srt_settings_path is None

    def test_policy_files_cover_config_fragments_and_canonical_outputs(
        self, tmp_path: Path
    ) -> None:
        """FR-037: write-denied in every target, so an agent cannot loosen them."""
        config = load_config(write(tmp_path, FULL))

        for relative in (
            "config.toml",
            "policy/base.jsonc",
            "policy/work.jsonc",
            "out/policy.json",
            "out/srt-settings.json",
        ):
            assert str(tmp_path.resolve() / relative) in config.policy_files

    def test_policy_files_from_a_parent_relative_fragment_path_compile(
        self, tmp_path: Path
    ) -> None:
        """A fragment shared from a sibling directory (`../shared/x.jsonc`) must
        not put a `..` into the write denies, which the compiler rejects."""
        (tmp_path / "cfg").mkdir()
        text = FULL.replace(
            'path = "policy/base.jsonc"', 'path = "../shared/base.jsonc"'
        )
        config = load_config(write(tmp_path / "cfg", text))

        assert str(tmp_path.resolve() / "shared/base.jsonc") in config.policy_files
        read_default = {"filesystem": {"read": {"default": "allow"}}}
        fragment = config.fragments["base"]
        compile_policy("default", [(fragment, read_default)], config.policy_files)


class TestMigrateError:
    @pytest.mark.parametrize(
        "text",
        [
            'schema_version = 1\ndefault_profile = "default"\n',
            'default_profile = "default"\n',
            'schema_version = 2\n[sources.srt]\noutput = "x.json"\n',
        ],
        ids=["v1", "no-version", "sources-table"],
    )
    def test_a_4x_configuration_names_twsrt_migrate(
        self, tmp_path: Path, text: str
    ) -> None:
        with pytest.raises(ValueError, match="twsrt migrate"):
            load_config(write(tmp_path, text))


class TestRejected:
    @pytest.mark.parametrize(
        ("replace", "by", "message"),
        [
            ("[targets]", "bogus = 1\n[targets]", "unknown key"),
            ("[targets]", "sandbox_overrides = 1\n[targets]", "removed"),
            ('path = "policy/base.jsonc"', 'path = "policy/base.json"', ".jsonc"),
            (
                'path = "policy/base.jsonc"',
                'path = "policy/base.jsonc"\nkind = "srt"',
                "unknown key",
            ),
            ('fragments = ["base"]', 'fragments = ["nope"]', "unknown fragment"),
            ('extends = ["default"]', 'extends = ["nope"]', "unknown profile"),
            ('extends = ["default"]', 'extends = ["work"]', "cyclic"),
            ("[profiles.work]", '[profiles.".hidden"]', "profile name"),
            ("[fidelity.accept]", "[fidelity.refuse]", "unknown key"),
            ('"path-glob-dropped:', '"no-such-code:', "unknown code"),
            ("[credential_features]", "[credential_features]\nnope = []", "unknown"),
            ('copilot = ["deny", "mask"]', 'codex = ["mask"]', "codex supports"),
            (
                'srt = ["deny", "mask", "tls-terminate"]',
                'srt = ["tls-terminate"]',
                "requires mask",
            ),
            (
                'claude_settings = "claude/settings.json"',
                'claude_settings = "c.json"',
                "settings.json",
            ),
            (
                'srt_settings = "out/srt-settings.json"',
                'srt_settings = "out/policy.json"',
                "same path",
            ),
        ],
    )
    def test_invalid_configuration_fails(
        self, tmp_path: Path, replace: str, by: str, message: str
    ) -> None:
        assert replace in FULL
        with pytest.raises(ValueError, match=message):
            load_config(write(tmp_path, FULL.replace(replace, by, 1)))

    def test_copilot_mask_needs_copilot_settings(self, tmp_path: Path) -> None:
        """FR-133: Copilot masks through settings.json."""
        text = FULL.replace('copilot_settings = "copilot/settings.json"\n', "")
        text = text.replace("[targets]", '[targets]\ncopilot_output = "flags.txt"')
        with pytest.raises(ValueError, match="copilot_settings"):
            load_config(write(tmp_path, text))


class TestResolveProfile:
    def test_parents_first_without_duplicates(self, tmp_path: Path) -> None:
        config = load_config(write(tmp_path, FULL))

        name, fragments = resolve_profile(config, "work")

        assert name == "work"
        assert [fragment.name for fragment in fragments] == ["base", "work"]

    def test_default_profile_when_none_named(self, tmp_path: Path) -> None:
        config = load_config(write(tmp_path, FULL))

        assert resolve_profile(config, None)[0] == "default"

    def test_unknown_profile_lists_available(self, tmp_path: Path) -> None:
        config = load_config(write(tmp_path, FULL))

        with pytest.raises(ValueError, match="available: default, work"):
            resolve_profile(config, "nope")

    def test_a_profile_without_fragments_fails(self, tmp_path: Path) -> None:
        text = FULL.replace(
            '[profiles.default]\nfragments = ["base"]', "[profiles.default]"
        )
        config = load_config(write(tmp_path, text))

        with pytest.raises(ValueError, match="selects no fragments"):
            resolve_profile(config, "default")
