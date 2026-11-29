"""`twsrt migrate`: 4.x configuration in, schema-2 configuration out.

FR-058 (output tree, empty DIR, inexpressible input), FR-061 (source
untouched), FR-063/FR-064 (keys moved into extensions are listed).
"""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from twsrt.lib.compile import compile_policy
from twsrt.lib.config import load_config, resolve_profile
from twsrt.lib.jsonc import load as load_jsonc
from twsrt.lib.migrate import migrate

# The golden cases as they were in 4.x (plan S01), before S14 converted them.
FIXTURES_4X = Path(__file__).parent / "fixtures" / "4x"

CONFIG_4X = """\
schema_version = 1
default_profile = "default"

[sources.srt]
output = "out/srt-settings.json"
[sources.srt.fragments.base]
path = "srt/base.jsonc"
[sources.srt.fragments.work]
path = "srt/work.jsonc"

[sources.bash]
output = "out/bash-rules.json"
[sources.bash.fragments.base]
path = "bash/base.jsonc"

[profiles.default]
srt = ["base"]
bash = ["base"]

[profiles.work]
extends = ["default"]
srt = ["work"]

[targets]
claude_settings = "targets/claude/settings.json"
codex_config = "targets/codex/config.toml"
"""
SRT_BASE = {
    "enabled": True,
    "allowPty": True,
    "filesystem": {"denyRead": ["~/secrets"], "allowWrite": ["."], "denyWrite": []},
    "network": {"allowedDomains": ["github.com"], "deniedDomains": []},
}
SRT_WORK = {
    "network": {"allowedDomains": ["jira.example"], "allowMachLookup": ["com.x"]},
    "credentials": {"envVars": [{"name": "TOKEN", "mode": "deny"}]},
}


def tree_4x(root: Path, srt_base: dict | None = None) -> Path:
    (root / "srt").mkdir(parents=True)
    (root / "bash").mkdir()
    (root / "srt/base.jsonc").write_text(json.dumps(srt_base or SRT_BASE))
    (root / "srt/work.jsonc").write_text(json.dumps(SRT_WORK))
    (root / "bash/base.jsonc").write_text('{"deny": ["sudo"], "ask": ["git push"]}')
    config = root / "config.toml"
    config.write_text(CONFIG_4X)
    return config


def checksums(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


class TestOutputTree:
    def test_fragments_read_default_and_config(self, tmp_path: Path) -> None:
        config = tree_4x(tmp_path / "old")
        out = tmp_path / "new"

        migrate(config, out)

        assert load_jsonc(out / "policy/srt-base.jsonc") == {
            "filesystem": {
                "read": {"deny": ["~/secrets"]},
                "write": {"allow": ["."], "deny": []},
            },
            "network": {"allow": ["github.com"], "deny": []},
            "extensions": {"srt": {"allowPty": True}},
        }
        assert load_jsonc(out / "policy/bash-base.jsonc") == {
            "commands": {"deny": ["sudo"], "ask": ["git push"]}
        }
        assert load_jsonc(out / "policy/read-default.jsonc") == {
            "filesystem": {"read": {"default": "allow"}}
        }
        work = load_jsonc(out / "policy/srt-work.jsonc")
        assert work["credentials"] == {"envVars": {"TOKEN": {"mode": "deny"}}}
        assert work["extensions"] == {
            "srt": {"network": {"allowMachLookup": ["com.x"]}},
            "claude": {"sandbox": {"network": {"allowMachLookup": ["com.x"]}}},
        }

    def test_config_keeps_profiles_and_targets(self, tmp_path: Path) -> None:
        old = tmp_path / "old"
        config = tree_4x(old)
        out = tmp_path / "new"

        migrate(config, out)

        loaded = load_config(out / "config.toml")
        assert loaded.default_profile == "default"
        assert loaded.profiles["default"].fragments == [
            "read-default",
            "srt-base",
            "bash-base",
        ]
        assert loaded.profiles["work"].extends == ["default"]
        assert loaded.profiles["work"].fragments == ["srt-work"]
        assert loaded.srt_settings_path == (old / "out/srt-settings.json").resolve()
        assert (
            loaded.claude_settings_path
            == (old / "targets/claude/settings.json").resolve()
        )
        assert loaded.codex_config_path == (old / "targets/codex/config.toml").resolve()
        assert loaded.accept.entries == {}
        text = (out / "config.toml").read_text()
        assert "credential_features" not in text
        assert "bash-rules" not in text

    def test_moved_keys_are_reported(self, tmp_path: Path) -> None:
        result = migrate(tree_4x(tmp_path / "old"), tmp_path / "new")

        assert "srt-base: allowPty -> extensions.srt" in result.moved
        assert (
            "srt-work: network.allowMachLookup -> extensions.srt, extensions.claude"
            in result.moved
        )

    def test_source_tree_is_unchanged(self, tmp_path: Path) -> None:
        old = tmp_path / "old"
        config = tree_4x(old)
        before = checksums(old)

        migrate(config, tmp_path / "new")

        assert checksums(old) == before


class TestRefused:
    def test_a_non_empty_out_dir_fails_without_writing(self, tmp_path: Path) -> None:
        config = tree_4x(tmp_path / "old")
        out = tmp_path / "new"
        out.mkdir()
        (out / "keep.txt").write_text("mine")

        with pytest.raises(ValueError, match="not empty"):
            migrate(config, out)
        assert [p.name for p in out.iterdir()] == ["keep.txt"]

    def test_an_empty_out_dir_is_accepted(self, tmp_path: Path) -> None:
        out = tmp_path / "new"
        out.mkdir()
        migrate(tree_4x(tmp_path / "old"), out)
        assert (out / "config.toml").exists()

    @pytest.mark.parametrize(
        ("srt_base", "message"),
        [
            ({**SRT_BASE, "enabled": False}, "enabled"),
            ({**SRT_BASE, "network": {"tlsTerminate": {}}}, "tlsTerminate"),
            (
                {
                    **SRT_BASE,
                    "credentials": {
                        "envVars": [
                            {"name": "A", "mode": "deny"},
                            {"name": "A", "mode": "deny"},
                        ]
                    },
                },
                "'A'",
            ),
        ],
    )
    def test_inexpressible_input_fails_without_writing(
        self, tmp_path: Path, srt_base: dict, message: str
    ) -> None:
        config = tree_4x(tmp_path / "old", srt_base)
        out = tmp_path / "new"

        with pytest.raises(ValueError, match=message) as error:
            migrate(config, out)
        assert "srt/base.jsonc" in str(error.value)
        assert not out.exists()

    def test_a_schema_2_input_fails(self, tmp_path: Path) -> None:
        config = tmp_path / "config.toml"
        config.write_text("schema_version = 2\n")
        with pytest.raises(ValueError, match="schema_version"):
            migrate(config, tmp_path / "new")


@pytest.mark.parametrize("case", sorted(p.name for p in FIXTURES_4X.iterdir()))
def test_every_golden_configuration_converts_and_compiles(
    case: str, tmp_path: Path
) -> None:
    old = tmp_path / "old"
    shutil.copytree(FIXTURES_4X / case, old)
    out = tmp_path / "new"

    migrate(old / "config.toml", out)

    config = load_config(out / "config.toml")
    for profile in config.profiles:
        name, fragments = resolve_profile(config, profile)
        loaded = [(fragment, load_jsonc(fragment.path)) for fragment in fragments]
        compile_policy(name, loaded, config.policy_files)
