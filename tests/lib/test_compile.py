"""Compile: compose fragments, add compile-time rules, derive the explicit policy.

FR-022 (composition), FR-024 (read default required), FR-030 (read deny implies
write deny), FR-037 (policy files write-denied, passed in by the loader),
FR-072/FR-073 (canonical document), FR-084 (credentials), FR-085 (inject hosts
allowed), FR-091/FR-092 (network mode).
"""

import json
import os
from pathlib import Path

import pytest

from twsrt.lib.compile import compile_policy
from twsrt.lib.models import SourceFragment
from twsrt.lib.policy import EnvVarCredential, HostRule, PathRule
from twsrt.lib.schema import validate_fragment

BASE = {"filesystem": {"read": {"default": "allow"}}}


def _fragments(*documents: dict) -> list[tuple[SourceFragment, dict]]:
    return [
        (SourceFragment(f"f{index}", Path(f"/cfg/f{index}.jsonc")), document)
        for index, document in enumerate(documents)
    ]


def _compile(*documents: dict, extra: tuple[str, ...] = ()):
    return compile_policy("default", _fragments(*documents), extra)


class TestComposition:
    def test_lists_union_sorted_independent_of_fragment_order(self) -> None:
        a = {"network": {"allow": ["pypi.org"]}}
        b = {"network": {"allow": ["github.com", "pypi.org"]}}
        forward = _compile(BASE, a, b).document
        backward = _compile(b, a, BASE).document
        assert forward == backward
        assert forward["network"]["allow"] == ["github.com", "pypi.org"]

    def test_unequal_read_defaults_fail_naming_both_fragments(self) -> None:
        other = {"filesystem": {"read": {"default": "deny"}}}
        with pytest.raises(ValueError) as error:
            _compile(BASE, other)
        assert "f0.jsonc" in str(error.value) and "f1.jsonc" in str(error.value)

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            (
                {"filesystem": {"read": {"deny": ["~/x"]}}},
                {"filesystem": {"read": {"allow": ["~/x"]}}},
            ),
            (
                {"filesystem": {"write": {"deny": ["~/x"]}}},
                {"filesystem": {"write": {"allow": ["~/x"]}}},
            ),
            (
                {"filesystem": {"read": {"deny": ["~/x"]}}},
                {"filesystem": {"write": {"allow": ["~/x"]}}},
            ),
            (
                {"network": {"allow": ["a.example"]}},
                {"network": {"deny": ["a.example"]}},
            ),
            ({"commands": {"deny": ["rm"]}}, {"commands": {"ask": ["rm"]}}),
            ({"commands": {"allow": ["rm"]}}, {"commands": {"deny": ["rm"]}}),
        ],
    )
    def test_one_value_in_opposing_lists_fails_naming_both_fragments(
        self, first: dict, second: dict
    ) -> None:
        with pytest.raises(ValueError) as error:
            _compile(BASE, first, second)
        assert "f1.jsonc" in str(error.value) and "f2.jsonc" in str(error.value)

    def test_extensions_compose_like_everything_else(self) -> None:
        a = {"extensions": {"claude": {"sandbox": {"ignoreViolations": {"*": ["/x"]}}}}}
        b = {"extensions": {"claude": {"sandbox": {"enableWeakerNestedSandbox": True}}}}
        policy = _compile(BASE, a, b).policy
        assert policy.extensions == {
            "claude": {
                "sandbox": {
                    "ignoreViolations": {"*": ["/x"]},
                    "enableWeakerNestedSandbox": True,
                }
            }
        }

    def test_an_invalid_fragment_fails_with_its_path(self) -> None:
        with pytest.raises(ValueError, match="f1.jsonc"):
            _compile(BASE, {"bogus": 1})


class TestReadDefault:
    def test_absent_in_the_composed_policy_fails(self) -> None:
        with pytest.raises(ValueError, match="read.default"):
            _compile({"network": {"allow": ["a.example"]}})

    def test_present_in_any_fragment_is_enough(self) -> None:
        compiled = _compile(BASE, {"network": {"allow": ["a.example"]}})
        assert compiled.policy.filesystem.read_default == "allow"


class TestCompileTimeRules:
    def test_read_deny_is_also_a_write_deny(self) -> None:
        compiled = _compile(
            {"filesystem": {"read": {"default": "allow", "deny": ["~/secrets"]}}}
        )
        assert compiled.document["filesystem"]["write"]["deny"] == ["~/secrets"]
        assert (
            PathRule("~/secrets", "home", "literal")
            in compiled.policy.filesystem.write_deny
        )

    def test_policy_files_are_write_denied(self) -> None:
        compiled = _compile(BASE, extra=("/cfg/config.toml", "/cfg/f0.jsonc"))
        assert compiled.document["filesystem"]["write"]["deny"] == [
            "/cfg/config.toml",
            "/cfg/f0.jsonc",
        ]


class TestNetworkMode:
    def test_derived_off_without_allowed_hosts(self) -> None:
        compiled = _compile(BASE, {"network": {"deny": ["evil.example"]}})
        assert compiled.policy.network.mode == "off"
        assert compiled.document["network"]["mode"] == "off"

    def test_derived_allowlist_with_allowed_hosts(self) -> None:
        compiled = _compile(BASE, {"network": {"allow": ["**.github.com"]}})
        assert compiled.policy.network.mode == "allowlist"
        assert compiled.policy.network.allow == (
            HostRule("**.github.com", "apex_and_subdomains", "github.com"),
        )

    def test_a_child_may_add_the_first_host_to_a_parent_without_hosts(self) -> None:
        parent = {"network": {"deny": ["evil.example"]}}
        child = {"network": {"allow": ["github.com"]}}
        assert _compile(BASE, parent, child).policy.network.mode == "allowlist"

    def test_stated_off_with_an_allowed_host_fails(self) -> None:
        with pytest.raises(ValueError, match="off"):
            _compile(
                BASE,
                {"network": {"mode": "off"}},
                {"network": {"allow": ["a.example"]}},
            )

    def test_stated_allowlist_without_hosts_fails_naming_off(self) -> None:
        with pytest.raises(ValueError, match="off"):
            _compile(BASE, {"network": {"mode": "allowlist"}})


class TestCredentials:
    MASK = {"mode": "mask", "injectHosts": ["jira.example.com"]}
    ALLOW_JIRA = {"network": {"allow": ["jira.example.com"]}}

    def test_equal_declarations_merge_to_one(self) -> None:
        a = {"credentials": {"envVars": {"JIRA": self.MASK}}}
        b = {"credentials": {"envVars": {"JIRA": dict(self.MASK)}}}
        policy = _compile(BASE, self.ALLOW_JIRA, a, b).policy
        assert policy.credentials == (
            EnvVarCredential("JIRA", "mask", ("jira.example.com",)),
        )

    def test_differing_inject_hosts_fail_without_union(self) -> None:
        a = {"credentials": {"envVars": {"JIRA": self.MASK}}}
        b = {
            "credentials": {
                "envVars": {"JIRA": {"mode": "mask", "injectHosts": ["x.example.com"]}}
            }
        }
        allow = {"network": {"allow": ["jira.example.com", "x.example.com"]}}
        with pytest.raises(ValueError) as error:
            _compile(BASE, allow, a, b)
        assert "f2.jsonc" in str(error.value) and "f3.jsonc" in str(error.value)

    def test_differing_modes_fail(self) -> None:
        a = {"credentials": {"envVars": {"KEY": {"mode": "deny"}}}}
        b = {"credentials": {"envVars": {"KEY": self.MASK}}}
        with pytest.raises(ValueError, match="KEY"):
            _compile(BASE, self.ALLOW_JIRA, a, b)

    @pytest.mark.parametrize(
        ("allowed", "inject"),
        [
            ("jira.example.com", "jira.example.com"),
            ("*.example.com", "jira.example.com"),
            ("**.example.com", "example.com"),
            ("**.example.com", "*.example.com"),
            ("*.example.com", "*.example.com"),
            ("jira.example.com:443", "jira.example.com"),
        ],
    )
    def test_inject_host_covered_by_an_allowed_host(
        self, allowed: str, inject: str
    ) -> None:
        cred = {
            "credentials": {"envVars": {"T": {"mode": "mask", "injectHosts": [inject]}}}
        }
        _compile(BASE, {"network": {"allow": [allowed]}}, cred)

    @pytest.mark.parametrize(
        ("allowed", "inject"),
        [
            ("pypi.org", "jira.example.com"),
            ("*.example.com", "example.com"),
            ("jira.example.com", "*.example.com"),
            ("*.jira.example.com", "*.example.com"),
        ],
    )
    def test_inject_host_not_allowed_fails_naming_variable_and_host(
        self, allowed: str, inject: str
    ) -> None:
        cred = {
            "credentials": {"envVars": {"T": {"mode": "mask", "injectHosts": [inject]}}}
        }
        with pytest.raises(ValueError) as error:
            _compile(BASE, {"network": {"allow": [allowed]}}, cred)
        assert "T" in str(error.value) and inject in str(error.value)


class TestCanonicalDocument:
    def test_key_sorted_strict_json_that_validates_as_a_fragment(self) -> None:
        compiled = _compile(
            {
                "network": {"allow": ["b.example", "a.example"]},
                "filesystem": {"read": {"default": "allow", "deny": ["~/s"]}},
            },
            extra=("/cfg/config.toml",),
        )
        text = compiled.serialize()
        assert text == json.dumps(json.loads(text), indent=2, sort_keys=True) + "\n"
        validate_fragment(compiled.document, "compiled")


def _granting(*grants: str) -> dict:
    return {
        "filesystem": {"read": {"default": "allow"}, "write": {"allow": list(grants)}}
    }


class TestGrantedRepositories:
    """twsrt-catalog H23: Claude Code and Copilot protect .git/config and
    .git/hooks only in the session's repository. A write grant on another
    repository leaves both writable, so a sandboxed command could plant a hook
    that runs unsandboxed at the user's next git command there (ADR 0013).

    `existing` stands in for the disk: an agent sandbox refuses to create
    .git/config or .git/hooks even below a temporary directory."""

    def test_a_granted_repository_keeps_config_and_hooks_write_denied(self) -> None:
        on_disk = {"/r/other/.git/config", "/r/other/.git/hooks"}
        compiled = compile_policy(
            "default",
            _fragments(_granting("/r/other")),
            existing=on_disk.__contains__,
            resolve=lambda path: path,  # no symlinks
        )
        assert compiled.document["filesystem"]["write"]["deny"] == [
            "/r/other/.git/config",
            "/r/other/.git/hooks",
        ]
        assert (
            PathRule("/r/other/.git/hooks", "absolute", "literal")
            in compiled.policy.filesystem.write_deny
        )

    def test_only_entries_that_exist_are_denied(self) -> None:
        # Claude/srt on Linux leave a 0-byte placeholder for every missing
        # write deny (twsrt-catalog claude-code B12): never name a missing path.
        # A repository created with an empty template has no .git/hooks.
        on_disk = {"/r/nohooks/.git/config"}
        compiled = compile_policy(
            "default",
            _fragments(_granting("/r/nohooks", "/r/plain", "/tmp")),
            existing=on_disk.__contains__,
            resolve=lambda path: path,  # no symlinks
        )
        assert compiled.document["filesystem"]["write"]["deny"] == [
            "/r/nohooks/.git/config"
        ]

    def test_a_home_grant_is_checked_expanded_and_denied_in_home_form(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("HOME", "/home/u")
        on_disk = {"/home/u/work/other/.git/config", "/home/u/work/other/.git/hooks"}
        compiled = compile_policy(
            "default",
            _fragments(_granting("~/work/other/")),
            existing=on_disk.__contains__,
            resolve=lambda path: path,  # no symlinks
        )
        assert compiled.document["filesystem"]["write"]["deny"] == [
            "~/work/other/.git/config",
            "~/work/other/.git/hooks",
        ]

    def test_relative_and_glob_grants_add_nothing(self) -> None:
        # "." is the session's repository, which the agents protect themselves;
        # a relative grant anchors at a launch directory unknown at compile
        # time; repositories below a grant are a reported posture, not entries
        compiled = compile_policy(
            "default",
            _fragments(_granting(".", "sub", "sub/**", "/r/s*", "/r/s*/**")),
            existing=lambda path: True,
        )
        assert "deny" not in compiled.document["filesystem"]["write"]

    def test_a_subtree_grant_protects_its_repository_like_the_plain_grant(
        self,
    ) -> None:
        # srt and Copilot read `P/**` as the directory P (FR-003): the common
        # spelling of a directory grant must not leave the hooks open
        on_disk = {"/r/other/.git/config", "/r/other/.git/hooks"}
        compiled = compile_policy(
            "default",
            _fragments(_granting("/r/other/**")),
            existing=on_disk.__contains__,
            resolve=lambda path: path,  # no symlinks
        )
        assert compiled.document["filesystem"]["write"]["deny"] == [
            "/r/other/.git/config",
            "/r/other/.git/hooks",
        ]

    def test_a_symlinked_grant_is_also_denied_at_its_real_path(
        self, tmp_path: Path
    ) -> None:
        # srt keeps the link spelling while Seatbelt matches the real path
        # (SECURITY_CONCEPT §7.4): the link spelling alone would deny nothing
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real)
        on_disk = {f"{link}/.git/config", f"{link}/.git/hooks"}
        compiled = compile_policy(
            "default", _fragments(_granting(str(link))), existing=on_disk.__contains__
        )
        resolved = os.path.realpath(real)
        assert compiled.document["filesystem"]["write"]["deny"] == sorted(
            [
                f"{link}/.git/config",
                f"{link}/.git/hooks",
                f"{resolved}/.git/config",
                f"{resolved}/.git/hooks",
            ]
        )

    def test_an_explicitly_granted_hooks_directory_stays_writable(self) -> None:
        on_disk = {"/r/other/.git/config", "/r/other/.git/hooks"}
        compiled = compile_policy(
            "default",
            _fragments(_granting("/r/other", "/r/other/.git/hooks")),
            existing=on_disk.__contains__,
            resolve=lambda path: path,  # no symlinks
        )
        assert compiled.document["filesystem"]["write"]["deny"] == [
            "/r/other/.git/config"
        ]

    def test_the_explicit_grant_wins_whatever_its_spelling(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # a trailing slash or the absolute spelling of a ~ grant is the same
        # path: denying it would take away what the user granted on purpose
        monkeypatch.setenv("HOME", "/home/u")
        on_disk = {
            "/r/other/.git/config",
            "/r/other/.git/hooks",
            "/home/u/w/.git/config",
            "/home/u/w/.git/hooks",
        }
        compiled = compile_policy(
            "default",
            _fragments(
                _granting(
                    "/r/other", "/r/other/.git/hooks/", "~/w", "/home/u/w/.git/hooks"
                )
            ),
            existing=on_disk.__contains__,
            resolve=lambda path: path,  # no symlinks
        )
        assert compiled.document["filesystem"]["write"]["deny"] == [
            "/r/other/.git/config",
            "~/w/.git/config",
        ]

    def test_an_explicit_subtree_grant_of_the_hooks_directory_stays_writable(
        self,
    ) -> None:
        # `P/**` is the directory P (FR-003), for the explicit grant too
        on_disk = {"/r/other/.git/config", "/r/other/.git/hooks"}
        compiled = compile_policy(
            "default",
            _fragments(_granting("/r/other", "/r/other/.git/hooks/**")),
            existing=on_disk.__contains__,
            resolve=lambda path: path,  # no symlinks
        )
        assert compiled.document["filesystem"]["write"]["deny"] == [
            "/r/other/.git/config"
        ]

    def test_an_explicit_grant_of_the_real_path_keeps_both_spellings_writable(
        self,
    ) -> None:
        # /r/link -> /r/real: the hooks directory granted by its real path is
        # the one behind the link, so neither spelling may deny it
        on_disk = {"/r/link/.git/config", "/r/link/.git/hooks"}
        compiled = compile_policy(
            "default",
            _fragments(_granting("/r/link", "/r/real/.git/hooks")),
            existing=on_disk.__contains__,
            resolve=lambda path: path.replace("/r/link", "/r/real"),
        )
        assert compiled.document["filesystem"]["write"]["deny"] == [
            "/r/link/.git/config",
            "/r/real/.git/config",
        ]

    def test_a_grant_twsrt_cannot_look_into_fails_compilation(
        self, tmp_path: Path
    ) -> None:
        # e.g. generate run inside an agent sandbox, or macOS privacy controls
        # on ~/Documents: treating "cannot stat" as "missing" would silently
        # leave the repository's hooks writable
        locked = tmp_path / "locked"
        locked.mkdir()
        locked.chmod(0)
        try:
            with pytest.raises(ValueError, match="cannot check"):
                compile_policy("default", _fragments(_granting(str(locked))))
        finally:
            locked.chmod(0o700)

    @pytest.mark.parametrize("target", ["/data/proj[v2]", "/data/proj$v2"])
    def test_a_real_path_that_is_no_literal_rule_fails_compilation(
        self, target: str
    ) -> None:
        # `[` would turn the deny into a glob that Codex widens and Copilot may
        # refuse; `$` is rejected as variable expansion: name the cause instead
        on_disk = {"/r/link/.git/config", "/r/link/.git/hooks"}
        with pytest.raises(ValueError, match=r"resolves to .*literal"):
            compile_policy(
                "default",
                _fragments(_granting("/r/link")),
                existing=on_disk.__contains__,
                resolve=lambda path: path.replace("/r/link", target),
            )
