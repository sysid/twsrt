"""Tests for `twsrt doctor` diagnostics: correctness, redundancy, pattern traps."""

from pathlib import Path

import pytest

from twsrt.lib.config import load_config
from twsrt.lib.doctor import Finding, diagnose


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """doctor inspects paths on disk (symlinks, home roots): never the host's."""
    home = tmp_path / "isolated-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


def write_config(
    tmp_path: Path,
    fragments: dict[str, str],
    profiles: str,
    default_profile: str = "default",
) -> Path:
    """Register every given fragment under policy/ and write the profiles verbatim."""
    (tmp_path / "policy").mkdir()
    registry = []
    for name, body in fragments.items():
        (tmp_path / f"policy/{name}.jsonc").write_text(body)
        registry += [f"[fragments.{name}]", f'path = "policy/{name}.jsonc"']
    config = tmp_path / "config.toml"
    config.write_text(
        f'schema_version = 2\ndefault_profile = "{default_profile}"\n\n'
        + "\n".join(registry)
        + "\n\n"
        + profiles
    )
    return config


def run(config: Path) -> list[Finding]:
    return diagnose(load_config(config), config.parent)


def codes(findings: list[Finding]) -> list[str]:
    return [finding.code for finding in findings]


# Every profile needs filesystem.read.default from one of its fragments.
READ_DEFAULT = '{"filesystem": {"read": {"default": "allow"}}}'


# --- A. correctness -------------------------------------------------------


def test_clean_configuration_has_no_findings(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow", "deny": ["~/.ssh"]}},'
                ' "commands": {"deny": ["rm"]}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    assert run(config) == []


def test_every_profile_is_compiled_not_only_the_default(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow", "deny": ["~/logs"]}}}'
            ),
            "conflict": '{"filesystem": {"write": {"allow": ["~/logs"]}}}',
        },
        (
            '[profiles.default]\nfragments = ["base"]\n\n'
            '[profiles.broken]\nextends = ["default"]\nfragments = ["conflict"]\n'
        ),
    )

    findings = run(config)

    assert codes(findings) == ["profile-compile"]
    assert findings[0].severity == "error"
    assert findings[0].location == "profile 'broken'"
    assert "'~/logs'" in findings[0].message


def test_an_unaccepted_lossy_unsafe_translation_is_an_error_for_each_target(
    tmp_path: Path,
) -> None:
    # Neither Claude nor Codex can deny an address range: generate refuses
    # the profile for both, so doctor reports it once per target.
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "lan": '{"network": {"deny": ["10.0.0.0/8"]}}',
        },
        (
            '[profiles.default]\nfragments = ["base"]\n\n'
            '[profiles.lan]\nextends = ["default"]\nfragments = ["lan"]\n\n'
            '[targets]\nclaude_settings = "settings.json"\n'
            'codex_config = "codex.toml"\n'
        ),
    )

    errors = [f for f in run(config) if f.severity == "error"]

    assert sorted((f.code, f.location) for f in errors) == [
        ("cidr-deny-dropped", "profile 'lan': claude"),
        ("cidr-deny-dropped", "profile 'lan': codex"),
    ]
    assert all("10.0.0.0/8" in finding.message for finding in errors)


def test_unparseable_fragment_is_an_error_even_when_unused(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {"base": READ_DEFAULT, "draft": '{"filesystem": tru'},
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert ("error", "fragment-load") in [(f.severity, f.code) for f in findings]
    assert [f.location for f in findings if f.code == "fragment-load"] == [
        "policy/draft.jsonc"
    ]


def test_profile_using_a_broken_fragment_is_not_reported_twice(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {"base": '{"filesystem": tru'},
        '[profiles.default]\nfragments = ["base"]\n',
    )

    assert codes(run(config)) == ["fragment-load"]


def test_profile_that_selects_nothing_cannot_stand_alone_and_is_a_warning(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {"base": READ_DEFAULT},
        '[profiles.default]\nfragments = ["base"]\n\n[profiles.mixin]\n',
    )

    findings = run(config)

    assert [(f.severity, f.code) for f in findings] == [
        ("warning", "profile-incomplete")
    ]
    assert findings[0].location == "profile 'mixin'"


# --- B. redundancy --------------------------------------------------------


def test_path_below_an_already_listed_directory_is_redundant(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"},'
                ' "write": {"allow": ["~/dev/work"]}}}'
            ),
            "work": '{"filesystem": {"write": {"allow": ["~/dev/work/instructions"]}}}',
        },
        '[profiles.default]\nfragments = ["base", "work"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["subsumed-rule"]
    assert findings[0].severity == "warning"
    assert findings[0].location == "policy/work.jsonc"
    assert findings[0].message == "filesystem.write.allow: 1 entry already covered"
    assert findings[0].items == (
        "'~/dev/work/instructions' by '~/dev/work' (policy/base.jsonc)",
    )


def test_sibling_with_a_shared_name_prefix_is_not_redundant(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow",'
                ' "deny": ["~/.aws", "~/.aws-vault"]}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    assert run(config) == []


def test_relative_path_is_covered_by_the_working_directory_entry(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"},'
                ' "write": {"allow": [".", "./build"]}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["subsumed-rule"]
    assert findings[0].items == ("'./build' by '.'",)


def test_wildcard_covered_by_a_broader_wildcard_is_redundant(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "net": (
                '{"network": {"allow": ["*.github.com", "*.api.github.com",'
                ' "api.github.com", "github.com"]}}'
            ),
        },
        '[profiles.default]\nfragments = ["base", "net"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["subsumed-rule"]
    assert findings[0].items == ("'*.api.github.com' by '*.github.com'",)


def test_concrete_host_under_a_wildcard_is_kept_as_a_probe_target(
    tmp_path: Path,
) -> None:
    # `twsrt test` cannot dial a wildcard: a concrete host below it is the
    # only live probe of that rule, so it is not dead weight.
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "net": (
                '{"network": {'
                '"allow": ["*.github.com", "api.github.com", "github.com"], '
                '"deny": ["**.tracker.example", "ads.tracker.example"]}}'
            ),
        },
        '[profiles.default]\nfragments = ["base", "net"]\n',
    )

    assert run(config) == []


def test_command_covered_by_a_shorter_prefix_is_redundant(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "commands": '{"commands": {"deny": ["git", "git push", "gitk"]}}',
        },
        '[profiles.default]\nfragments = ["base", "commands"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["subsumed-rule"]
    assert findings[0].message == "commands.deny: 1 entry already covered"
    assert findings[0].items == ("'git push' by 'git'",)


def test_same_rule_in_two_fragments_of_one_profile_is_a_duplicate(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow", "deny": ["~/.ssh"]}}}'
            ),
            "work": '{"filesystem": {"read": {"deny": ["~/.ssh"]}}}',
        },
        '[profiles.default]\nfragments = ["base", "work"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["duplicate-rule"]
    # Reported at the later fragment: that copy is the redundant one.
    assert findings[0].location == "policy/work.jsonc"
    assert findings[0].message == (
        "filesystem.read.deny: 1 entry also in policy/base.jsonc"
    )
    assert findings[0].items == ("'~/.ssh'",)


def test_duplicates_between_the_same_fragments_are_grouped_per_list(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow",'
                ' "deny": ["~/.ssh", "~/.aws"]}}}'
            ),
            "work": '{"filesystem": {"read": {"deny": ["~/.ssh", "~/.aws"]}}}',
        },
        '[profiles.default]\nfragments = ["base", "work"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["duplicate-rule"]
    assert findings[0].location == "policy/work.jsonc"
    assert findings[0].message == (
        "filesystem.read.deny: 2 entries also in policy/base.jsonc"
    )
    assert findings[0].items == ("'~/.ssh'", "'~/.aws'")


def test_findings_shared_by_several_profiles_are_reported_once(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow", "deny": ["~/.ssh"]}}}'
            ),
            "work": '{"filesystem": {"read": {"deny": ["~/.ssh"]}}}',
        },
        (
            '[profiles.default]\nfragments = ["base", "work"]\n\n'
            '[profiles.other]\nextends = ["default"]\n'
        ),
    )

    assert codes(run(config)) == ["duplicate-rule"]


def test_fragment_selected_again_after_extends_is_redundant(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {"base": READ_DEFAULT, "work": "{}"},
        (
            '[profiles.default]\nfragments = ["base"]\n\n'
            '[profiles.work]\nextends = ["default"]\nfragments = ["base", "work"]\n'
        ),
    )

    findings = run(config)

    assert codes(findings) == ["inherited-fragment"]
    assert findings[0].location == "profile 'work'"
    assert findings[0].message == (
        "fragment 'base' is already inherited from 'default'"
    )


def test_parent_already_reached_through_another_parent_is_redundant(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {"base": READ_DEFAULT, "work": "{}"},
        (
            '[profiles.default]\nfragments = ["base"]\n\n'
            '[profiles.work]\nextends = ["default"]\nfragments = ["work"]\n\n'
            '[profiles.both]\nextends = ["default", "work"]\n'
        ),
    )

    findings = run(config)

    assert codes(findings) == ["redundant-extends"]
    assert findings[0].location == "profile 'both'"
    assert findings[0].message == "extends 'default' is already inherited via 'work'"


def test_registered_fragment_no_profile_selects_is_unused(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {"base": READ_DEFAULT, "old": "{}"},
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["unused-fragment"]
    assert findings[0].location == "policy/old.jsonc"
    assert findings[0].message == "fragment 'old' is selected by no profile"


# --- C. pattern traps -----------------------------------------------------


def test_trailing_double_star_is_reported_as_a_no_op(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow", "deny": ["~/.kube/**"]}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert [(f.severity, f.code) for f in findings] == [("info", "noop-glob-suffix")]
    assert findings[0].items == ("'~/.kube/**'",)


def test_glob_in_an_allow_list_grants_less_than_it_looks(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"},'
                ' "write": {"allow": ["~/work/*", "~/repos/*/build/**"]}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert [(f.severity, f.code) for f in findings] == [
        ("warning", "narrow-allow-glob")
    ]
    assert findings[0].items == ("'~/work/*'", "'~/repos/*/build/**'")


def test_relative_recursive_glob_is_anchored_at_the_launch_directory(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow", "deny": ["**/.env"]}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert [(f.severity, f.code) for f in findings] == [
        ("warning", "cwd-anchored-glob")
    ]


def test_deny_write_glob_is_noted_as_dropped_on_linux(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"},'
                ' "write": {"deny": ["~/.config/*.toml"]}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert [(f.severity, f.code) for f in findings] == [
        ("info", "linux-drops-write-glob")
    ]


def test_wildcard_domain_without_its_apex_is_noted(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "net": (
                '{"network": {"allow": ["*.pypi.org", "*.npmjs.org", "*.github.com",'
                ' "github.com"]}}'
            ),
        },
        '[profiles.default]\nfragments = ["base", "net"]\n',
    )

    findings = run(config)

    assert [(f.severity, f.code) for f in findings] == [("info", "wildcard-apex")]
    assert findings[0].items == (
        "'*.pypi.org' (pypi.org)",
        "'*.npmjs.org' (npmjs.org)",
    )
    assert "**.x" in findings[0].message


def test_double_star_wildcard_covers_its_apex_and_is_not_noted(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "net": (
                '{"network": {"allow": ["**.pypi.org"], "deny": ["**.pastebin.com"]}}'
            ),
        },
        '[profiles.default]\nfragments = ["base", "net"]\n',
    )

    assert run(config) == []


def test_denied_wildcard_without_its_apex_is_a_warning(tmp_path: Path) -> None:
    # *.pastebin.com does not deny pastebin.com: Claude's WebFetch deny skips
    # it, and srt blocks it only while no network.allow entry admits it.
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "net": (
                '{"network": {"deny": ["*.pastebin.com", "*.ngrok.io", "ngrok.io"]}}'
            ),
        },
        '[profiles.default]\nfragments = ["base", "net"]\n',
    )

    findings = run(config)

    assert [(f.severity, f.code) for f in findings] == [
        ("warning", "wildcard-deny-apex")
    ]
    assert findings[0].items == ("'*.pastebin.com' (pastebin.com)",)
    assert "network.deny" in findings[0].message
    assert "not denied" in findings[0].message
    assert "**.x" in findings[0].message


def test_denied_wildcard_apex_gap_can_be_silenced(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "net": (
                '{"network": {"deny": [\n'
                '  "*.pastebin.com"  // doctor-ignore: apex blocked upstream\n'
                "]}}"
            ),
        },
        '[profiles.default]\nfragments = ["base", "net"]\n',
    )

    assert run(config) == []


def test_findings_are_ordered_errors_first(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow",'
                ' "deny": ["~/.kube/**", "~/logs"]}}}'
            ),
            "conflict": '{"filesystem": {"write": {"allow": ["~/logs"]}}}',
            "old": "{}",
        },
        (
            '[profiles.default]\nfragments = ["base"]\n\n'
            '[profiles.broken]\nextends = ["default"]\nfragments = ["conflict"]\n'
        ),
    )

    assert codes(run(config)) == [
        "profile-compile",
        "unused-fragment",
        "noop-glob-suffix",
    ]


def test_home_relative_and_absolute_spellings_are_compared_alike(
    tmp_path: Path, monkeypatch
) -> None:
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow",'
                f' "deny": ["~/.aws", "{home}/.aws/sso"]}}}}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["subsumed-rule"]
    # Same fragment on both sides: the covering entry needs no location.
    assert findings[0].items == (f"'{home}/.aws/sso' by '~/.aws'",)


def test_pattern_traps_are_grouped_per_fragment_and_list(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow",'
                ' "deny": ["**/.env", "**/*.pem", "**/id_rsa"]}}}'
            ),
            "work": '{"filesystem": {"read": {"deny": ["**/.npmrc"]}}}',
        },
        '[profiles.default]\nfragments = ["base", "work"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["cwd-anchored-glob", "cwd-anchored-glob"]
    assert [(f.location, f.items) for f in findings] == [
        ("policy/base.jsonc", ("'**/.env'", "'**/*.pem'", "'**/id_rsa'")),
        ("policy/work.jsonc", ("'**/.npmrc'",)),
    ]
    assert findings[0].message.startswith("filesystem.read.deny: 3 entries ")


def test_subsumed_rules_are_grouped_per_fragment_and_list(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "net": (
                '{"network": {"allow": ["*.npmjs.org", "*.registry.npmjs.org",'
                ' "*.crates.io", "*.static.crates.io", "crates.io", "npmjs.org",'
                ' "registry.npmjs.org", "static.crates.io"]}}'
            ),
        },
        '[profiles.default]\nfragments = ["base", "net"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["subsumed-rule"]
    assert findings[0].location == "policy/net.jsonc"
    assert findings[0].message == "network.allow: 2 entries already covered"
    assert findings[0].items == (
        "'*.registry.npmjs.org' by '*.npmjs.org'",
        "'*.static.crates.io' by '*.crates.io'",
    )


def test_read_deny_inside_a_write_root_is_not_flagged_since_compile_implies_write_deny(
    tmp_path: Path,
) -> None:
    # The compiler adds every read deny to write.deny, so a read deny below
    # a write.allow root is no longer overwritable and needs no finding.
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow",'
                ' "deny": ["./secrets", "~/xxx/secret"]},'
                ' "write": {"allow": [".", "~/xxx"]}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    assert run(config) == []


def test_write_only_path_surfaces_as_a_compile_error(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow", "deny": ["~/logs"]},'
                ' "write": {"allow": ["~/logs"]}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["profile-compile"]
    assert "'~/logs'" in findings[0].message
    # A read deny implies a write deny (ADR 0001), so it opposes write.allow.
    assert "filesystem.read.deny" in findings[0].message
    assert "filesystem.write.allow" in findings[0].message


def test_equivalent_spellings_of_one_directory_are_reported_once(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"},'
                ' "write": {"allow": ["~/.copilot/ide", "~/.copilot/ide/**"]}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    subsumed = [f for f in run(config) if f.code == "subsumed-rule"]

    assert len(subsumed) == 1
    assert subsumed[0].items == ("'~/.copilot/ide/**' by '~/.copilot/ide'",)


def test_wildcard_apex_is_reported_once_per_fragment_across_profiles(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"}},'
                ' "network": {"allow": ["*.npmjs.org"]}}'
            ),
            "work": '{"network": {"allow": ["*.corp.example"]}}',
        },
        (
            '[profiles.default]\nfragments = ["base"]\n\n'
            '[profiles.work]\nextends = ["default"]\nfragments = ["work"]\n'
        ),
    )

    apex = [(f.location, f.items) for f in run(config) if f.code == "wildcard-apex"]

    assert apex == [
        ("policy/base.jsonc", ("'*.npmjs.org' (npmjs.org)",)),
        ("policy/work.jsonc", ("'*.corp.example' (corp.example)",)),
    ]


# --- symlinked deny paths (bkmr 3686) ------------------------------------


def test_symlinked_deny_path_without_its_real_path_is_flagged(
    tmp_path: Path, monkeypatch
) -> None:
    home = tmp_path / "home"
    real = tmp_path / "configs" / "dot-aws"
    real.mkdir(parents=True)
    home.mkdir()
    (home / ".aws").symlink_to(real)
    monkeypatch.setenv("HOME", str(home))
    config = write_config(
        tmp_path,
        {"base": '{"filesystem": {"read": {"default": "allow", "deny": ["~/.aws"]}}}'},
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = [f for f in run(config) if f.code == "symlinked-deny-path"]

    assert len(findings) == 1
    assert findings[0].severity == "warning"
    assert findings[0].location == "policy/base.jsonc"
    assert findings[0].message.startswith("filesystem.read.deny: 1 entry through ")
    assert findings[0].items == (f"'~/.aws' (-> {real})",)


def test_symlinked_deny_path_with_its_real_path_listed_is_fine(
    tmp_path: Path, monkeypatch
) -> None:
    home = tmp_path / "home"
    real = tmp_path / "configs" / "dot-aws"
    real.mkdir(parents=True)
    home.mkdir()
    (home / ".aws").symlink_to(real)
    monkeypatch.setenv("HOME", str(home))
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow",'
                f' "deny": ["~/.aws", "{tmp_path}/configs"]}}}}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    assert "symlinked-deny-path" not in codes(run(config))


# --- broad write.allow (ADR 0002 auto-approval) --------------------------


def test_allow_write_covering_home_or_config_roots_is_broad(
    tmp_path: Path, monkeypatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"},'
                ' "write": {"allow": ["~/", "~/.config", "~/.cache", "/"]}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = [f for f in run(config) if f.code == "broad-allow-write"]

    assert len(findings) == 1
    assert findings[0].location == "policy/base.jsonc"
    assert findings[0].message.startswith("filesystem.write.allow: 3 entries ")
    assert findings[0].items == ("'~/'", "'~/.config'", "'/'")


# --- relative entries in Claude sandbox.filesystem (bkmr 3742) -----------


def test_relative_entries_in_claude_sandbox_filesystem_are_flagged(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {"base": READ_DEFAULT},
        '[profiles.default]\nfragments = ["base"]\n',
    )
    repo_settings = tmp_path / "repo" / ".claude" / "settings.json"
    repo_settings.parent.mkdir(parents=True)
    repo_settings.write_text(
        '{"sandbox": {"filesystem": {"allowWrite": [".", "~/x", "/abs", "//abs2"],'
        ' "denyRead": ["**/.env"]}}}'
    )
    absent = tmp_path / "missing.json"

    findings = [
        f
        for f in diagnose(load_config(config), config.parent, [repo_settings, absent])
        if f.code == "claude-relative-sandbox-path"
    ]

    assert [f.severity for f in findings] == ["warning", "warning"]
    assert findings[0].location == str(repo_settings)
    assert findings[0].message.startswith("sandbox.filesystem.allowWrite: 1 entry ")
    assert findings[0].items == ("'.'",)
    assert findings[1].items == ("'**/.env'",)


def test_unreadable_claude_settings_file_is_skipped_not_fatal(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {"base": READ_DEFAULT},
        '[profiles.default]\nfragments = ["base"]\n',
    )
    broken = tmp_path / "broken.json"
    broken.write_text("{ not json")

    assert diagnose(load_config(config), config.parent, [broken]) == []


# --- E. doctor-ignore comments --------------------------------------------


def test_bare_doctor_ignore_silences_every_finding_for_that_line(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"}, "write": {"deny": [\n'
                '  "**/.env",  // doctor-ignore\n'
                '  "**/*.pem"\n'
                "]}}}"
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["cwd-anchored-glob"]
    assert findings[0].items == ("'**/*.pem'",)


def test_doctor_ignore_text_after_the_colon_is_a_reason_not_a_filter(
    tmp_path: Path,
) -> None:
    # '~/x/**' is both subsumed by '~/x' and a no-op /** suffix: a reason that
    # happens to name one finding still silences both.
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"}, "write": {"allow": [\n'
                '  "~/x",\n'
                '  "~/x/**"  // doctor-ignore: subsumed-rule, kept for readers\n'
                "]}}}"
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    assert run(config) == []


def test_doctor_ignore_works_in_command_lists(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "commands": (
                '{"commands": {"deny": [\n'
                '  "rm",\n'
                '  "rm -rf",  // doctor-ignore: explicit for readers\n'
                '  "rm -r"\n'
                "]}}"
            ),
        },
        '[profiles.default]\nfragments = ["base", "commands"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["subsumed-rule"]
    assert findings[0].items == ("'rm -r' by 'rm'",)


def test_doctor_ignore_silences_wildcard_apex_on_the_wildcard_line(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "net": (
                '{"network": {"allow": [\n'
                '  "*.pypi.org",  // doctor-ignore: no apex host exists\n'
                '  "*.npmjs.org"\n'
                "]}}"
            ),
        },
        '[profiles.default]\nfragments = ["base", "net"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["wildcard-apex"]
    assert findings[0].items == ("'*.npmjs.org' (npmjs.org)",)


def test_doctor_ignore_inside_a_string_or_plain_comment_is_not_a_directive(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"}, "write": {"deny": [\n'
                '  "**/// doctor-ignore",\n'
                '  "**/.env"  // see doctor-ignore docs\n'
                "]}}}"
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    findings = run(config)

    assert codes(findings) == ["cwd-anchored-glob"]
    assert findings[0].message.startswith("filesystem.write.deny: 2 entries ")


# --- misplaced keys (FR-018: schema validation replaces unknown-srt-key) ---


def test_claude_only_key_in_the_srt_extension_is_an_invalid_fragment(
    tmp_path: Path,
) -> None:
    # Claude's sandbox.excludedCommands stays hand-managed in Claude's own
    # settings.json; srt has no such key, so the fragment is rejected.
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "srt": '{"extensions": {"srt": {"excludedCommands": ["gradlew"]}}}',
        },
        '[profiles.default]\nfragments = ["base", "srt"]\n',
    )

    findings = run(config)

    assert [(f.severity, f.code, f.location) for f in findings] == [
        ("error", "fragment-invalid", "policy/srt.jsonc")
    ]
    assert "/extensions/srt/excludedCommands" in findings[0].message
    assert "not on the srt extension allowlist" in findings[0].message


def test_a_4x_key_left_in_a_selected_fragment_is_invalid_and_not_compiled(
    tmp_path: Path,
) -> None:
    config = write_config(
        tmp_path,
        {
            "base": READ_DEFAULT,
            "net": '{"network": {"allowedDomains": ["github.com"]}}',
        },
        '[profiles.default]\nfragments = ["base", "net"]\n',
    )

    findings = run(config)

    # The profile using it is skipped, not reported again as profile-compile.
    assert codes(findings) == ["fragment-invalid"]
    assert "/network/allowedDomains" in findings[0].message


def test_keys_on_the_srt_extension_allowlist_are_valid(tmp_path: Path) -> None:
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow", "allow": ["~/x"]}},'
                ' "extensions": {"srt": {"allowPty": true,'
                ' "network": {"allowMachLookup": ["com.apple.x"]}}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    assert "fragment-invalid" not in codes(run(config))


def test_keys_added_in_srt_0_0_83_are_valid_srt_extensions(tmp_path: Path) -> None:
    # srt 0.0.83 accepts these; rejecting them would tell the user a working
    # setting is wrong.
    config = write_config(
        tmp_path,
        {
            "base": (
                '{"filesystem": {"read": {"default": "allow"}},'
                ' "extensions": {"srt": {"allowNestedUserNamespaces": false,'
                ' "network": {"allowPlaintextHeaderSet": false,'
                ' "stripResponseHeaders": ["set-cookie"],'
                ' "refuseOpaqueTunnels": true, "requireHostMatch": true,'
                ' "ambiguousRequestTarget": "refuse"}}}}'
            )
        },
        '[profiles.default]\nfragments = ["base"]\n',
    )

    assert "fragment-invalid" not in codes(run(config))
