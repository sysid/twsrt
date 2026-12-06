"""Tests for the Copilot native-sandbox policy builder (ADR 0009)."""

import os
from pathlib import Path


from tests.lib.policies import policy
from twsrt.lib.copilot_sandbox import SandboxPolicy, build_policy
from twsrt.lib.fidelity import COPILOT_NESTED_GIT_HOOKS_WARNING
from twsrt.lib.models import AppConfig

HOME = str(Path.home())


def deny_read(pattern: str) -> tuple[str, ...]:
    return ("filesystem", "read", "deny", pattern)


def deny_write(pattern: str) -> tuple[str, ...]:
    return ("filesystem", "write", "deny", pattern)


def allow_write(pattern: str) -> tuple[str, ...]:
    return ("filesystem", "write", "allow", pattern)


def allow_read(pattern: str) -> tuple[str, ...]:
    return ("filesystem", "read", "allow", pattern)


def build(
    rules: list[tuple[str, ...]],
    config: AppConfig,
    fragment: dict | None = None,
    target: str = "copilot",
) -> tuple[SandboxPolicy, list[str]]:
    """Compile *rules* (plus *fragment*) and build the Copilot sandbox content.

    Returns the sandbox and every finding message, as the user reads them.
    """
    document: dict = dict(fragment or {})
    for *keys, value in rules:
        node = document
        for key in keys[:-1]:
            node = node.setdefault(key, {})
        node.setdefault(keys[-1], []).append(value)
    sandbox, findings = build_policy(policy(document), config, target)
    return sandbox, [finding.message for finding in findings]


class TestDeniedPaths:
    def test_deny_read_literal_becomes_absolute_denied_path(self) -> None:
        """FR-001: ~ is expanded so diffs show one unambiguous spelling."""
        policy, _ = build([deny_read("~/.ssh")], AppConfig())

        assert policy.denied == [f"{HOME}/.ssh"]

    def test_deny_read_keeps_paths_that_do_not_exist_yet(self) -> None:
        """FR-001: Copilot on macOS does not create missing denied paths, so a
        secret file created later is protected without regenerating."""
        missing = "/nonexistent-twsrt-probe/.netrc"

        policy, _ = build([deny_read(missing)], AppConfig())

        assert policy.denied == [missing]

    def test_trailing_double_star_is_the_directory_itself(self) -> None:
        """FR-001: srt treats `dir/**` as `dir`; Copilot covers subtrees anyway."""
        policy, _ = build([deny_read("~/.gnupg/**")], AppConfig())

        assert policy.denied == [f"{HOME}/.gnupg"]


class TestReadonlyPaths:
    def test_deny_write_literal_becomes_readonly(self) -> None:
        """FR-002."""
        policy, _ = build([deny_write("~/.codex/config.toml")], AppConfig())

        assert policy.readonly == [f"{HOME}/.codex/config.toml"]

    def test_deny_write_implied_by_deny_read_is_not_repeated(self) -> None:
        """FR-002: denyRead already implies denyWrite (ADR 0001); a read-only
        entry would re-grant read access to a denied path."""
        rules = [deny_read("~/.ssh"), deny_write("~/.ssh")]

        policy, _ = build(rules, AppConfig())

        assert policy.denied == [f"{HOME}/.ssh"]
        assert policy.readonly == []


class TestReadwritePaths:
    def test_allow_write_literal_becomes_readwrite(self) -> None:
        """FR-003."""
        rules = [allow_write("~/.cache"), allow_write("/tmp")]

        policy, _ = build(rules, AppConfig())

        assert policy.readwrite == sorted(["/tmp", f"{HOME}/.cache"])

    def test_allow_write_dot_switches_on_the_working_directory_grant(self) -> None:
        """FR-003: Copilot's own cwd grant replaces the relative entry."""
        policy, _ = build([allow_write(".")], AppConfig())

        assert policy.add_cwd is True
        assert policy.readwrite == []

    def test_without_allow_write_dot_the_working_directory_is_not_granted(
        self,
    ) -> None:
        policy, _ = build([allow_write("/tmp")], AppConfig())

        assert policy.add_cwd is False

    def test_allow_write_dot_git_needs_no_entry(self) -> None:
        """FR-003: Copilot grants .git in a repository by itself."""
        policy, warnings = build([allow_write(".git")], AppConfig())

        assert policy.readwrite == []
        assert not any(".git" in warning for warning in warnings)

    def test_subtree_spelling_counts_as_the_working_directory(self) -> None:
        """FR-003: srt reads `./**` as `.`; without the switch the project is not
        writable and nothing says so."""
        policy, _ = build([allow_write("./**")], AppConfig())

        assert policy.add_cwd is True
        assert policy.readwrite == []

    def test_dot_slash_spellings_count_as_the_working_directory(self) -> None:
        """FR-003: `./` and `./.git` mean `.` and `.git` to srt as well."""
        rules = [allow_write("./"), allow_write("./.git"), allow_write(".git/")]

        policy, warnings = build(rules, AppConfig())

        assert policy.add_cwd is True
        assert policy.readwrite == []
        assert not any("skipped" in warning for warning in warnings)

    def test_readwrite_equal_to_a_denied_path_is_dropped_with_warning(self) -> None:
        """FR-004: the deny must win; an equal-specificity grant is ambiguous."""
        rules = [allow_write("~/.kube/**"), deny_read("~/.kube")]

        policy, warnings = build(rules, AppConfig())

        assert policy.readwrite == []
        assert policy.denied == [f"{HOME}/.kube"]
        assert any(f"{HOME}/.kube" in w and "read/write" in w for w in warnings)

    def test_readwrite_equal_to_a_readonly_path_is_dropped_with_warning(
        self,
    ) -> None:
        """FR-004."""
        rules = [allow_write("~/.codex/**"), deny_write("~/.codex")]

        policy, warnings = build(rules, AppConfig())

        assert policy.readwrite == []
        assert policy.readonly == [f"{HOME}/.codex"]
        assert any(f"{HOME}/.codex" in w and "read/write" in w for w in warnings)


class TestGlobs:
    def test_bounded_glob_is_expanded_to_existing_paths(self, tmp_path: Path) -> None:
        """FR-005: a wildcard below a concrete prefix can be snapshotted."""
        (tmp_path / "vaults" / "a" / "envs").mkdir(parents=True)
        (tmp_path / "vaults" / "b" / "envs").mkdir(parents=True)
        (tmp_path / "vaults" / "c").mkdir(parents=True)
        pattern = f"{tmp_path}/vaults/*/envs"

        policy, warnings = build(
            [deny_read(pattern)], AppConfig(), target="copilot-jetbrains"
        )

        assert policy.denied == [
            f"{tmp_path}/vaults/a/envs",
            f"{tmp_path}/vaults/b/envs",
        ]
        assert any(pattern in w and "snapshot" in w for w in warnings)

    def test_bounded_glob_expansion_includes_dot_entries(self, tmp_path: Path) -> None:
        """FR-005: srt's `*` matches dotfiles, so `secrets/*` must protect `.hidden`."""
        (tmp_path / "secrets").mkdir()
        (tmp_path / "secrets" / "token").write_text("")
        (tmp_path / "secrets" / ".hidden").write_text("")

        policy, _ = build([deny_write(f"{tmp_path}/secrets/*")], AppConfig())

        assert policy.readonly == [
            f"{tmp_path}/secrets/.hidden",
            f"{tmp_path}/secrets/token",
        ]

    def test_bounded_glob_in_deny_write_becomes_readonly(self, tmp_path: Path) -> None:
        """FR-005 follows FR-002 for its matches."""
        (tmp_path / "vaults" / "a" / "guarded").mkdir(parents=True)

        policy, _ = build([deny_write(f"{tmp_path}/vaults/*/guarded")], AppConfig())

        assert policy.readonly == [f"{tmp_path}/vaults/a/guarded"]

    def test_bounded_glob_without_matches_still_warns(self, tmp_path: Path) -> None:
        """FR-005: the user must learn the pattern protects nothing today."""
        pattern = f"{tmp_path}/vaults/*/envs"

        policy, warnings = build(
            [deny_read(pattern)], AppConfig(), target="copilot-jetbrains"
        )

        assert policy.denied == []
        assert any(pattern in w for w in warnings)

    def test_jetbrains_drops_unbounded_globs_and_relative_entries(self) -> None:
        """FR-006 stays for JetBrains until a JetBrains run verifies native globs."""
        rules = [
            deny_write("/**/.env"),
            deny_write("/**/id_rsa"),
            deny_read("**/.twsrt/**"),
            deny_write(".git/config"),
            deny_write("~/*.pem"),
        ]

        policy, warnings = build(rules, AppConfig(), target="copilot-jetbrains")

        assert policy.denied == []
        assert policy.readonly == []
        dropped = [w for w in warnings if "skipped" in w]
        for pattern in ("/**/.env", "/**/id_rsa", "**/.twsrt/**", ".git/config"):
            assert any(w.endswith(f"skipped {pattern}") for w in dropped)

    def test_jetbrains_reports_relative_glob_below_literals_as_relative(
        self,
    ) -> None:
        """FR-006: JetBrains findings stay as before the CLI verification, so
        existing `path-relative-dropped` accept entries keep matching."""
        _, warnings = build(
            [deny_write("config/app/*.toml")], AppConfig(), target="copilot-jetbrains"
        )

        assert any(
            "cwd-relative" in w and w.endswith("skipped config/app/*.toml")
            for w in warnings
        )


class TestCliNativePaths:
    """Copilot CLI expands deny globs and anchors relative paths itself (verified with CLI 1.0.117 on macOS)."""

    def test_relative_deny_glob_is_passed_through(self) -> None:
        """FR-043: Copilot anchors `**/x` at the session cwd and expands it per launch."""
        policy, warnings = build([deny_read("./**/secret.pem")], AppConfig())

        assert policy.denied == ["**/secret.pem"]
        assert any(
            "**/secret.pem" in w and "every command" in w and "100" in w
            for w in warnings
        )

    def test_relative_deny_glob_starting_with_a_wildcard_names_the_home_walk(
        self,
    ) -> None:
        """FR-043: kept (a dropped deny fails open), but a session started in ~
        or / turns `**/x` into a whole-tree walk that refuses every command."""
        policy, warnings = build([deny_read("**/vault.key")], AppConfig())

        assert policy.denied == ["**/vault.key"]
        assert any("**/vault.key" in w and "started in ~ or /" in w for w in warnings)

    def test_relative_deny_glob_below_a_literal_directory_has_no_home_walk_note(
        self,
    ) -> None:
        """FR-043: `config/**/x` stays below config/ wherever the session starts."""
        policy, warnings = build([deny_read("config/**/vault.key")], AppConfig())

        assert policy.denied == ["config/**/vault.key"]
        assert not any("started in" in w for w in warnings)

    def test_absolute_deny_glob_at_the_match_limit_is_passed_unexpanded(
        self, tmp_path: Path
    ) -> None:
        """FR-043: Copilot accepts up to 100 matches per denied glob."""
        for index in range(100):
            repo = tmp_path / "repos" / f"r{index}"
            repo.mkdir(parents=True)
            (repo / "vault.key").write_text("fake")
        pattern = f"{tmp_path}/repos/**/vault.key"

        policy, _ = build([deny_read(pattern)], AppConfig())

        assert policy.denied == [pattern]

    def test_absolute_deny_glob_over_the_match_limit_is_expanded_as_snapshot(
        self, tmp_path: Path
    ) -> None:
        """FR-043: above 100 matches Copilot refuses every command, so the matches
        that exist now are denied as literal paths instead."""
        for index in range(101):
            repo = tmp_path / "repos" / f"r{index}"
            repo.mkdir(parents=True)
            (repo / "vault.key").write_text("fake")
        pattern = f"{tmp_path}/repos/**/vault.key"

        policy, warnings = build([deny_read(pattern)], AppConfig())

        assert len(policy.denied) == 101
        assert f"{tmp_path}/repos/r0/vault.key" in policy.denied
        assert pattern not in policy.denied
        assert any(pattern in w and "101" in w and "snapshot" in w for w in warnings)

    def test_bounded_absolute_deny_glob_is_passed_unexpanded(
        self, tmp_path: Path
    ) -> None:
        """FR-043: a new match is denied at the next command, not at the next generate."""
        (tmp_path / "vaults" / "a" / "envs").mkdir(parents=True)
        pattern = f"{tmp_path}/vaults/**/envs"

        policy, _ = build([deny_read(pattern)], AppConfig())

        assert policy.denied == [pattern]

    def test_tilde_deny_glob_is_passed_with_home_expanded(self) -> None:
        """FR-043: `~` follows FR-001."""
        policy, _ = build([deny_read("~/vault/*.key")], AppConfig())

        assert policy.denied == [f"{HOME}/vault/*.key"]

    def test_root_wide_deny_globs_are_dropped_and_named(self) -> None:
        """FR-045: Copilot would walk / or ~ and refuse every command."""
        rules = [deny_read("/**/secret.pem"), deny_read("~/**/secret.pem")]

        policy, warnings = build(rules, AppConfig())

        assert policy.denied == []
        for pattern in ("/**/secret.pem", "~/**/secret.pem"):
            assert any(
                "every command" in w and w.endswith(f"skipped {pattern}")
                for w in warnings
            )

    def test_relative_literals_keep_their_spelling(self) -> None:
        """FR-044: each list resolves relative entries at the session cwd."""
        rules = [
            deny_read("./secret.txt"),
            deny_write("config/app.toml"),
            allow_write("build/**"),
            allow_read("docs"),
        ]

        policy, warnings = build(rules, AppConfig())

        assert policy.denied == ["secret.txt"]
        assert "config/app.toml" in policy.readonly
        assert "docs" in policy.readonly
        assert policy.readwrite == ["build"]
        # the posture warning (ADR 0013) names relative grants, not these rules
        assert not any(
            "relative" in w for w in warnings if w != COPILOT_NESTED_GIT_HOOKS_WARNING
        )

    def test_read_grant_of_the_writable_working_directory_is_not_emitted(
        self,
    ) -> None:
        """FR-003: Copilot lets a read-only entry beat an equal or covering
        read/write grant (verified with CLI 1.0.117 on macOS), so `.` or `.git` in readonlyPaths would make the
        project read-only; the cwd grant already reads them."""
        rules = [
            allow_write("."),
            allow_read("."),
            allow_read("./**"),
            allow_read(".git"),
            allow_read("docs"),
        ]

        policy, warnings = build(rules, AppConfig())

        assert policy.add_cwd is True
        assert policy.readonly == []
        assert not any("skipped" in w for w in warnings)

    def test_read_grant_inside_a_readwrite_path_is_not_emitted(self) -> None:
        """FR-003: srt never lets a read grant take write access away."""
        rules = [
            allow_write("~/work"),
            allow_read("~/work/docs"),
            allow_write("build"),
            allow_read("build/reports"),
        ]

        policy, _ = build(rules, AppConfig())

        assert policy.readwrite == sorted([f"{HOME}/work", "build"])
        assert policy.readonly == []

    def test_read_grant_of_the_working_directory_stays_without_write_grant(
        self,
    ) -> None:
        """FR-044: with addCurrentWorkingDirectory off, `.` is the only read grant."""
        rules = [allow_read("."), allow_read("~/workbench")]

        policy, _ = build(rules, AppConfig())

        assert policy.add_cwd is False
        assert policy.readonly == sorted([".", f"{HOME}/workbench"])

    def test_relative_entries_lose_a_trailing_slash(self) -> None:
        """FR-044: `secret/` and `secret` are one path, so the deny must still
        override the equal grant with a warning."""
        rules = [deny_read("secret/"), allow_write("secret"), allow_read("docs/")]

        policy, warnings = build(rules, AppConfig())

        assert policy.denied == ["secret"]
        assert policy.readwrite == []
        assert policy.readonly == ["docs"]
        assert any("secret" in w and "read/write" in w for w in warnings)

    def test_globs_outside_the_denied_list_are_dropped_and_named(self) -> None:
        """FR-046: Copilot silently ignores globs in read-only and read/write paths."""
        rules = [
            deny_write("**/generated.lock"),
            allow_write("out/*.log"),
            allow_read("docs/*.md"),
        ]

        policy, warnings = build(rules, AppConfig())

        assert policy.readwrite == []
        assert not any("*" in path for path in policy.readonly)
        for pattern in ("**/generated.lock", "out/*.log", "docs/*.md"):
            assert any(
                "ignores globs" in w and w.endswith(f"skipped {pattern}")
                for w in warnings
            )


class TestDeterminism:
    def test_shuffled_input_yields_identical_policy(self) -> None:
        """FR-013: stable output keeps diffs quiet."""
        rules = [deny_read("~/.ssh"), deny_read("~/.aws"), deny_read("~/.ssh")]

        first, _ = build(rules, AppConfig())
        second, _ = build(list(reversed(rules)), AppConfig())

        assert first == second
        assert first.denied == [f"{HOME}/.aws", f"{HOME}/.ssh"]


def allow_domain(pattern: str) -> tuple[str, ...]:
    return ("network", "allow", pattern)


def deny_domain(pattern: str) -> tuple[str, ...]:
    return ("network", "deny", pattern)


class TestNetwork:
    def test_allowed_domains_become_allowed_hosts_with_outbound_on(self) -> None:
        """FR-007: same *.x.com strict-subdomain syntax on both sides."""
        rules = [allow_domain("github.com"), allow_domain("*.github.com")]

        policy, _ = build(rules, AppConfig())

        assert policy.allowed_hosts == ["*.github.com", "github.com"]
        assert policy.allow_outbound is True

    def test_port_suffix_is_removed_from_hosts_and_warned(self) -> None:
        """FR-007, FR-009: Copilot host rules take no port."""
        rules = [allow_domain("api.example.com:8443"), deny_domain("e.example:22")]

        policy, warnings = build(rules, AppConfig())

        assert policy.allowed_hosts == ["api.example.com"]
        assert policy.blocked_hosts == ["e.example"]
        assert any("api.example.com:8443" in w for w in warnings)
        assert any("e.example:22" in w for w in warnings)

    def test_no_allowed_domains_switches_outbound_off(self) -> None:
        """FR-008: an empty Copilot allowlist means "no restriction" — the
        inverse of srt, so the empty case must turn the network off."""
        policy, _ = build([deny_domain("evil.com")], AppConfig())

        assert policy.allowed_hosts == []
        assert policy.allow_outbound is False

    def test_denied_domains_become_blocked_hosts(self) -> None:
        """FR-009."""
        rules = [allow_domain("github.com"), deny_domain("pastebin.com")]

        policy, _ = build(rules, AppConfig())

        assert policy.blocked_hosts == ["pastebin.com"]

    def test_url_rules_mirror_the_domains_unchanged(self) -> None:
        """FR-020: allowedUrls/deniedUrls keep the former flag values."""
        rules = [allow_domain("github.com"), deny_domain("pastebin.com")]

        policy, _ = build(rules, AppConfig())

        assert policy.allowed_urls == ["github.com"]
        assert policy.denied_urls == ["pastebin.com"]

    def test_local_network_is_off_without_local_binding(self) -> None:
        """FR-010: written explicitly; JetBrains defaults it to on."""
        policy, warnings = build([], AppConfig())

        assert policy.allow_local_network is False
        assert not any("localBinding" in w for w in warnings)

    def test_local_binding_maps_to_local_network_with_warning(self) -> None:
        """FR-010: bind-only in srt, connect-to-loopback in Copilot."""
        fragment = {"network": {"localBinding": True}}

        policy, warnings = build([], AppConfig(), fragment)

        assert policy.allow_local_network is True
        assert any("localBinding" in w for w in warnings)


class TestUntranslatedFieldWarnings:
    def test_unix_socket_grants_are_named_as_skipped(self) -> None:
        """Copilot's own Seatbelt profile decides sockets; say so."""
        fragment = {"network": {"unixSockets": ["/tmp/x.sock"]}}

        _, warnings = build([], AppConfig(), fragment)

        assert any("/tmp/x.sock" in w and "socket" in w for w in warnings)

    def test_software_only_enforcement_is_always_stated(self) -> None:
        """FR-040, G1: in-process tools have no OS backstop (accepted risk)."""
        _, warnings = build([], AppConfig())

        assert any("software" in w and "in-process" in w for w in warnings)


class TestSelfProtection:
    def test_copilot_targets_are_readonly(self, tmp_path: Path) -> None:
        """FR-014: a session cannot rewrite the sandbox config it runs under."""
        settings = tmp_path / "settings.json"
        xml = tmp_path / "options" / "github-copilot.xml"
        config = AppConfig(
            copilot_settings_path=settings, copilot_jetbrains_xml_paths=[xml]
        )

        policy, _ = build([], config)

        assert policy.readonly == sorted([str(settings), str(xml)])

    def test_symlinked_target_is_protected_under_both_spellings(
        self, tmp_path: Path
    ) -> None:
        """FR-014: Seatbelt matches the real path, the user sees the link."""
        real_dir = tmp_path / "dotfiles" / "dot-copilot"
        real_dir.mkdir(parents=True)
        link_dir = tmp_path / ".copilot"
        os.symlink(real_dir, link_dir)
        config = AppConfig(copilot_settings_path=link_dir / "settings.json")

        policy, _ = build([], config)

        assert policy.readonly == sorted(
            [str(link_dir / "settings.json"), str(real_dir / "settings.json")]
        )
