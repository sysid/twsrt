"""Policy model: path and host rules parsed once, so generators never re-parse.

FR-028 (host forms), FR-029 (path forms), FR-083 (inject hosts).
"""

import pytest

from twsrt.lib.policy import parse_host, parse_inject_host, parse_path


class TestPathForms:
    @pytest.mark.parametrize(
        ("text", "anchor", "kind"),
        [
            ("/etc/hosts", "absolute", "literal"),
            ("~/.config/app", "home", "literal"),
            (".", "relative", "literal"),
            ("build", "relative", "literal"),
            ("./generated", "relative", "literal"),
            ("**/.env", "relative", "glob"),
            ("~/keys/*.pem", "home", "glob"),
            ("/var/log/app-?.log", "absolute", "glob"),
            ("src/[ab]", "relative", "glob"),
        ],
    )
    def test_accepted_forms_carry_anchor_and_kind(
        self, text: str, anchor: str, kind: str
    ) -> None:
        rule = parse_path(text)
        assert (rule.text, rule.anchor, rule.kind) == (text, anchor, kind)

    @pytest.mark.parametrize(
        "text",
        ["", "~", "~other/x", "//abs", "$HOME/x", "/opt/${APP}", "/~/x", "a/../b"],
    )
    def test_rejected_forms_name_the_entry(self, text: str) -> None:
        with pytest.raises(ValueError, match="path"):
            parse_path(text)


class TestHostForms:
    @pytest.mark.parametrize(
        ("text", "form", "host", "port"),
        [
            ("github.com", "exact", "github.com", None),
            ("github.com:443", "exact", "github.com", 443),
            ("*.github.com", "subdomains", "github.com", None),
            ("*.github.com:8443", "subdomains", "github.com", 8443),
            ("**.github.com", "apex_and_subdomains", "github.com", None),
            ("10.0.0.1", "ip", "10.0.0.1", None),
            ("10.0.0.1:22", "ip", "10.0.0.1", 22),
            ("[::1]", "ip", "::1", None),
            ("[::1]:443", "ip", "::1", 443),
            ("10.0.0.0/8", "cidr", "10.0.0.0/8", None),
            ("fd00::/8", "cidr", "fd00::/8", None),
            ("localhost", "exact", "localhost", None),
            ("my_host.internal", "exact", "my_host.internal", None),
        ],
    )
    def test_accepted_forms(
        self, text: str, form: str, host: str, port: int | None
    ) -> None:
        rule = parse_host(text)
        assert (rule.text, rule.form, rule.host, rule.port) == (text, form, host, port)

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "*",
            "https://github.com",
            "github.com/path",
            "*.*.github.com",
            "git*hub.com",
            "github.com:0",
            "github.com:70000",
            "github.com:http",
            "10.0.0.0/8:443",
            "10.0.0.1/33",
            "::1",
            "-bad.example",
            "a..b",
        ],
    )
    def test_rejected_forms_name_the_entry(self, text: str) -> None:
        with pytest.raises(ValueError, match="host"):
            parse_host(text)


class TestInjectHosts:
    @pytest.mark.parametrize("text", ["jira.example.com", "*.example.com"])
    def test_hostnames_and_subdomain_patterns(self, text: str) -> None:
        assert parse_inject_host(text) == text

    @pytest.mark.parametrize(
        "text",
        ["*", "**.example.com", "example.com:443", "https://x.com", "x.com/p", ""],
    )
    def test_everything_else_is_rejected(self, text: str) -> None:
        with pytest.raises(ValueError, match="inject host"):
            parse_inject_host(text)
