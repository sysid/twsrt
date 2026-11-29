"""Tests for models: AppConfig, DiffResult."""

from twsrt.lib.models import AppConfig, DiffResult


class TestAppConfig:
    def test_no_agent_is_configured_by_default(self) -> None:
        config = AppConfig()
        assert config.srt_settings_path is None
        assert config.claude_settings_path is None
        assert config.copilot_output_path is None
        assert config.codex_config_path is None


class TestDiffResult:
    def test_construction(self) -> None:
        result = DiffResult(
            agent="claude",
            missing=["Read(**/.kube/**)"],
            extra=["Bash(docker run:*)"],
            matched=False,
        )
        assert result.agent == "claude"
        assert len(result.missing) == 1
        assert len(result.extra) == 1
        assert result.matched is False

    def test_no_drift(self) -> None:
        result = DiffResult(agent="copilot", missing=[], extra=[], matched=True)
        assert result.matched is True
