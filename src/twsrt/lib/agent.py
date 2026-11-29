"""AgentGenerator Protocol and registry."""

from pathlib import Path
from typing import Any, Protocol

from twsrt.lib.models import AppConfig, DiffResult

# ponytail: the translated input is a Policy for generators already on the
# policy model and 4.x SecurityRules for the rest (plan S09-S11); it becomes
# Policy once every generator has moved.


class AgentGenerator(Protocol):
    @property
    def name(self) -> str: ...

    def generate(self, source: Any, config: AppConfig, /) -> str:
        """Generate agent-specific config."""
        ...

    def compatibility_warnings(self, source: Any, config: AppConfig, /) -> list[str]:
        """Describe lossy or safety-relevant agent translations."""
        ...

    def findings(self, source: Any, config: AppConfig, /) -> list[Any]:
        """Every non-exact translation, classified (FR-010)."""
        ...

    def render_write_files(self, source: Any, config: AppConfig, /) -> dict[Path, str]:
        """Every file -w writes, merged with the target's foreign content."""
        ...

    def diff(self, source: Any, target: Path, config: AppConfig, /) -> DiffResult:
        """Compare generated config against existing target file."""
        ...


def _build_registry() -> dict[str, AgentGenerator]:
    """Build the generators registry. Import here to avoid circular imports."""
    from twsrt.lib.claude import ClaudeGenerator
    from twsrt.lib.codex import CodexGenerator
    from twsrt.lib.copilot import CopilotGenerator
    from twsrt.lib.copilot_jetbrains import CopilotJetbrainsGenerator
    from twsrt.lib.srt import SrtGenerator

    return {
        "srt": SrtGenerator(),
        "claude": ClaudeGenerator(),
        "copilot": CopilotGenerator(),
        "codex": CodexGenerator(),
        "copilot-jetbrains": CopilotJetbrainsGenerator(),
    }


GENERATORS: dict[str, AgentGenerator] = _build_registry()
