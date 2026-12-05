"""Build a compiled Policy from one fragment, for generator tests.

The fragment goes through the real compiler, so tests see what generators
see in production: implied write denies, the derived network mode, sorted
lists. Reads are allowed by default unless the fragment states otherwise.
No path exists, so the granted-repository denies (ADR 0013) never depend on
the machine running the tests.
"""

from pathlib import Path
from typing import Any

from twsrt.lib.compile import compile_policy
from twsrt.lib.models import SourceFragment
from twsrt.lib.policy import Policy


def policy(fragment: dict[str, Any] | None = None) -> Policy:
    document: dict[str, Any] = {"filesystem": {"read": {"default": "allow"}}}
    for section, value in (fragment or {}).items():
        if section == "filesystem":
            for kind, lists in value.items():
                document["filesystem"].setdefault(kind, {}).update(lists)
        else:
            document[section] = value
    fragments = [(SourceFragment("test", Path("test.jsonc")), document)]
    return compile_policy("default", fragments, existing=lambda _: False).policy
