"""SC-003: the 4.x schema lives only in the migrate converter.

No module outside `twsrt.lib.legacy` and `twsrt.lib.migrate` may import the
legacy package or name a 4.x schema type; generators read only the policy model.
"""

import re
from pathlib import Path

SRC = Path(__file__).parent.parent.parent / "src" / "twsrt"
ALLOWED = {SRC / "lib" / "migrate.py"}
LEGACY = SRC / "lib" / "legacy"
NAMES_4X = re.compile(
    r"\b(SrtResult|SecurityRule|_NETWORK_CONFIG_KEYS|_FILESYSTEM_CONFIG_KEYS"
    r"|_SANDBOX_CONFIG_KEYS|CanonicalSource|CompilationResult)\b|Source\.SRT_"
)


def modules() -> list[Path]:
    return [
        path
        for path in sorted(SRC.rglob("*.py"))
        if path not in ALLOWED and LEGACY not in path.parents
    ]


def test_only_migrate_imports_the_legacy_package() -> None:
    offenders = [
        str(path.relative_to(SRC))
        for path in modules()
        if "twsrt.lib.legacy" in path.read_text()
    ]
    assert offenders == []


def test_no_module_names_a_4x_schema_type() -> None:
    offenders = [
        f"{path.relative_to(SRC)}: {match.group(0)}"
        for path in modules()
        for match in NAMES_4X.finditer(path.read_text())
    ]
    assert offenders == []
