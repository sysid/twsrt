"""Validate a policy fragment; the compiled policy uses the same schema (FR-073).

Nothing is ignored: an unknown key fails with the fragment and its JSON
pointer (FR-023). Extension blocks are checked for vendor and shape here, and
key by key against the vendor allowlists (extensions.py).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from twsrt.lib.extensions import validate_extension
from twsrt.lib.policy import (
    COMMAND_ACTIONS,
    CREDENTIAL_MODES,
    ENV_VAR_NAME,
    EXTENSION_VENDORS,
    NETWORK_MODES,
    READ_DEFAULTS,
    parse_command,
    parse_host,
    parse_inject_host,
    parse_path,
)


def validate_fragment(document: Any, source: str) -> None:
    """Raise ValueError naming *source* and the JSON pointer of the first problem."""
    _Validator(source).fragment(document)


class _Validator:
    def __init__(self, source: str) -> None:
        self.source = source

    def fail(self, pointer: str, message: str) -> None:
        raise ValueError(f"{self.source}: {pointer or '/'}: {message}")

    def obj(self, value: Any, pointer: str, keys: tuple[str, ...]) -> dict[str, Any]:
        if not isinstance(value, dict):
            self.fail(pointer, "must be an object")
        for key in value:
            if key not in keys:
                self.fail(
                    f"{pointer}/{key}",
                    f"unknown key; expected one of {', '.join(keys)}",
                )
        return value

    def strings(
        self, value: Any, pointer: str, parse: Callable[[str], object] | None = None
    ) -> None:
        if not isinstance(value, list) or not all(isinstance(i, str) for i in value):
            self.fail(pointer, "must be a list of strings")
        for index, item in enumerate(value):
            if parse is not None:
                try:
                    parse(item)
                except ValueError as error:
                    self.fail(f"{pointer}/{index}", str(error))

    def boolean(self, value: Any, pointer: str) -> None:
        if not isinstance(value, bool):
            self.fail(pointer, "must be true or false")

    def choice(self, value: Any, pointer: str, choices: tuple[str, ...]) -> None:
        if value not in choices:
            self.fail(pointer, f"must be one of {', '.join(choices)}")

    def fragment(self, document: Any) -> None:
        sections = ("filesystem", "network", "commands", "credentials", "extensions")
        self.obj(document, "", sections)
        handlers = {
            "filesystem": self.filesystem,
            "network": self.network,
            "commands": self.commands,
            "credentials": self.credentials,
            "extensions": self.extensions,
        }
        for key, value in document.items():
            handlers[key](value, f"/{key}")

    def filesystem(self, value: Any, pointer: str) -> None:
        section = self.obj(value, pointer, ("read", "write"))
        if "read" in section:
            read = self.obj(
                section["read"], f"{pointer}/read", ("default", "allow", "deny")
            )
            if "default" in read:
                self.choice(read["default"], f"{pointer}/read/default", READ_DEFAULTS)
            for key in ("allow", "deny"):
                if key in read:
                    self.strings(read[key], f"{pointer}/read/{key}", parse_path)
        if "write" in section:
            write = self.obj(section["write"], f"{pointer}/write", ("allow", "deny"))
            for key in ("allow", "deny"):
                if key in write:
                    self.strings(write[key], f"{pointer}/write/{key}", parse_path)

    def network(self, value: Any, pointer: str) -> None:
        keys = (
            "mode",
            "allow",
            "deny",
            "localBinding",
            "unixSockets",
            "allUnixSockets",
        )
        section = self.obj(value, pointer, keys)
        if "mode" in section:
            self.choice(section["mode"], f"{pointer}/mode", NETWORK_MODES)
        for key in ("allow", "deny"):
            if key in section:
                self.strings(section[key], f"{pointer}/{key}", parse_host)
        for key in ("localBinding", "allUnixSockets"):
            if key in section:
                self.boolean(section[key], f"{pointer}/{key}")
        if "unixSockets" in section:
            self.strings(section["unixSockets"], f"{pointer}/unixSockets", parse_path)

    def commands(self, value: Any, pointer: str) -> None:
        section = self.obj(value, pointer, COMMAND_ACTIONS)
        for key, commands in section.items():
            self.strings(commands, f"{pointer}/{key}", parse_command)

    def credentials(self, value: Any, pointer: str) -> None:
        section = self.obj(value, pointer, ("envVars",))
        if "envVars" not in section:
            return
        env_pointer = f"{pointer}/envVars"
        env_vars = section["envVars"]
        if not isinstance(env_vars, dict):
            self.fail(env_pointer, "must be an object keyed by variable name")
        for name, entry in env_vars.items():
            entry_pointer = f"{env_pointer}/{name}"
            if not ENV_VAR_NAME.match(name):
                self.fail(
                    entry_pointer, "variable name must match [A-Za-z_][A-Za-z0-9_]*"
                )
            self.obj(entry, entry_pointer, ("mode", "injectHosts"))
            if "mode" not in entry:
                self.fail(entry_pointer, "mode is required")
            self.choice(entry["mode"], f"{entry_pointer}/mode", CREDENTIAL_MODES)
            if entry["mode"] == "mask":
                hosts = entry.get("injectHosts")
                if not hosts:
                    self.fail(
                        entry_pointer, "a mask entry needs a non-empty injectHosts list"
                    )
                self.strings(hosts, f"{entry_pointer}/injectHosts", parse_inject_host)
            elif "injectHosts" in entry:
                self.fail(
                    f"{entry_pointer}/injectHosts", "only mask entries take injectHosts"
                )

    def extensions(self, value: Any, pointer: str) -> None:
        section = self.obj(value, pointer, EXTENSION_VENDORS)
        for vendor, block in section.items():
            if not isinstance(block, dict):
                self.fail(f"{pointer}/{vendor}", "must be an object")
            try:
                validate_extension(vendor, block, f"{pointer}/{vendor}")
            except ValueError as error:
                raise ValueError(f"{self.source}: {error}") from None
