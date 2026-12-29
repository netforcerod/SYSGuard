"""SYSGuard 2.4A2 — pure config/CLI resolution prototype; no I/O or audit."""
from dataclasses import dataclass

LEGACY_AIDE = "/usr/local/etc/sysguard/aide-sysguard-v2.conf"
KEYS = {"aide": "config", "rkhunter": "config", "lynis": "profile"}
OPTIONS = {"--conf-aide": "aide", "--conf-rkhunter": "rkhunter",
           "--conf-lynis": "lynis"}
DEFAULTS = {"aide": "legacy", "rkhunter": "default", "lynis": "default"}
COMMANDS = {
    "--check": tuple(KEYS), "--offline": tuple(KEYS),
    "--check-hardening": ("rkhunter", "lynis"),
    "--check-aide": ("aide",),
    "--init": ("aide",), "--update": ("aide",), "--compare": ("aide",),
    "--promote": ("aide",),
    "--rkhunter": ("rkhunter",), "--rkhunter-propupd": ("rkhunter",),
    "--lynis": ("lynis",), "--doctor": tuple(KEYS),
    "--debsecan": (), "--vulnerabilities": (), "--vulnerabilities-all": (),
    "--oval": (), "--system-info": (), "--help": (), "-h": (),
}
FEED_COMPAT = "--allow-debian-feed-time-anomaly"


class UsageError(ValueError):
    """CLI usage error (future exit 2)."""


class ConfigError(ValueError):
    """Configuration syntax or resolution error (future exit 1)."""


@dataclass(frozen=True)
class Invocation:
    command: str
    overrides: tuple
    feed_compat: bool


@dataclass(frozen=True)
class Selection:
    module: str
    origin: str
    mode: str
    path: str | None
    status: str


def validate_value(module, value, error=ConfigError):
    if module not in KEYS or not isinstance(value, str):
        raise error("Invalid module/value")
    if value == DEFAULTS[module]:
        return value
    if module == "aide" and value in ("default", "native"):
        raise error("AIDE native default unresolved; use legacy or an absolute path")
    if (not value.startswith("/") or value == "/" or
            any(ord(c) < 32 or ord(c) == 127 for c in value) or
            any(part in ("", ".", "..") for part in value.split("/")[1:]) or
            value != value.rstrip()):
        raise error("Expected a canonical absolute file path or module default")
    return value


def parse_settings(text):
    """Strict, small INI subset. No interpolation, inline comments or includes."""
    if not isinstance(text, str):
        raise ConfigError("Settings must be text")
    if any(ord(c) < 32 and c not in "\t\n\r" for c in text) or "\x7f" in text:
        raise ConfigError("Control character in settings")
    selected = {}
    seen = set()
    section = None
    for number, line in enumerate(text.splitlines(), 1):
        content = line.strip()
        if not content or content.startswith(("#", ";")):
            continue
        if content.startswith("[") and content.endswith("]"):
            section = content[1:-1]
            if section not in KEYS or section in seen:
                raise ConfigError(f"Unknown or duplicate section on line {number}")
            seen.add(section)
            continue
        if section is None or "=" not in content:
            raise ConfigError(f"Invalid entry on line {number}")
        key, value = (part.strip() for part in content.split("=", 1))
        if key != KEYS[section] or section in selected:
            raise ConfigError(f"Unknown or duplicate key on line {number}")
        try:
            selected[section] = validate_value(section, value)
        except ConfigError:
            raise ConfigError(f"Invalid value on line {number}") from None
    return selected


def parse_cli(args):
    """Command first. Exact --conf-MODULE=VALUE syntax; never execute args."""
    args = list(args)
    command = args[0] if args else "--help"
    if command not in COMMANDS:
        raise UsageError("Unknown command")
    overrides = {}
    compat = False
    for arg in args[1:]:
        if arg == FEED_COMPAT:
            if compat or command not in ("--oval", "--vulnerabilities-all"):
                raise UsageError("Feed compatibility flag not applicable or duplicated")
            compat = True
            continue
        name, sep, value = arg.partition("=")
        if not sep or name not in OPTIONS:
            raise UsageError("Unknown or malformed option")
        module = OPTIONS[name]
        if module not in COMMANDS[command] or module in overrides:
            raise UsageError("Configuration option not applicable or duplicated")
        overrides[module] = validate_value(module, value, UsageError)
    return Invocation(command, tuple(overrides.items()), compat)


def resolve(invocation, settings_state, settings_text=None):
    """Return prospective selections; never read, trust, or execute a file.

    File state must be supplied by a future trusted I/O adapter.
    unreadable is allowed only in doctor; unspecified choices then remain unknown.
    An alternate AIDE path is deliberately NOT executable until the database
    and profile contract has been verified by the later adapter.
    """
    if settings_state not in ("absent", "available", "unreadable"):
        raise ConfigError("Unknown settings state")
    if (settings_state == "available") != (settings_text is not None):
        raise ConfigError("Inconsistent settings state")
    applicable = COMMANDS[invocation.command]
    if not applicable:
        return ()
    if settings_state == "unreadable" and invocation.command != "--doctor":
        raise ConfigError("Cannot verify central settings")
    settings = parse_settings(settings_text) if settings_state == "available" else {}
    overrides = dict(invocation.overrides)
    selections = []
    for module in applicable:
        if module in overrides:
            origin, value = "cli", overrides[module]
        elif settings_state == "unreadable":
            selections.append(Selection(module, "unknown", "unknown", None, "unverified"))
            continue
        elif module in settings:
            origin, value = "central", settings[module]
        else:
            origin, value = "default", DEFAULTS[module]
        if value == "legacy":
            selections.append(Selection(module, origin, "legacy", LEGACY_AIDE, "unverified"))
        elif value == "default":
            selections.append(Selection(module, origin, "native", None, "unverified"))
        else:
            status = "aide_contract_pending" if module == "aide" else "unverified"
            selections.append(Selection(module, origin, "path", value, status))
    return tuple(selections)
