"""Secret redaction and a small environment allowlist.

Redaction runs before any log leaves the runner. The patterns cover common
credential shapes, but no pattern list is complete. The environment allowlist
is the main control that stops host secrets from entering a sandbox at all.
"""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Iterable, Mapping

# Values that are safe to give to a sandboxed Python process. Host values for
# these keys are never copied, except for a small set of OS keys on Windows.
SAFE_ENV: dict[str, str] = {
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONHASHSEED": "0",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
    "REDLINE_SANDBOX": "1",
    "TMPDIR": "/tmp",
    "PYTHONUNBUFFERED": "1",
}

_WINDOWS_OS_ENV_KEYS = (
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
)

_SENSITIVE_ENV_NAME_RE = re.compile(
    r"(?i)(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|DATABASE_URL|"
    r"CREDENTIAL|AUTH|OPENAI|ANTHROPIC|AWS_|GITHUB_)"
)

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)

# A whole header line such as "Authorization: Bearer abc" or a JSON value.
_AUTHORIZATION_LINE_RE = re.compile(
    r"""(?im)^(?P<prefix>\s*["']?authorization["']?\s*[:=]\s*).*$"""
)

# scheme://user:password@host -> scheme://[REDACTED]@host
_CONNECTION_STRING_RE = re.compile(
    r"""(?i)\b(?P<scheme>(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|"""
    r"""rediss|amqp|amqps|mssql|sqlserver|https?|ftp)(?:\+[a-z0-9]+)?://)"""
    r"""(?P<user>[^\s/@:]+):(?P<password>[^\s/@]+)@"""
)

_AUTH_TOKEN_RE = re.compile(
    r"(?i)\b(?P<scheme>Bearer|Basic)\s+(?P<token>[A-Za-z0-9._~+/=-]{6,})"
)

_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)

_KNOWN_TOKEN_RE = re.compile(
    r"""(?i)\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|"""
    r"""gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"""
)

_SECRET_KEY_VALUE_RE = re.compile(
    r"""(?ix)
    (?P<key>\b(?:api[_-]?key|secret(?:[_-]?key)?|token|password|passwd|pwd|
    access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|
    session[_-]?id)\b)
    (?P<keyquote>["']?)
    (?P<sep>\s*[:=]\s*)
    (?:
        (?P<valuequote>["'])(?P<quoted_value>[^"'\n]*)(?P=valuequote)
        |
        (?P<plain_value>[^\s"',;}{]+)
    )
    """
)


def _redact_key_value(match: re.Match[str]) -> str:
    prefix = f"{match.group('key')}{match.group('keyquote')}{match.group('sep')}"
    value_quote = match.group("valuequote")
    if value_quote:
        return f"{prefix}{value_quote}[REDACTED]{value_quote}"
    return f"{prefix}[REDACTED]"


def scrub_text(text: str) -> str:
    """Return text with secrets replaced by safe markers.

    The functions is idempotent: scrubbing an already scrubbed string does
    not change it.
    """
    if not text:
        return text

    cleaned = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    cleaned = _AUTHORIZATION_LINE_RE.sub(r"\g<prefix>[REDACTED]", cleaned)
    cleaned = _CONNECTION_STRING_RE.sub(r"\g<scheme>[REDACTED]@", cleaned)
    cleaned = _AUTH_TOKEN_RE.sub(r"\g<scheme> [REDACTED]", cleaned)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _KNOWN_TOKEN_RE.sub("[REDACTED_TOKEN]", cleaned)
    cleaned = _SECRET_KEY_VALUE_RE.sub(_redact_key_value, cleaned)
    return cleaned


def scrub_env(source: Mapping[str, str], allowlist: Iterable[str]) -> dict[str, str]:
    """Copy only allowlisted environment variables.

    Keys whose names look sensitive are dropped even if an allowlist includes
    them by mistake.
    """
    allowed = set(allowlist)
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        if key not in allowed:
            continue
        if _SENSITIVE_ENV_NAME_RE.search(key):
            continue
        cleaned[key] = value
    return cleaned


def sandbox_environment() -> dict[str, str]:
    """Build the complete environment for a local sandboxed process.

    The host environment is never passed through wholesale. On Windows, a few
    non-secret OS variables are needed for the interpreter and process cleanup.
    """
    env = dict(SAFE_ENV)
    if os.name == "nt":
        env.update(scrub_env(os.environ, _WINDOWS_OS_ENV_KEYS))
        env["HOME"] = env.get("TEMP") or tempfile.gettempdir()
        env["TMPDIR"] = env.get("TEMP") or tempfile.gettempdir()
    return env
