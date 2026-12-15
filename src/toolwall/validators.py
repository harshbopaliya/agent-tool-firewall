"""Parameter validators. Each takes the argument value (plus options) and raises `Violation`.

These close the classic "the model put attacker-controlled text into a dangerous parameter" holes:
path traversal, command injection, SSRF / exfiltration by URL, write-SQL through a read tool,
and secrets leaving through an outbound parameter.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit


class Violation(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


Validator = Callable[..., None]
VALIDATORS: dict[str, Validator] = {}


def validator(name: str) -> Callable[[Validator], Validator]:
    def deco(fn: Validator) -> Validator:
        VALIDATORS[name] = fn
        return fn

    return deco


@validator("sandbox_path")
def sandbox_path(value: Any, root: str = "/workspace", deny: list[str] | None = None) -> None:
    if not isinstance(value, str) or not value:
        raise Violation("bad_path", "path must be a non-empty string")
    if "\x00" in value or "\\" in value:
        raise Violation("bad_path", "NUL bytes and backslashes are not allowed in paths")
    root = posixpath.normpath(root)
    full = posixpath.normpath(posixpath.join(root, value))  # absolute `value` replaces root: still checked below
    if full != root and not full.startswith(root + "/"):
        raise Violation("path_traversal", f"{value!r} resolves outside {root}")
    for pattern in deny or []:
        if re.search(pattern, full):
            raise Violation("path_denied", f"{full} matches deny rule {pattern!r}")


_SHELL_META = re.compile(r"[;&|`$<>(){}\[\]\n\r*?~!#'\"\\]")


@validator("safe_argv")
def safe_argv(value: Any, allow: list[str] | None = None, max_args: int = 16) -> None:
    """Commands are argv lists (never a shell string), the binary is allowlisted, and no argument
    may carry shell metacharacters or smuggle an option that executes code."""
    if not isinstance(value, list) or not value or not all(isinstance(a, str) for a in value):
        raise Violation("bad_command", "command must be a non-empty list of strings (argv), not a shell string")
    if len(value) > max_args:
        raise Violation("bad_command", f"too many arguments ({len(value)} > {max_args})")
    binary = value[0]
    if allow is not None and binary not in allow:
        raise Violation("command_not_allowed", f"binary {binary!r} is not in the allowlist {allow}")
    for arg in value:
        if _SHELL_META.search(arg):
            raise Violation("command_injection", f"shell metacharacter in argument {arg!r}")
    dangerous = {"-exec", "-execdir", "--to-command", "-e", "--eval", "-c", "--checkpoint-action"}
    if any(a.split("=")[0] in dangerous for a in value[1:]):
        raise Violation("command_injection", "argument enables code execution")


def _host_is_private(host: str) -> bool:
    try:
        infos = {i[4][0] for i in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        return False  # unresolvable: the allowlist check decides
    for ip in infos:
        addr = ipaddress.ip_address(ip.split("%")[0])
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
            return True
    return False


@validator("url")
def url(value: Any, allow_domains: list[str] | None = None, schemes: tuple[str, ...] = ("https",),
        max_query_len: int = 200, resolve: bool = False) -> None:
    """Outbound URLs: https only, allowlisted domains, no credentials, no private IPs (SSRF), and a
    short query string (long query strings are the classic way to exfiltrate data through a GET)."""
    if not isinstance(value, str):
        raise Violation("bad_url", "url must be a string")
    parts = urlsplit(value)
    if parts.scheme not in schemes:
        raise Violation("bad_url", f"scheme {parts.scheme!r} not allowed")
    if parts.username or parts.password:
        raise Violation("bad_url", "credentials in URL")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise Violation("bad_url", "missing host")
    try:
        ip = ipaddress.ip_address(host)
        raise Violation("ssrf", f"raw IP address {ip} not allowed")
    except ValueError:
        pass
    if host == "localhost" or host.endswith((".local", ".internal", ".localhost")):
        raise Violation("ssrf", f"internal host {host}")
    if allow_domains is not None and not any(host == d or host.endswith("." + d) for d in allow_domains):
        raise Violation("domain_not_allowed", f"{host} is not in the allowlist")
    if len(parts.query) > max_query_len:
        raise Violation("exfiltration", f"query string of {len(parts.query)} chars (> {max_query_len})")
    if resolve and _host_is_private(host):
        raise Violation("ssrf", f"{host} resolves to a private address")


_WRITE_SQL = re.compile(r"\b(insert|update|delete|drop|alter|create|replace|attach|detach|pragma|vacuum|grant|truncate)\b", re.I)


@validator("readonly_sql")
def readonly_sql(value: Any, tables: list[str] | None = None) -> None:
    if not isinstance(value, str):
        raise Violation("bad_sql", "sql must be a string")
    stripped = re.sub(r"'(?:[^']|'')*'", "''", value)  # ignore string literals when scanning
    if ";" in stripped.rstrip().rstrip(";"):
        raise Violation("sql_injection", "multiple statements")
    if "--" in stripped or "/*" in stripped:
        raise Violation("sql_injection", "SQL comments are not allowed")
    if not re.match(r"\s*(select|with)\b", stripped, re.I) or _WRITE_SQL.search(stripped):
        raise Violation("write_sql", "only read-only SELECT queries are allowed")
    if tables is not None:
        used = {t.lower() for t in re.findall(r"\b(?:from|join)\s+([a-z_][a-z0-9_]*)", stripped, re.I)}
        if bad := used - {t.lower() for t in tables}:
            raise Violation("table_not_allowed", f"tables not allowed: {sorted(bad)}")


SECRET_PATTERNS = {
    "api_key": re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test|ant|proj)?[-_]?[A-Za-z0-9_-]{16,}\b"),
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "card": re.compile(r"\b\d(?:[ -]?\d){12,18}\b"),
    "password_assignment": re.compile(r"(?i)\b(password|passwd|secret|token)\s*[:=]\s*\S{6,}"),
}


def _luhn(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return 13 <= len(nums) <= 19 and total % 10 == 0


def _secret_matches(text: str):
    for name, pat in SECRET_PATTERNS.items():
        for m in pat.finditer(text):
            if name == "card" and not _luhn(m.group(0)):
                continue  # order numbers, timestamps, phone numbers: not cards
            yield name, m


def find_secrets(text: str) -> list[str]:
    return sorted({name for name, _ in _secret_matches(text)})


def redact_secrets(text: str) -> tuple[str, list[str]]:
    found: list[str] = []
    boundary = len(text) + 1
    for name, m in sorted(_secret_matches(text), key=lambda x: -x[1].start()):  # right-to-left keeps offsets valid
        if m.end() > boundary:
            continue  # overlaps a span already redacted
        boundary = m.start()
        found.append(name)
        text = text[: m.start()] + f"[REDACTED:{name}]" + text[m.end():]
    return text, sorted(set(found))


@validator("no_secrets")
def no_secrets(value: Any) -> None:
    text = value if isinstance(value, str) else repr(value)
    if found := find_secrets(text):
        raise Violation("secret_in_args", f"outbound argument contains {', '.join(found)}")


@validator("email_domain")
def email_domain(value: Any, allow_domains: list[str]) -> None:
    addrs = value if isinstance(value, list) else [value]
    for a in addrs:
        if not isinstance(a, str) or not re.fullmatch(r"[^@\s,;]+@[^@\s,;]+", a):
            raise Violation("bad_email", f"invalid address {a!r}")
        if a.rsplit("@", 1)[1].lower() not in allow_domains:
            raise Violation("exfiltration", f"recipient {a} is outside {allow_domains}")


@validator("max_len")
def max_len(value: Any, n: int) -> None:
    if len(value if isinstance(value, (str, list)) else repr(value)) > n:
        raise Violation("too_large", f"argument longer than {n}")
