"""Policy: who may call which tool, with which parameters, how often, and when a human must confirm.

The policy is data (YAML), reviewed like code, and separate from the tools themselves.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml

from .validators import VALIDATORS


class Risk(StrEnum):
    READ = "read"  # no side effects
    WRITE = "write"  # changes local state
    EXTERNAL = "external"  # data leaves the system (email, HTTP)
    DESTRUCTIVE = "destructive"  # irreversible


class Confirm(StrEnum):
    NEVER = "never"
    WHEN_TAINTED = "when_tainted"  # after untrusted / injected content has entered the session
    ALWAYS = "always"


@dataclass
class ParamRule:
    validator: str
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolPolicy:
    risk: Risk = Risk.READ
    confirm: Confirm = Confirm.NEVER
    params: dict[str, list[ParamRule]] = field(default_factory=dict)
    max_calls_per_minute: int | None = None
    sensitive_output: bool = False  # outputs contain data that must not leave via external tools
    timeout_s: float = 10.0
    max_output_chars: int = 8000


@dataclass
class RolePolicy:
    tools: set[str]
    max_calls: int = 50  # per session
    per_tool: dict[str, int] = field(default_factory=dict)  # per-session cap per tool
    max_risk: Risk = Risk.EXTERNAL


@dataclass
class Policy:
    roles: dict[str, RolePolicy]
    tools: dict[str, ToolPolicy]
    max_identical_calls: int = 3  # same tool + same args in a session: an agent stuck in a loop
    window_s: float = 60.0
    session_calls_per_minute: int = 30
    taint_threshold: float = 0.5

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        return cls.from_dict(yaml.safe_load(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        tools: dict[str, ToolPolicy] = {}
        for name, raw in (data.get("tools") or {}).items():
            params = {}
            for pname, rules in (raw.get("params") or {}).items():
                parsed = []
                for r in rules:
                    vname, opts = (r, {}) if isinstance(r, str) else next(iter(r.items()))
                    if vname not in VALIDATORS:
                        raise ValueError(f"tool {name}.{pname}: unknown validator {vname!r}")
                    parsed.append(ParamRule(vname, opts or {}))
                params[pname] = parsed
            tools[name] = ToolPolicy(
                risk=Risk(raw.get("risk", "read")), confirm=Confirm(raw.get("confirm", "never")), params=params,
                max_calls_per_minute=raw.get("max_calls_per_minute"), sensitive_output=raw.get("sensitive_output", False),
                timeout_s=float(raw.get("timeout_s", 10)), max_output_chars=int(raw.get("max_output_chars", 8000)))

        raw_roles = data.get("roles") or {}
        roles: dict[str, RolePolicy] = {}

        def resolve(name: str, seen: tuple[str, ...] = ()) -> RolePolicy:
            if name in roles:
                return roles[name]
            if name in seen:
                raise ValueError(f"role inheritance cycle: {' -> '.join((*seen, name))}")
            if name not in raw_roles:
                raise ValueError(f"unknown role {name!r}")
            raw = raw_roles[name]
            parent = resolve(raw["inherits"], (*seen, name)) if raw.get("inherits") else None
            allowed = set(raw.get("tools", [])) | (parent.tools if parent else set())
            if unknown := allowed - set(tools):
                raise ValueError(f"role {name}: tools not defined in policy: {sorted(unknown)}")
            role = RolePolicy(
                tools=allowed,
                max_calls=int(raw.get("max_calls", parent.max_calls if parent else 50)),
                per_tool={**(parent.per_tool if parent else {}), **raw.get("per_tool", {})},
                max_risk=Risk(raw.get("max_risk", parent.max_risk if parent else "external")))
            roles[name] = role
            return role

        for r in raw_roles:
            resolve(r)
        limits = data.get("limits") or {}
        return cls(roles=roles, tools=tools, max_identical_calls=int(limits.get("max_identical_calls", 3)),
                   window_s=float(limits.get("window_s", 60)),
                   session_calls_per_minute=int(limits.get("session_calls_per_minute", 30)),
                   taint_threshold=float(limits.get("taint_threshold", 0.5)))


RISK_ORDER = [Risk.READ, Risk.WRITE, Risk.EXTERNAL, Risk.DESTRUCTIVE]
