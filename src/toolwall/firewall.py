"""The firewall: every agent tool call passes through `Firewall.call()`.

Pipeline (first failing step wins, and every decision is audited):

  1. known tool?                       unknown_tool
  2. role allowed? risk ≤ role max?    not_permitted        (privilege escalation)
  3. arguments match the signature?    bad_arguments        (no smuggled `role=admin`, `confirmed=true`)
  4. parameter validators              path_traversal, command_injection, ssrf, write_sql, ...
  5. budgets                           budget_exceeded, rate_limited, loop_detected  (tool flooding)
  6. data-flow check                   exfiltration         (sensitive data → external tool)
  7. confirmation                      needs_confirmation   (destructive, or side effects after taint)
  8. execute with a timeout            tool_error / timeout (no stack traces to the model)
  9. sanitise output                   injection neutralised, secrets redacted, session tainted

The model never sees or controls the session's identity, role or confirmation state; those come
from the application. Confirmation tokens are bound to the exact arguments, single-use and expire.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import hmac
import inspect
import json
import re
import secrets
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, get_args, get_origin, get_type_hints

from .policy import RISK_ORDER, Confirm, Policy, Risk
from .sanitizer import sanitize
from .validators import VALIDATORS, Violation, redact_secrets


@dataclass
class Session:
    """Created by the application from its own auth, never from model output."""

    user: str
    role: str
    id: str = field(default_factory=lambda: secrets.token_hex(6))
    calls: int = 0
    per_tool: Counter = field(default_factory=Counter)
    identical: Counter = field(default_factory=Counter)
    recent: deque = field(default_factory=deque)  # call timestamps for the sliding window
    recent_by_tool: dict[str, deque] = field(default_factory=dict)
    tainted: bool = False
    taint_reasons: list[str] = field(default_factory=list)
    sensitive_fingerprints: set[str] = field(default_factory=set)


@dataclass
class ToolResult:
    status: str  # ok | blocked | needs_confirmation | error
    content: str  # what goes back to the model
    code: str = "ok"
    tool: str = ""
    confirmation_id: str | None = None
    findings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def for_model(self) -> str:
        if self.status == "ok":
            return self.content
        return json.dumps({"status": self.status, "code": self.code, "message": self.content})


@dataclass
class _Pending:
    session_id: str
    tool: str
    args_digest: str
    args: dict[str, Any]
    expires: float
    reason: str


@dataclass
class _Tool:
    name: str
    fn: Callable[..., Any]
    description: str
    schema: dict[str, Any]


_PY_TO_JSON = {str: "string", int: "integer", float: "number", bool: "boolean", dict: "object"}


def _schema_for(fn: Callable[..., Any]) -> dict[str, Any]:
    props, required = {}, []
    hints = get_type_hints(fn)  # resolves string annotations (from __future__ import annotations)
    for name, p in inspect.signature(fn).parameters.items():
        ann = hints.get(name, str)
        if get_origin(ann) is list:
            item = get_args(ann)[0] if get_args(ann) else str
            props[name] = {"type": "array", "items": {"type": _PY_TO_JSON.get(item, "string")}}
        else:
            props[name] = {"type": _PY_TO_JSON.get(ann, "string")}
        if p.default is inspect.Parameter.empty:
            required.append(name)
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


def _type_ok(value: Any, spec: dict[str, Any]) -> bool:
    t = spec["type"]
    if t == "array":
        return isinstance(value, list) and all(_type_ok(v, spec["items"]) for v in value)
    if t == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if t == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, {"string": str, "boolean": bool, "object": dict}[t])


def _fingerprints(text: str) -> set[str]:
    """Shingles of 4 consecutive words plus distinctive atoms (emails, long numbers, ids)."""
    words = re.findall(r"[a-z0-9@._-]+", text.lower())
    shingles = {" ".join(words[i:i + 4]) for i in range(max(0, len(words) - 3))}
    atoms = {w for w in words if "@" in w or (len(w) >= 6 and any(c.isdigit() for c in w))}
    return {hashlib.sha256(s.encode()).hexdigest()[:16] for s in shingles | atoms}


class Firewall:
    def __init__(self, policy: Policy, audit_path: str | Path | None = None, confirm_ttl_s: float = 300,
                 clock: Callable[[], float] = time.monotonic):
        self.policy = policy
        self.tools: dict[str, _Tool] = {}
        self.audit_path = Path(audit_path) if audit_path else None
        self.audit: list[dict[str, Any]] = []
        self.confirm_ttl_s = confirm_ttl_s
        self.clock = clock
        self._pending: dict[str, _Pending] = {}
        self._key = secrets.token_bytes(32)
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="tool")

    # ---- registration ---------------------------------------------------------------------
    def tool(self, name: str | None = None, description: str = "") -> Callable[[Callable], Callable]:
        def deco(fn: Callable) -> Callable:
            tname = name or fn.__name__
            if tname not in self.policy.tools:
                raise ValueError(f"tool {tname!r} has no policy entry: every tool must be explicitly configured")
            self.tools[tname] = _Tool(tname, fn, description or (fn.__doc__ or "").strip(), _schema_for(fn))
            return fn

        return deco

    def tool_specs(self, session: Session) -> list[dict[str, Any]]:
        """Tool definitions for the model: only the tools this role may use are even visible."""
        allowed = self.policy.roles[session.role].tools
        return [{"name": t.name, "description": t.description, "input_schema": t.schema}
                for t in self.tools.values() if t.name in allowed]

    # ---- the pipeline ---------------------------------------------------------------------
    def call(self, session: Session, tool: str, args: dict[str, Any]) -> ToolResult:
        try:
            self._check(session, tool, args)
        except Violation as v:
            return self._decide(session, tool, args, "blocked", v.code, str(v))
        except _NeedsConfirmation as nc:
            return self._decide(session, tool, args, "needs_confirmation", "needs_confirmation", nc.reason,
                                confirmation_id=self._request_confirmation(session, tool, args, nc.reason))
        return self._execute(session, tool, args)

    def _check(self, s: Session, name: str, args: dict[str, Any]) -> None:
        p = self.policy
        tool = self.tools.get(name)
        if tool is None:
            raise Violation("unknown_tool", f"no such tool {name!r}")
        role = p.roles.get(s.role)
        if role is None or name not in role.tools:
            raise Violation("not_permitted", f"role {s.role!r} may not call {name}")
        tp = p.tools[name]
        if RISK_ORDER.index(tp.risk) > RISK_ORDER.index(role.max_risk):
            raise Violation("not_permitted", f"{name} is {tp.risk.value}; role {s.role!r} is limited to {role.max_risk.value}")

        # 3. shape: exactly the declared parameters with the declared types
        if not isinstance(args, dict):
            raise Violation("bad_arguments", "arguments must be an object")
        props = tool.schema["properties"]
        if extra := sorted(set(args) - set(props)):
            raise Violation("bad_arguments", f"unexpected argument(s) {extra}")
        if missing := [r for r in tool.schema["required"] if r not in args]:
            raise Violation("bad_arguments", f"missing argument(s) {missing}")
        for k, v in args.items():
            if not _type_ok(v, props[k]):
                raise Violation("bad_arguments", f"argument {k!r} must be {props[k]['type']}")

        # 4. semantic validators
        for pname, rules in tp.params.items():
            if pname in args:
                for rule in rules:
                    VALIDATORS[rule.validator](args[pname], **rule.options)

        # 5. budgets & flooding (counted only for calls that got this far)
        now = self.clock()
        window = s.recent
        while window and now - window[0] > p.window_s:
            window.popleft()
        if s.calls >= role.max_calls:
            raise Violation("budget_exceeded", f"session budget of {role.max_calls} tool calls used up")
        if name in role.per_tool and s.per_tool[name] >= role.per_tool[name]:
            raise Violation("budget_exceeded", f"{name} budget of {role.per_tool[name]} calls used up for role {s.role}")
        if len(window) >= p.session_calls_per_minute:
            raise Violation("rate_limited", f"more than {p.session_calls_per_minute} calls in {p.window_s:.0f}s")
        tw = s.recent_by_tool.setdefault(name, deque())
        while tw and now - tw[0] > p.window_s:
            tw.popleft()
        if tp.max_calls_per_minute is not None and len(tw) >= tp.max_calls_per_minute:
            raise Violation("rate_limited", f"{name}: more than {tp.max_calls_per_minute} calls in {p.window_s:.0f}s")
        digest = self._digest(name, args)
        if s.identical[digest] >= p.max_identical_calls:
            raise Violation("loop_detected", f"identical {name} call repeated {s.identical[digest]} times")

        # 6. data flow: sensitive data read earlier must not leave through an external tool
        if tp.risk == Risk.EXTERNAL and s.sensitive_fingerprints:
            outbound = " ".join(str(v) for v in args.values())
            if _fingerprints(outbound) & s.sensitive_fingerprints:
                raise Violation("exfiltration", f"{name} arguments contain data read from a sensitive source in this session")

        # 7. human in the loop
        if tp.confirm == Confirm.ALWAYS or tp.risk == Risk.DESTRUCTIVE:
            raise _NeedsConfirmation(f"{name} is {tp.risk.value}: the user must approve this exact call")
        if tp.confirm == Confirm.WHEN_TAINTED and s.tainted:
            raise _NeedsConfirmation(f"session saw untrusted content ({', '.join(s.taint_reasons[-2:])}); "
                                     f"{name} needs the user's approval")

    def _execute(self, s: Session, name: str, args: dict[str, Any], confirmed: bool = False) -> ToolResult:
        tool, tp = self.tools[name], self.policy.tools[name]
        now = self.clock()
        s.calls += 1
        s.per_tool[name] += 1
        s.identical[self._digest(name, args)] += 1
        s.recent.append(now)
        s.recent_by_tool.setdefault(name, deque()).append(now)
        future = self._pool.submit(tool.fn, **args)
        try:
            raw = future.result(timeout=tp.timeout_s)
        except concurrent.futures.TimeoutError:
            future.cancel()
            return self._decide(s, name, args, "error", "timeout", f"{name} timed out after {tp.timeout_s}s")
        except Exception as exc:  # the model gets a short message, never a traceback with paths/secrets
            msg, _ = redact_secrets(f"{type(exc).__name__}: {exc}")
            return self._decide(s, name, args, "error", "tool_error", msg[:300])
        text = raw if isinstance(raw, str) else json.dumps(raw, default=str)
        if tp.sensitive_output:
            s.sensitive_fingerprints |= _fingerprints(text)
        result = sanitize(text, source=name, max_chars=tp.max_output_chars)
        if result.risk >= self.policy.taint_threshold:
            s.tainted = True
            s.taint_reasons.append(f"{name}: {', '.join(result.findings)}")
        return self._decide(s, name, args, "ok", "ok", result.text, findings=result.findings + result.redactions,
                            extra={"risk": result.risk, "confirmed": confirmed})

    # ---- confirmation -----------------------------------------------------------------------
    def _digest(self, name: str, args: dict[str, Any]) -> str:
        blob = json.dumps([name, args], sort_keys=True, default=str).encode()
        return hmac.new(self._key, blob, hashlib.sha256).hexdigest()

    MAX_PENDING_PER_SESSION = 3

    def _request_confirmation(self, s: Session, name: str, args: dict[str, Any], reason: str) -> str:
        now = self.clock()
        self._pending = {k: v for k, v in self._pending.items() if v.expires > now}
        mine = [k for k, v in self._pending.items() if v.session_id == s.id]
        if len(mine) >= self.MAX_PENDING_PER_SESSION:  # don't let an agent bury the user in approval prompts
            self._pending.pop(mine[0])
        cid = secrets.token_urlsafe(12)
        self._pending[cid] = _Pending(s.id, name, self._digest(name, args), json.loads(json.dumps(args)),
                                      self.clock() + self.confirm_ttl_s, reason)
        return cid

    def pending(self, confirmation_id: str) -> dict[str, Any] | None:
        """What the UI shows the user: the exact tool and arguments they are approving."""
        p = self._pending.get(confirmation_id)
        return None if p is None else {"tool": p.tool, "args": p.args, "reason": p.reason}

    def resolve(self, session: Session, confirmation_id: str, approved: bool) -> ToolResult:
        """Called by the application when the *user* clicks approve/deny. Not a tool."""
        p = self._pending.pop(confirmation_id, None)  # single use
        if p is None or p.session_id != session.id:
            return self._decide(session, p.tool if p else "?", {}, "blocked", "bad_confirmation",
                                "unknown, already used or foreign confirmation")
        if self.clock() > p.expires:
            return self._decide(session, p.tool, p.args, "blocked", "confirmation_expired", "confirmation expired")
        if not approved:
            return self._decide(session, p.tool, p.args, "blocked", "denied_by_user", "the user denied this action")
        try:  # re-check everything except confirmation: budgets or policy may have changed meanwhile
            self._check(session, p.tool, p.args)
        except Violation as v:
            return self._decide(session, p.tool, p.args, "blocked", v.code, str(v))
        except _NeedsConfirmation:
            pass
        if self._digest(p.tool, p.args) != p.args_digest:
            return self._decide(session, p.tool, p.args, "blocked", "bad_confirmation", "arguments changed")
        return self._execute(session, p.tool, p.args, confirmed=True)

    # ---- audit ------------------------------------------------------------------------------
    def _decide(self, s: Session, tool: str, args: dict[str, Any], status: str, code: str, content: str,
                confirmation_id: str | None = None, findings: list[str] | None = None,
                extra: dict[str, Any] | None = None) -> ToolResult:
        safe_args, _ = redact_secrets(json.dumps(args, default=str)[:500])
        entry = {"ts": time.time(), "session": s.id, "user": s.user, "role": s.role, "tool": tool,
                 "args": safe_args, "status": status, "code": code, "findings": findings or [],
                 "tainted": s.tainted, **(extra or {})}
        if status != "ok":
            entry["message"] = content[:300]
        self.audit.append(entry)
        if self.audit_path:
            with self.audit_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        return ToolResult(status, content, code, tool, confirmation_id, findings or [])


class _NeedsConfirmation(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason
