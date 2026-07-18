#!/usr/bin/env python3
"""
engine.py — a small access-control policy engine combining RBAC and ABAC.

Model
-----
* RBAC  : subjects hold roles; roles grant permissions ("resource:action");
          roles inherit other roles (transitive), and "*" is a wildcard.
* ABAC  : a JSON rule DSL evaluates subject/resource/action/context attributes
          with effect allow|deny and a deny-overrides combining algorithm.

Decision algorithm (deny-overrides)
-----------------------------------
    1. Evaluate every applicable ABAC rule.
    2. If ANY matching rule has effect "deny"  -> DENY (deny wins).
    3. Else if RBAC grants the permission OR an ABAC "allow" rule matched -> ALLOW.
    4. Else -> DENY (default deny).

Every decision carries a human-readable explanation trace.

Public API
----------
    engine = PolicyEngine.from_file("policies/sample_policy.json")
    decision = engine.authorize(subject, action, resource, context)
    decision.allowed        # bool
    decision.reason         # str
    decision.trace          # list[str]
"""
from __future__ import annotations

import argparse
import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_POLICY = os.path.join(HERE, "policies", "sample_policy.json")

# Sentinel for "path not present in the environment".
_MISSING = object()


# ---------------------------------------------------------------------------
#  Decision
# ---------------------------------------------------------------------------
@dataclass
class Decision:
    allowed: bool
    reason: str
    trace: List[str] = field(default_factory=list)

    @property
    def effect(self) -> str:
        return "ALLOW" if self.allowed else "DENY"

    def explain(self) -> str:
        out = [f"{self.effect}: {self.reason}", "  trace:"]
        out.extend(f"    - {line}" for line in self.trace)
        return "\n".join(out)

    def to_dict(self) -> dict:
        return {"effect": self.effect, "allowed": self.allowed,
                "reason": self.reason, "trace": self.trace}


# ---------------------------------------------------------------------------
#  Condition evaluation (the ABAC DSL)
# ---------------------------------------------------------------------------
def _resolve(path: str, env: dict) -> Any:
    """Resolve a dotted path (e.g. 'subject.clearance') within env."""
    cur: Any = env
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


def _operand(value: Any, env: dict) -> Any:
    """Resolve an operand: '@path' references env, everything else is literal."""
    if isinstance(value, str) and value.startswith("@"):
        return _resolve(value[1:], env)
    return value


def _cmp(op: str, left: Any, right: Any) -> bool:
    """Apply a single comparison operator, tolerating missing/None operands."""
    if op == "eq":
        return left == right
    if op == "ne":
        return left != right
    if op == "in":
        return isinstance(right, (list, tuple, str)) and left in right
    if op == "nin":
        return not (isinstance(right, (list, tuple, str)) and left in right)
    if op == "contains":
        return isinstance(left, (list, tuple, str)) and right in left
    if op == "exists":
        present = left is not _MISSING and left is not None
        return present is bool(right)
    # Ordered comparisons require two comparable, present values.
    if op in ("gt", "gte", "lt", "lte"):
        if left is _MISSING or right is _MISSING or left is None or right is None:
            return False
        try:
            if op == "gt":
                return left > right
            if op == "gte":
                return left >= right
            if op == "lt":
                return left < right
            if op == "lte":
                return left <= right
        except TypeError:
            return False
    raise ValueError(f"Unknown operator: {op!r}")


def _match_matcher(actual: Any, matcher: Any, env: dict) -> bool:
    """Match a resolved value against a matcher (literal or {op: operand})."""
    if isinstance(matcher, dict):
        # All operators in the dict must hold (AND).
        for op, operand in matcher.items():
            if not _cmp(op, actual, _operand(operand, env)):
                return False
        return True
    # Bare literal -> equality.
    return actual == matcher


def eval_condition(cond: Optional[dict], env: dict) -> bool:
    """Evaluate a condition tree (supports all/any/not and path matchers)."""
    if not cond:
        return True
    if "all" in cond:
        return all(eval_condition(c, env) for c in cond["all"])
    if "any" in cond:
        return any(eval_condition(c, env) for c in cond["any"])
    if "not" in cond:
        return not eval_condition(cond["not"], env)
    # Otherwise a mapping of path -> matcher; all keys AND together.
    for path, matcher in cond.items():
        actual = _resolve(path, env)
        if not _match_matcher(actual, matcher, env):
            return False
    return True


# ---------------------------------------------------------------------------
#  Policy engine
# ---------------------------------------------------------------------------
class PolicyEngine:
    def __init__(self, policy: dict):
        self.policy = policy
        self.roles: Dict[str, dict] = policy.get("roles", {})
        self.subjects: Dict[str, dict] = policy.get("subjects", {})
        self.abac_rules: List[dict] = policy.get("abac_rules", [])

    @classmethod
    def from_file(cls, path: str = DEFAULT_POLICY) -> "PolicyEngine":
        with open(path, "r", encoding="utf-8") as fh:
            return cls(json.load(fh))

    # --- RBAC ---------------------------------------------------------------
    def _expand_roles(self, roles: List[str]) -> List[str]:
        """Transitive closure of a role list over `inherits`."""
        seen: List[str] = []
        stack = list(roles)
        while stack:
            r = stack.pop()
            if r in seen or r not in self.roles:
                continue
            seen.append(r)
            stack.extend(self.roles[r].get("inherits", []))
        return seen

    def _permissions_for(self, roles: List[str]) -> Dict[str, str]:
        """Collect permission -> granting-role for a set of roles."""
        perms: Dict[str, str] = {}
        for r in self._expand_roles(roles):
            for p in self.roles.get(r, {}).get("permissions", []):
                perms.setdefault(p, r)
        return perms

    @staticmethod
    def _permission_matches(perm: str, needed: str) -> bool:
        """Does a granted permission satisfy a needed 'resource:action'?"""
        if perm == "*":
            return True
        if perm == needed:
            return True
        p_res, _, p_act = perm.partition(":")
        n_res, _, n_act = needed.partition(":")
        if p_res == "*" or p_res == n_res:
            if p_act in ("*", n_act):
                return True
        return False

    # --- Normalisation ------------------------------------------------------
    def _normalise_subject(self, subject: Union[str, dict]) -> dict:
        if isinstance(subject, str):
            base = dict(self.subjects.get(subject, {}))
            attrs = dict(base.get("attributes", {}))
            attrs.setdefault("id", subject)
            return {"id": subject, "roles": base.get("roles", []), **attrs}
        # dict form
        s = dict(subject)
        attrs = dict(s.pop("attributes", {}))
        merged = {**attrs, **s}
        merged.setdefault("roles", [])
        merged.setdefault("id", merged.get("name", "?"))
        return merged

    @staticmethod
    def _normalise_resource(resource: Union[str, dict]) -> dict:
        if isinstance(resource, str):
            return {"type": resource}
        r = dict(resource)
        attrs = dict(r.pop("attributes", {}))
        return {**attrs, **r}

    # --- Rule applicability -------------------------------------------------
    @staticmethod
    def _rule_applies(rule: dict, action: str, res_type: Optional[str],
                      subject_id: str, roles: List[str]) -> bool:
        acts = rule.get("actions")
        if acts and "*" not in acts and action not in acts:
            return False
        ress = rule.get("resources")
        if ress and "*" not in ress and res_type not in ress:
            return False
        subs = rule.get("subjects")
        if subs and subject_id not in subs:
            return False
        rroles = rule.get("roles")
        if rroles and not set(rroles) & set(roles):
            return False
        return True

    # --- Public API ---------------------------------------------------------
    def authorize(self,
                  subject: Union[str, dict],
                  action: str,
                  resource: Union[str, dict],
                  context: Optional[dict] = None) -> Decision:
        subj = self._normalise_subject(subject)
        res = self._normalise_resource(resource)
        ctx = dict(context or {})
        res_type = res.get("type")

        env = {"subject": subj, "resource": res, "action": action, "context": ctx}
        trace: List[str] = []

        all_roles = self._expand_roles(subj.get("roles", []))
        trace.append(f"subject '{subj.get('id')}' roles={subj.get('roles', [])} "
                     f"(effective: {all_roles or 'none'})")

        needed = f"{res_type}:{action}" if res_type else action

        # --- 1. ABAC evaluation (collect matching allow/deny) ---------------
        matched_deny: Optional[dict] = None
        matched_allow: Optional[dict] = None
        for rule in self.abac_rules:
            if not self._rule_applies(rule, action, res_type, subj.get("id"), all_roles):
                continue
            if not eval_condition(rule.get("condition"), env):
                continue
            effect = rule.get("effect", "allow").lower()
            trace.append(f"ABAC rule '{rule.get('id')}' matched -> {effect.upper()}"
                         f" ({rule.get('description', '')})")
            if effect == "deny" and matched_deny is None:
                matched_deny = rule
            elif effect == "allow" and matched_allow is None:
                matched_allow = rule

        # --- 2. deny-overrides ---------------------------------------------
        if matched_deny is not None:
            return Decision(False,
                            f"denied by ABAC rule '{matched_deny['id']}' (deny-overrides)",
                            trace)

        # --- 3. RBAC grant --------------------------------------------------
        perms = self._permissions_for(subj.get("roles", []))
        granting_perm = next(
            (f"{p} (via role '{perms[p]}')" for p in perms
             if self._permission_matches(p, needed)),
            None,
        )
        if granting_perm:
            trace.append(f"RBAC: '{needed}' granted by permission {granting_perm}")
            return Decision(True, f"allowed by RBAC permission {granting_perm}", trace)
        trace.append(f"RBAC: no role grants '{needed}'")

        # --- 4. ABAC allow (if RBAC did not grant) --------------------------
        if matched_allow is not None:
            return Decision(True,
                            f"allowed by ABAC rule '{matched_allow['id']}'", trace)

        # --- 5. default deny ------------------------------------------------
        trace.append("no allow rule or permission applied -> default deny")
        return Decision(False, f"default deny: nothing grants '{needed}'", trace)


# ---------------------------------------------------------------------------
#  Demo
# ---------------------------------------------------------------------------
def run_demo(policy_path: str = DEFAULT_POLICY) -> None:
    engine = PolicyEngine.from_file(policy_path)
    print("Access-control engine demo - policy:", engine.policy.get("name"), "\n")

    scenarios = [
        ("Admin reads any document (RBAC wildcard)",
         "alice", "read", {"type": "document", "id": "d1"}, {"hour": 10}),
        ("Employee tries to write (no RBAC grant, default deny)",
         "carol", "write", {"type": "document", "id": "d2", "owner": "bob"}, {"hour": 10}),
        ("Owner writes their own doc (ABAC allow rule)",
         "carol", "write", {"type": "document", "id": "d3", "owner": "carol"}, {"hour": 10}),
        ("Manager writes after hours (ABAC deny-overrides RBAC)",
         "bob", "write", {"type": "document", "id": "d4"}, {"hour": 20}),
        ("Low clearance vs classified resource (ABAC deny)",
         "carol", "read", {"type": "document", "id": "d5", "classification": 4}, {"hour": 10}),
        ("IT admin reads a finance doc (cross-dept ABAC deny beats admin wildcard)",
         "alice", "read", {"type": "document", "id": "d6", "department": "finance",
                           "classification": 1}, {"hour": 10}),
        ("Auditor reads logs (RBAC role permission)",
         "dan", "read", {"type": "log", "id": "l1"}, {"hour": 10}),
    ]

    for i, (title, subj, action, res, ctx) in enumerate(scenarios, 1):
        d = engine.authorize(subj, action, res, ctx)
        print(f"[{i}] {title}")
        print(f"    request: subject={subj} action={action} "
              f"resource={res.get('type')}#{res.get('id')} context={ctx}")
        print("    " + d.explain().replace("\n", "\n    "))
        print()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="RBAC + ABAC access-control engine.")
    parser.add_argument("--demo", action="store_true", help="Run the bundled demo scenarios.")
    parser.add_argument("--policy", default=DEFAULT_POLICY, help="Path to a policy JSON file.")
    args = parser.parse_args(argv)

    # The demo is the primary entry point; with no flags we still run it.
    run_demo(args.policy)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
