# rbac-abac-engine

**An access-control policy engine that implements both Role-Based (RBAC) and Attribute-Based (ABAC) authorization with a small JSON policy DSL, deny-overrides, and a human-readable explanation trace for every decision.**

## Why this project

Access control is the control that fails most often and most quietly — broken object-level authorization sits at the top of the OWASP API Security list. Across my **GRC work** (mapping ISO 27001 A.5/A.8 and NIST 800-53 AC-family controls) and my **access-control research**, I kept meeting the same gap: teams can name their roles but cannot *explain* why a given request was allowed or denied. This engine makes the decision auditable. It combines classic RBAC (roles, permissions, inheritance) with ABAC rules (attribute conditions over subject/resource/action/context), resolves conflicts with **deny-overrides**, and returns a full trace so every ALLOW/DENY is defensible in an audit.

## Features

- **RBAC**: subjects → roles → permissions, with transitive **role inheritance** and `*` / `resource:*` wildcards.
- **ABAC**: a JSON rule DSL over `subject` / `resource` / `action` / `context` attributes.
- **Condition DSL**: `all` / `any` / `not` combinators; operators `eq, ne, gt, gte, lt, lte, in, nin, contains, exists`; `@path` operands for **relationship-based** rules (e.g. `resource.owner == subject.id`).
- **Deny-overrides** combining algorithm — an explicit deny always beats any allow or RBAC grant.
- **Default deny** — nothing is permitted unless a rule or permission grants it.
- **Explanation trace** on every `Decision`, plus `to_dict()` for logging.
- Accepts subjects/resources as **policy IDs or inline dicts**.
- Bundled sample policy + a 12-case unit-test suite.
- **No third-party dependencies.**

## Tech stack

Python 3.8+ standard library (`json`, `dataclasses`, `argparse`, `unittest`).

## Installation

```bash
git clone https://github.com/arpitgupta369/rbac-abac-engine.git
cd rbac-abac-engine
pip install -r requirements.txt   # no-op: stdlib only
```

## Usage

Run the demo scenarios:

```bash
python engine.py --demo
```

Expected output (abridged):

```text
[3] Owner writes their own doc (ABAC allow rule)
    request: subject=carol action=write resource=document#d3 context={'hour': 10}
    ALLOW: allowed by ABAC rule 'allow-owner-full-access'
      trace:
        - subject 'carol' roles=['employee'] (effective: ['employee'])
        - ABAC rule 'allow-owner-full-access' matched -> ALLOW (owner may read/write)
        - RBAC: no role grants 'document:write'

[4] Manager writes after hours (ABAC deny-overrides RBAC)
    request: subject=bob action=write resource=document#d4 context={'hour': 20}
    DENY: denied by ABAC rule 'deny-outside-business-hours-writes' (deny-overrides)
```

Use it as a library:

```python
from engine import PolicyEngine

engine = PolicyEngine.from_file("policies/sample_policy.json")

decision = engine.authorize(
    subject="carol",
    action="write",
    resource={"type": "document", "id": "d3", "owner": "carol"},
    context={"hour": 10},
)

print(decision.allowed)   # True
print(decision.reason)    # allowed by ABAC rule 'allow-owner-full-access'
print(decision.explain()) # full ALLOW/DENY trace
```

Run the tests:

```bash
python -m unittest test_engine -v
```

## Policy format (DSL)

```jsonc
{
  "roles": {
    "employee": { "permissions": ["document:read"] },
    "manager":  { "inherits": ["employee"], "permissions": ["document:write"] },
    "admin":    { "inherits": ["manager"],  "permissions": ["*"] }
  },
  "subjects": {
    "carol": { "roles": ["employee"], "attributes": { "department": "finance", "clearance": 2 } }
  },
  "abac_rules": [
    {
      "id": "allow-owner-full-access",
      "effect": "allow",
      "resources": ["document"],
      "actions": ["read", "write"],
      "condition": { "resource.owner": { "eq": "@subject.id" } }
    },
    {
      "id": "deny-insufficient-clearance",
      "effect": "deny",
      "condition": { "subject.clearance": { "lt": "@resource.classification" } }
    }
  ]
}
```

**Evaluation order** (deny-overrides):

1. Evaluate applicable ABAC rules. If any `deny` matches → **DENY**.
2. Else if RBAC grants `resource:action` **or** an ABAC `allow` matched → **ALLOW**.
3. Else → **DENY** (default deny).

## Project structure

```
rbac-abac-engine/
├── engine.py                    # PolicyEngine, Decision, condition DSL, --demo
├── test_engine.py               # 12 unit tests (RBAC, ABAC, DSL, dict subjects)
├── policies/
│   └── sample_policy.json       # roles + subjects + ABAC rules
├── requirements.txt             # (empty — stdlib only)
├── .gitignore
└── LICENSE
```

## Disclaimer

For **educational and authorised use only**. This is a reference implementation to teach RBAC/ABAC concepts and produce explainable decisions; harden, review and test it (policy validation, caching, performance) before using it as a production authorization service.

---

Built by **Arpit Gupta** — [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/) · [GitHub](https://github.com/arpitgupta369)
