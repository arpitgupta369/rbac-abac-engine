#!/usr/bin/env python3
"""
test_engine.py — unit tests for the RBAC + ABAC engine.

Run:
    python -m unittest test_engine -v
    python test_engine.py
"""
import unittest

from engine import PolicyEngine, eval_condition, Decision


class RBACTests(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine.from_file()

    def test_admin_wildcard_allows_anything(self):
        d = self.engine.authorize("alice", "delete",
                                  {"type": "widget", "id": "w1"}, {"hour": 10})
        self.assertTrue(d.allowed)
        self.assertIn("RBAC", d.reason.upper())

    def test_role_inheritance(self):
        # manager inherits employee -> gets document:read.
        d = self.engine.authorize("bob", "read",
                                  {"type": "document", "id": "d1"}, {"hour": 10})
        self.assertTrue(d.allowed)

    def test_default_deny_when_no_permission(self):
        # employee has no document:write and is not the owner.
        d = self.engine.authorize("carol", "write",
                                  {"type": "document", "id": "d2", "owner": "bob"},
                                  {"hour": 10})
        self.assertFalse(d.allowed)
        self.assertIn("default deny", d.reason)


class ABACTests(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine.from_file()

    def test_deny_overrides_rbac(self):
        # Manager can write during hours, but not after 18:00.
        allow = self.engine.authorize("bob", "write",
                                      {"type": "document", "id": "d3"}, {"hour": 11})
        deny = self.engine.authorize("bob", "write",
                                     {"type": "document", "id": "d3"}, {"hour": 20})
        self.assertTrue(allow.allowed)
        self.assertFalse(deny.allowed)
        self.assertIn("deny-overrides", deny.reason)

    def test_owner_allow_rule(self):
        # Employee (no write perm) may still write a doc they own.
        d = self.engine.authorize("carol", "write",
                                  {"type": "document", "id": "d4", "owner": "carol"},
                                  {"hour": 10})
        self.assertTrue(d.allowed)
        self.assertIn("ABAC", d.reason.upper())

    def test_clearance_deny(self):
        d = self.engine.authorize("carol", "read",
                                  {"type": "document", "id": "d5", "classification": 4},
                                  {"hour": 10})
        self.assertFalse(d.allowed)

    def test_cross_department_finance_deny(self):
        d = self.engine.authorize("bob", "read",
                                  {"type": "document", "id": "d6",
                                   "department": "finance", "classification": 1},
                                  {"hour": 10})
        # bob is finance -> allowed to read finance docs (rule does not match).
        self.assertTrue(d.allowed)

    def test_cross_department_denied_for_outsider(self):
        # alice is IT; but alice is admin (wildcard) AND classification low,
        # so the cross-dept deny rule fires first (deny-overrides).
        d = self.engine.authorize("alice", "read",
                                  {"type": "document", "id": "d7",
                                   "department": "finance", "classification": 1},
                                  {"hour": 10})
        self.assertFalse(d.allowed)


class ConditionDSLTests(unittest.TestCase):
    def test_all_any_not(self):
        env = {"subject": {"clearance": 3}, "context": {"hour": 20}}
        self.assertTrue(eval_condition(
            {"all": [{"subject.clearance": {"gte": 2}}, {"context.hour": {"gt": 18}}]}, env))
        self.assertTrue(eval_condition(
            {"any": [{"subject.clearance": {"gt": 9}}, {"context.hour": {"gt": 18}}]}, env))
        self.assertTrue(eval_condition(
            {"not": {"subject.clearance": {"gt": 9}}}, env))

    def test_reference_operand(self):
        env = {"subject": {"id": "x"}, "resource": {"owner": "x"}}
        self.assertTrue(eval_condition({"resource.owner": {"eq": "@subject.id"}}, env))
        env["resource"]["owner"] = "y"
        self.assertFalse(eval_condition({"resource.owner": {"eq": "@subject.id"}}, env))

    def test_missing_path_ordered_compare_is_false(self):
        env = {"subject": {}}
        self.assertFalse(eval_condition({"subject.clearance": {"lt": 5}}, env))


class DictSubjectTests(unittest.TestCase):
    def test_dict_subject_and_resource(self):
        engine = PolicyEngine.from_file()
        subj = {"id": "eve", "roles": ["manager"], "attributes": {"department": "it", "clearance": 5}}
        d = engine.authorize(subj, "read", {"type": "document", "id": "d1"}, {"hour": 10})
        self.assertIsInstance(d, Decision)
        self.assertTrue(d.allowed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
