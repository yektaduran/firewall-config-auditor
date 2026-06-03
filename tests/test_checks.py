"""Tests for the check engine, independent of any parser.

Run with:  python -m pytest        (or)   python tests/test_checks.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from auditor.checks import run_all_checks
from auditor.models import Policy, Rule, Service


def _ids(findings) -> set[str]:
    return {f.check_id for f in findings}


def test_any_any_permit_is_critical():
    p = Policy(rules=[Rule("allow-all", "allow",
                           src_addrs=["any"], dst_addrs=["any"], services=["any"])])
    assert "FW001" in _ids(run_all_checks(p))


def test_deny_any_any_is_not_flagged():
    p = Policy(rules=[Rule("deny-all", "deny",
                           src_addrs=["any"], dst_addrs=["any"], services=["any"])])
    assert "FW001" not in _ids(run_all_checks(p))


def test_logging_disabled_on_permit():
    p = Policy(rules=[Rule("r", "allow", src_addrs=["x"], dst_addrs=["y"],
                           services=["ssh"], log_enabled=False)])
    assert "FW002" in _ids(run_all_checks(p))


def test_mgmt_from_untrusted():
    p = Policy(rules=[Rule("mgmt", "allow", src_zones=["untrust"], dst_zones=["mgmt"],
                           src_addrs=["any"], dst_addrs=["fw"], services=["ssh"])])
    assert "FW003" in _ids(run_all_checks(p))


def test_insecure_protocol_telnet():
    p = Policy(rules=[Rule("t", "allow", src_addrs=["a"], dst_addrs=["b"],
                           services=["telnet"])])
    assert "FW004" in _ids(run_all_checks(p))


def test_broad_port_range():
    p = Policy(
        rules=[Rule("b", "allow", src_addrs=["a"], dst_addrs=["b"], services=["WIDE"])],
        service_objects={"WIDE": Service("WIDE", "tcp", 1, 65535)},
    )
    assert "FW005" in _ids(run_all_checks(p))


def test_shadowed_rule():
    p = Policy(rules=[
        Rule("broad", "allow", order=0, src_addrs=["any"], dst_addrs=["web"],
             services=["https"]),
        Rule("narrow", "allow", order=1, src_addrs=["10.0.0.1"], dst_addrs=["web"],
             services=["https"]),
    ])
    findings = run_all_checks(p)
    assert any(f.check_id == "FW006" and f.rule_name == "narrow" for f in findings)


def test_disabled_rule_flagged():
    p = Policy(rules=[Rule("old", "allow", disabled=True,
                           src_addrs=["a"], dst_addrs=["b"], services=["ssh"])])
    assert "FW007" in _ids(run_all_checks(p))


def test_unused_object():
    p = Policy(
        rules=[Rule("r", "allow", src_addrs=["used"], dst_addrs=["any"], services=["ssh"])],
        address_objects={"used", "orphan"},
    )
    findings = run_all_checks(p)
    assert any(f.check_id == "FW008" and f.rule_name == "orphan" for f in findings)


if __name__ == "__main__":
    funcs = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in funcs:
        try:
            fn()
            print(f"PASS  {fn.__name__}")
        except AssertionError:
            failed += 1
            print(f"FAIL  {fn.__name__}")
    print(f"\n{len(funcs) - failed}/{len(funcs)} passed")
    sys.exit(1 if failed else 0)
