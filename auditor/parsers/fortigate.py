"""Parser for FortiGate `show full-configuration` output.

A small state machine walks the indented `config / edit / next / end` blocks
and normalises firewall policies and address/service objects into the model.
"""
from __future__ import annotations

import shlex

from ..models import Policy, Rule, Service


def parse(path: str) -> Policy:
    policy = Policy(vendor="Fortinet FortiGate")

    section: str | None = None        # e.g. "firewall policy"
    current: dict | None = None        # accumulator for the active edit block
    order = 0

    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                tokens = shlex.split(line)
            except ValueError:
                tokens = line.split()
            if not tokens:
                continue

            head = tokens[0]

            if head == "config":
                section = " ".join(tokens[1:]).lower()
            elif head == "end":
                section = None
            elif head == "edit" and section:
                current = {"_edit": tokens[1] if len(tokens) > 1 else ""}
            elif head == "next" and current is not None:
                _flush(policy, section, current, order)
                if section == "firewall policy":
                    order += 1
                current = None
            elif head == "set" and current is not None and len(tokens) >= 2:
                current[tokens[1]] = tokens[2:]      # values, quotes already stripped

    return policy


def _flush(policy: Policy, section: str | None, block: dict, order: int) -> None:
    edit = block.get("_edit", f"item-{order}")

    if section == "firewall address":
        policy.address_objects.add(edit)
        return

    if section == "firewall service custom":
        protocol, low, high = None, None, None
        for proto, key in (("tcp", "tcp-portrange"), ("udp", "udp-portrange")):
            if block.get(key):
                protocol = proto
                low, high = _port_range(block[key][0])
                break
        policy.service_objects[edit] = Service(edit, protocol, low, high)
        return

    if section == "firewall policy":
        action = (block.get("action", ["deny"])[0]).lower()
        action = "allow" if action == "accept" else "deny"
        log = block.get("logtraffic", ["all"])[0].lower()
        status = block.get("status", ["enable"])[0].lower()
        name = block["name"][0] if block.get("name") else edit

        policy.rules.append(Rule(
            name=name,
            action=action,
            order=order,
            src_zones=block.get("srcintf", []),
            dst_zones=block.get("dstintf", []),
            src_addrs=block.get("srcaddr", []),
            dst_addrs=block.get("dstaddr", []),
            services=block.get("service", []),
            log_enabled=(log != "disable"),
            disabled=(status == "disable"),
        ))


def _port_range(text: str) -> tuple[int | None, int | None]:
    text = text.strip()
    if "-" in text:
        lo, hi = text.split("-", 1)
        return int(lo), int(hi)
    return int(text), int(text)
