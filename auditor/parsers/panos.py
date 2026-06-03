"""Parser for Palo Alto PAN-OS configuration exports (XML).

Reads the security rulebase plus address / service objects and normalises
everything into the vendor-neutral model. Uses only the standard library.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from ..models import Policy, Rule, Service


def _members(entry: ET.Element, tag: str) -> list[str]:
    """Return the text of every <tag><member>...</member></tag> child."""
    return [m.text.strip() for m in entry.findall(f"{tag}/member") if m.text]


def _parse_addresses(root: ET.Element) -> set[str]:
    names: set[str] = set()
    for addr in root.findall(".//address/entry"):
        name = addr.get("name")
        if name:
            names.add(name)
    return names


def _parse_services(root: ET.Element) -> dict[str, Service]:
    services: dict[str, Service] = {}
    for svc in root.findall(".//service/entry"):
        name = svc.get("name")
        if not name:
            continue
        protocol, low, high = None, None, None
        for proto in ("tcp", "udp"):
            port_el = svc.find(f"protocol/{proto}/port")
            if port_el is not None and port_el.text:
                protocol = proto
                low, high = _port_range(port_el.text)
                break
        services[name] = Service(name, protocol, low, high)
    return services


def _port_range(text: str) -> tuple[int | None, int | None]:
    """Turn '8080' or '1-65535' or '80,443' into a (low, high) span."""
    text = text.strip()
    if "-" in text:
        lo, hi = text.split("-", 1)
        return int(lo), int(hi)
    if "," in text:
        ports = [int(p) for p in text.split(",")]
        return min(ports), max(ports)
    return int(text), int(text)


def parse(path: str) -> Policy:
    tree = ET.parse(path)
    root = tree.getroot()

    policy = Policy(vendor="Palo Alto PAN-OS")
    policy.address_objects = _parse_addresses(root)
    policy.service_objects = _parse_services(root)

    for order, entry in enumerate(root.findall(".//security/rules/entry")):
        action = (entry.findtext("action") or "allow").strip().lower()
        action = "allow" if action == "allow" else "deny"

        rule = Rule(
            name=entry.get("name", f"rule-{order}"),
            action=action,
            order=order,
            src_zones=_members(entry, "from"),
            dst_zones=_members(entry, "to"),
            src_addrs=_members(entry, "source"),
            dst_addrs=_members(entry, "destination"),
            services=_members(entry, "service"),
            # PAN logs at session end; "no" means logging is off.
            log_enabled=(entry.findtext("log-end") or "yes").strip().lower() != "no",
            disabled=(entry.findtext("disabled") or "no").strip().lower() == "yes",
        )
        policy.rules.append(rule)

    return policy
