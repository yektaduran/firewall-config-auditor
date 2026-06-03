"""The check engine: FW001–FW008.

Each check is a small function that takes the parsed Policy and yields
Findings. `run_all_checks` runs them in order and returns a flat list.
"""
from __future__ import annotations

from .models import Finding, Policy, Rule, Service, Severity

# --- domain knowledge -------------------------------------------------------

UNTRUSTED_ZONES = {
    "untrust", "untrusted", "internet", "wan", "wan1", "wan2", "outside", "public",
}
MGMT_ZONES = {"mgmt", "management", "mgt", "admin"}

# Minimal built-in service map so common names resolve to a port/protocol
# even when they are not defined as custom objects.
BUILTIN_SERVICES: dict[str, Service] = {
    "ssh": Service("ssh", "tcp", 22, 22),
    "telnet": Service("telnet", "tcp", 23, 23),
    "http": Service("http", "tcp", 80, 80),
    "service-http": Service("service-http", "tcp", 80, 80),
    "https": Service("https", "tcp", 443, 443),
    "service-https": Service("service-https", "tcp", 443, 443),
    "snmp": Service("snmp", "udp", 161, 161),
    "dns": Service("dns", "udp", 53, 53),
}

BROAD_RANGE_THRESHOLD = 1024     # ports spanning more than this are "broad"


def _is_any(values: list[str]) -> bool:
    return any(v.lower() in {"any", "all"} for v in values)


def _zone_match(zones: list[str], wanted: set[str]) -> bool:
    return any(z.lower() in wanted for z in zones)


def resolve_service(name: str, policy: Policy) -> Service:
    """Resolve a service reference to a Service (custom > built-in > unknown)."""
    if name.lower() in {"any", "all", "application-default"}:
        return Service(name)
    # custom objects, case-insensitively
    for obj_name, svc in policy.service_objects.items():
        if obj_name.lower() == name.lower():
            return svc
    builtin = BUILTIN_SERVICES.get(name.lower())
    return builtin if builtin else Service(name)


def _insecure_protocol(svc: Service) -> str | None:
    """Return a label if the service uses a cleartext/legacy mgmt protocol."""
    low = svc.name.lower()
    if "telnet" in low or svc.port_low == 23:
        return "Telnet"
    if low in {"http", "service-http"} or (svc.port_low == 80 and "https" not in low):
        return "HTTP (cleartext)"
    if "snmp" in low and "v3" not in low:
        return "SNMP (verify v1/v2c)"
    return None


# --- individual checks ------------------------------------------------------

def check_any_any(policy: Policy) -> list[Finding]:
    """FW001 — permit rule with any source AND any destination."""
    out = []
    for r in policy.rules:
        if r.disabled or not r.is_permit:
            continue
        if _is_any(r.src_addrs) and _is_any(r.dst_addrs):
            svc = ", ".join(r.services) or "any"
            out.append(Finding(
                "FW001", Severity.CRITICAL, r.name,
                f'any -> any (service: {svc}, action: allow)',
            ))
    return out


def check_logging_disabled(policy: Policy) -> list[Finding]:
    """FW002 — permit rule with logging turned off."""
    return [
        Finding("FW002", Severity.HIGH, r.name, "logging disabled on a permit rule")
        for r in policy.rules
        if not r.disabled and r.is_permit and not r.log_enabled
    ]


def check_mgmt_from_untrusted(policy: Policy) -> list[Finding]:
    """FW003 — management zone reachable from an untrusted source zone."""
    out = []
    for r in policy.rules:
        if r.disabled or not r.is_permit:
            continue
        if _zone_match(r.src_zones, UNTRUSTED_ZONES) and _zone_match(r.dst_zones, MGMT_ZONES):
            src = "/".join(r.src_zones) or "?"
            dst = "/".join(r.dst_zones) or "?"
            svc = ", ".join(r.services) or "any"
            out.append(Finding(
                "FW003", Severity.HIGH, r.name,
                f"{svc} to mgmt zone '{dst}' from untrusted '{src}'",
            ))
    return out


def check_insecure_mgmt(policy: Policy) -> list[Finding]:
    """FW004 — permit rule using an insecure management protocol."""
    out = []
    for r in policy.rules:
        if r.disabled or not r.is_permit:
            continue
        for s in r.services:
            label = _insecure_protocol(resolve_service(s, policy))
            if label:
                out.append(Finding(
                    "FW004", Severity.HIGH, r.name,
                    f"insecure management protocol in use: {label}",
                ))
                break
    return out


def check_broad_service(policy: Policy) -> list[Finding]:
    """FW005 — permit rule allowing an overly broad port range."""
    out = []
    for r in policy.rules:
        if r.disabled or not r.is_permit:
            continue
        for s in r.services:
            svc = resolve_service(s, policy)
            if svc.port_low is not None and svc.port_high is not None:
                if (svc.port_high - svc.port_low) > BROAD_RANGE_THRESHOLD:
                    out.append(Finding(
                        "FW005", Severity.MEDIUM, r.name,
                        f"overly broad service '{svc.name}' "
                        f"({svc.port_low}-{svc.port_high})",
                    ))
                    break
    return out


def _covers(a: Rule, b: Rule) -> bool:
    """True if rule `a` matches at least every packet rule `b` matches."""
    def dim(av: list[str], bv: list[str]) -> bool:
        if _is_any(av):
            return True
        if _is_any(bv):           # b is broader than a on this dimension
            return False
        return {x.lower() for x in bv} <= {x.lower() for x in av}

    return all((
        dim(a.src_zones, b.src_zones),
        dim(a.dst_zones, b.dst_zones),
        dim(a.src_addrs, b.src_addrs),
        dim(a.dst_addrs, b.dst_addrs),
        dim(a.services, b.services),
    ))


def check_shadowed(policy: Policy) -> list[Finding]:
    """FW006 — a rule fully covered by an earlier, enabled rule (never hit)."""
    out = []
    rules = sorted(policy.rules, key=lambda r: r.order)
    for i, later in enumerate(rules):
        if later.disabled:
            continue
        for earlier in rules[:i]:
            if earlier.disabled:
                continue
            if _covers(earlier, later):
                out.append(Finding(
                    "FW006", Severity.MEDIUM, later.name,
                    f'shadowed by earlier rule "{earlier.name}"',
                ))
                break
    return out


def check_disabled_rules(policy: Policy) -> list[Finding]:
    """FW007 — disabled rule left sitting in the active policy."""
    return [
        Finding("FW007", Severity.MEDIUM, r.name, "disabled rule left in the active policy")
        for r in policy.rules
        if r.disabled
    ]


def check_unused_objects(policy: Policy) -> list[Finding]:
    """FW008 — address/service objects defined but never referenced."""
    used_addr: set[str] = set()
    used_svc: set[str] = set()
    for r in policy.rules:
        used_addr.update(a.lower() for a in r.src_addrs + r.dst_addrs)
        used_svc.update(s.lower() for s in r.services)

    out = []
    for name in sorted(policy.address_objects):
        if name.lower() not in used_addr:
            out.append(Finding("FW008", Severity.INFO, name, "unused address object"))
    for name in sorted(policy.service_objects):
        if name.lower() not in used_svc:
            out.append(Finding("FW008", Severity.INFO, name, "unused service object"))
    return out


CHECKS = (
    check_any_any,
    check_logging_disabled,
    check_mgmt_from_untrusted,
    check_insecure_mgmt,
    check_broad_service,
    check_shadowed,
    check_disabled_rules,
    check_unused_objects,
)


def run_all_checks(policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(policy))
    # Stable, useful ordering: severity first, then check id.
    findings.sort(key=lambda f: (-f.severity, f.check_id))
    return findings
