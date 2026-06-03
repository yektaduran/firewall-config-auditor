"""Vendor-neutral data model.

Both the Palo Alto and FortiGate parsers normalise their config into these
objects, so every check is written once and runs against any vendor.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Ordered so findings can be compared and filtered with `>=`."""
    INFO = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3

    @classmethod
    def from_name(cls, name: str) -> "Severity":
        return cls[name.upper()]

    @property
    def label(self) -> str:
        return self.name.capitalize()


@dataclass
class Service:
    """A resolved service: a name plus (optionally) protocol and port range."""
    name: str
    protocol: str | None = None        # "tcp" / "udp" / "icmp"
    port_low: int | None = None
    port_high: int | None = None

    @property
    def is_any(self) -> bool:
        return self.name.lower() in {"any", "all", "application-default"}


@dataclass
class Rule:
    """A single firewall policy rule, vendor-independent."""
    name: str
    action: str                        # normalised to "allow" or "deny"
    order: int = 0
    src_zones: list[str] = field(default_factory=list)
    dst_zones: list[str] = field(default_factory=list)
    src_addrs: list[str] = field(default_factory=list)
    dst_addrs: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    log_enabled: bool = True
    disabled: bool = False

    @property
    def is_permit(self) -> bool:
        return self.action == "allow"


@dataclass
class Finding:
    """One detected problem, ready to be reported."""
    check_id: str
    severity: Severity
    rule_name: str
    message: str


@dataclass
class Policy:
    """The full parsed config: rules plus the objects they reference."""
    vendor: str = ""
    rules: list[Rule] = field(default_factory=list)
    address_objects: set[str] = field(default_factory=set)
    service_objects: dict[str, Service] = field(default_factory=dict)
