"""Vendor parsers. `get_parser(vendor)` returns the matching parse function."""
from __future__ import annotations

from collections.abc import Callable

from ..models import Policy
from . import fortigate, panos

_PARSERS: dict[str, Callable[[str], Policy]] = {
    "panos": panos.parse,
    "fortigate": fortigate.parse,
}


def get_parser(vendor: str) -> Callable[[str], Policy]:
    try:
        return _PARSERS[vendor.lower()]
    except KeyError:
        supported = ", ".join(sorted(_PARSERS))
        raise ValueError(f"Unsupported vendor '{vendor}'. Supported: {supported}")
