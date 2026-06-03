"""Output renderers: colored terminal, Markdown, or JSON."""
from __future__ import annotations

import json

from .models import Finding, Policy, Severity

try:
    from colorama import Fore, Style, just_fix_windows_console
    just_fix_windows_console()
    _COLOR = {
        Severity.CRITICAL: Fore.RED + Style.BRIGHT,
        Severity.HIGH: Fore.RED,
        Severity.MEDIUM: Fore.YELLOW,
        Severity.INFO: Fore.CYAN,
    }
    _RESET = Style.RESET_ALL
except Exception:                       # colorama optional; degrade gracefully
    _COLOR = {s: "" for s in Severity}
    _RESET = ""


_LINE = "─" * 63


def _counts(findings: list[Finding]) -> str:
    by = {s: 0 for s in Severity}
    for f in findings:
        by[f.severity] += 1
    parts = [
        f"{by[Severity.CRITICAL]} critical",
        f"{by[Severity.HIGH]} high",
        f"{by[Severity.MEDIUM]} medium",
        f"{by[Severity.INFO]} info",
    ]
    return "  ".join(parts)


def _render_terminal(policy: Policy, findings: list[Finding], source: str) -> str:
    lines = [
        f"firewall-config-auditor — {source} ({policy.vendor})",
        _LINE,
    ]
    if not findings:
        lines.append("No findings. 🎉")
    for f in findings:
        color = _COLOR.get(f.severity, "")
        tag = f"[{f.severity.label.upper()}]".ljust(11)
        lines.append(f"{color}{tag}{_RESET} {f.check_id}  "
                     f'Rule "{f.rule_name}": {f.message}')
    lines.append(_LINE)
    lines.append(f"{len(findings)} findings  |  {_counts(findings)}")
    return "\n".join(lines)


def _render_markdown(policy: Policy, findings: list[Finding], source: str) -> str:
    lines = [
        f"# Firewall audit — `{source}`",
        "",
        f"**Vendor:** {policy.vendor}  ",
        f"**Findings:** {len(findings)} ({_counts(findings)})",
        "",
        "| Severity | ID | Rule | Finding |",
        "|----------|----|------|---------|",
    ]
    for f in findings:
        lines.append(f"| {f.severity.label} | {f.check_id} | "
                     f"`{f.rule_name}` | {f.message} |")
    if not findings:
        lines.append("| — | — | — | No findings |")
    return "\n".join(lines) + "\n"


def _render_json(policy: Policy, findings: list[Finding], source: str) -> str:
    payload = {
        "source": source,
        "vendor": policy.vendor,
        "summary": {s.label.lower(): sum(1 for f in findings if f.severity == s)
                    for s in Severity},
        "findings": [
            {
                "id": f.check_id,
                "severity": f.severity.label,
                "rule": f.rule_name,
                "message": f.message,
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2)


_RENDERERS = {
    "terminal": _render_terminal,
    "markdown": _render_markdown,
    "json": _render_json,
}


def render(fmt: str, policy: Policy, findings: list[Finding], source: str) -> str:
    return _RENDERERS[fmt](policy, findings, source)
