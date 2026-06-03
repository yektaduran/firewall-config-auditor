# firewall-config-auditor

A Python tool that parses firewall configuration exports and flags risky rules,
weak settings, and policy hygiene problems — so security reviews stop being a
manual scroll through thousands of lines of config.

Built for security engineers who audit multi-vendor estates and want a fast,
repeatable, CI-friendly check instead of eyeballing rulebases.

## Why

Most real-world firewall problems are not exotic — they are `any/any` rules,
permit rules with no logging, unused objects, overly broad service ranges, and
management planes exposed to untrusted zones. This tool surfaces those
automatically and produces a prioritized report you can hand to a change board.

## Features

- Parses exported configurations for **Palo Alto PAN-OS** (XML / set-format) and
  **Fortinet FortiGate** (`show full-configuration`)
- Flags common misconfigurations and ranks them by severity (Critical / High /
  Medium / Info)
- Detects shadowed and redundant rules
- Reports rules with logging disabled
- Highlights management/admin access from untrusted sources
- Outputs to **terminal**, **Markdown**, or **JSON** (for SIEM/ticketing ingestion)
- Zero external services — runs fully offline against a config file

## Checks performed

| ID    | Severity | Check                                                        |
|-------|----------|--------------------------------------------------------------|
| FW001 | Critical | `any` source **and** `any` destination on a permit rule      |
| FW002 | High     | Permit rule with logging disabled                            |
| FW003 | High     | Management/admin service reachable from an untrusted zone    |
| FW004 | High     | Insecure management protocols enabled (Telnet, HTTP, SNMPv1) |
| FW005 | Medium   | Overly broad service/port range (e.g. `1-65535`)             |
| FW006 | Medium   | Shadowed or fully redundant rule                             |
| FW007 | Medium   | Disabled rule left in the active policy                      |
| FW008 | Info     | Unused address / service objects                             |

## Installation

```bash
git clone https://github.com/yektaduran/firewall-config-auditor.git
cd firewall-config-auditor
pip install -r requirements.txt
```

Requires Python 3.10+.

## Usage

```bash
# Audit a Palo Alto export, print a colored report to the terminal
python audit.py --vendor panos --input configs/fw01.xml

# Audit a FortiGate config and write a Markdown report
python audit.py --vendor fortigate --input configs/fgt-edge.conf \
    --format markdown --output reports/fgt-edge.md

# Emit JSON for ingestion into a SIEM or ticketing pipeline
python audit.py --vendor panos --input configs/fw01.xml --format json \
    --min-severity high
```

### Example output

```
firewall-config-auditor — fw01.xml (Palo Alto PAN-OS)
───────────────────────────────────────────────────────
[CRITICAL] FW001  Rule "temp-allow-all": any -> any (service: any, action: allow)
[HIGH]     FW002  Rule "guest-out": logging disabled on a permit rule
[HIGH]     FW003  Rule "mgmt-access": SSH to mgmt zone from "untrust"
[MEDIUM]   FW006  Rule "legacy-web" is shadowed by "web-inbound"
───────────────────────────────────────────────────────
4 findings  |  1 critical  1 high (… )  2 medium   exit code: 2
```

The tool exits non-zero when findings at or above `--min-severity` are present,
so it can gate a pipeline.

## Roadmap

- [ ] Cisco ASA / Firepower parser
- [ ] Check Point export support
- [ ] Rule-base diff between two config snapshots
- [ ] Optional mapping of findings to CIS / ISO 27001 controls
- [ ] GitHub Action wrapper

## Disclaimer

This is a hygiene/linting aid, not a substitute for a full security review.
Always validate findings against your environment before making changes.

## License

MIT
