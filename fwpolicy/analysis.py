"""Static findings for an ordered firewall policy.

Each finding names the rule ids involved and says what to check. Findings are review prompts: whether a rule is wrong
depends on intent that the policy file does not record.
"""
from __future__ import annotations

from collections import Counter

from .rules import ANY_NET, Rule, covers, overlaps

ADMIN_PORTS = {22: "ssh", 23: "telnet", 445: "smb", 3389: "rdp", 5900: "vnc", 1433: "mssql", 3306: "mysql", 5432: "postgres"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _finding(kind: str, severity: str, rules: list[str], message: str, action: str) -> dict:
    return {"kind": kind, "severity": severity, "rules": rules, "message": message, "recommendation": action}


def _is_catch_all(r: Rule) -> bool:
    return r.src == "any" and r.dst == "any" and r.proto == "any" and r.dport == "any"


def _exposed_admin_ports(r: Rule) -> list[str]:
    if r.proto not in ("tcp", "any") or r.src_net != ANY_NET:
        return []
    lo, hi = r.ports
    return [f"{port}/{name}" for port, name in ADMIN_PORTS.items() if lo <= port <= hi]


def analyse(rules: list[Rule]) -> dict:
    enabled = [r for r in rules if r.enabled]
    findings: list[dict] = []

    for r in rules:
        if not r.enabled:
            findings.append(_finding("disabled_rule", "info", [r.id],
                                     f"{r.id} is disabled and has no effect.",
                                     "Delete it or document why it is kept."))

    # shadowing and redundancy: an earlier enabled rule covers this one, so it never decides a packet
    for i, b in enumerate(enabled):
        for a in enabled[:i]:
            if covers(a, b):
                if a.action != b.action:
                    findings.append(_finding("shadowed_conflict", "high", [a.id, b.id],
                                             f"{b.id} ({b.action}) can never match: {a.id} ({a.action}) comes first and covers it.",
                                             "Move the rule up, narrow the earlier rule, or delete the dead one."))
                else:
                    findings.append(_finding("redundant", "low", [a.id, b.id],
                                             f"{b.id} is redundant: {a.id} already allows the same traffic.",
                                             "Delete the redundant rule to keep the policy short."))
                break

    # partial overlap with different actions: order decides, and the reviewer should confirm intent
    for i, b in enumerate(enabled):
        if _is_catch_all(b):
            continue  # a final catch-all always overlaps earlier rules; that is the intended pattern
        for a in enabled[:i]:
            if a.action != b.action and overlaps(a, b) and not covers(a, b):
                findings.append(_finding("overlap_conflict", "medium", [a.id, b.id],
                                         f"{a.id} ({a.action}) and later {b.id} ({b.action}) overlap; for shared traffic {a.id} wins.",
                                         "Confirm the intended winner; split the ranges so each packet has one obvious rule."))

    for r in enabled:
        if r.action != "allow":
            continue
        if r.src == "any" and r.dst == "any" and r.proto == "any" and r.dport == "any":
            findings.append(_finding("any_any_allow", "critical", [r.id],
                                     f"{r.id} allows every protocol, port, source and destination.",
                                     "Replace with specific allow rules; keep only what the business needs."))
        exposed = _exposed_admin_ports(r)
        if exposed:
            findings.append(_finding("admin_exposed", "high", [r.id],
                                     f"{r.id} allows administrative ports {', '.join(exposed)} from any source.",
                                     "Restrict the source to a management network or a bastion address."))
        elif r.src == "any" and r.dport == "any":
            findings.append(_finding("broad_allow", "medium", [r.id],
                                     f"{r.id} allows any port from any source.",
                                     "Narrow the source or the destination port."))

    deny_all = [r for r in enabled if r.action == "deny" and _is_catch_all(r)]
    if not deny_all:
        findings.append(_finding("no_explicit_default_deny", "low", [],
                                 "The policy has no explicit deny-all rule; unmatched traffic relies on the implicit default.",
                                 "Add an explicit final deny rule and log it, so the default is visible in the file."))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["kind"], f["rules"]))
    for n, f in enumerate(findings, 1):
        f["id"] = f"FP-{n:03d}"

    counts = Counter(f["severity"] for f in findings)
    return {"rules": len(rules), "enabled": len(enabled), "findings": findings,
            "counts": {k: counts.get(k, 0) for k in SEVERITY_ORDER}}
