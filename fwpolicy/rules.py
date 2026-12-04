"""Firewall rule model: validation, ordered first-match evaluation and interval helpers.

A policy is an ordered list. Evaluation is first-match-wins, and a policy with no matching rule is default-deny
(reported as a finding when the policy has no explicit catch-all). Only IPv4 and TCP/UDP/ICMP/any are modelled.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

PROTOCOLS = ("any", "tcp", "udp", "icmp")
ACTIONS = ("allow", "deny")
MAX_RULES = 2000
ANY_NET = ipaddress.ip_network("0.0.0.0/0")
PORT_MIN, PORT_MAX = 0, 65535


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    action: str
    proto: str = "any"
    src: str = "any"
    dst: str = "any"
    dport: str = "any"          # "any", "443", or "1000-2000"
    enabled: bool = True
    comment: str = ""

    # parsed forms, set by parse()
    src_net: ipaddress.IPv4Network = field(default=ANY_NET, compare=False, repr=False)
    dst_net: ipaddress.IPv4Network = field(default=ANY_NET, compare=False, repr=False)
    ports: tuple[int, int] = field(default=(PORT_MIN, PORT_MAX), compare=False, repr=False)


def _net(value: str, label: str, rid: str) -> ipaddress.IPv4Network:
    if value == "any":
        return ANY_NET
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise PolicyError(f"{rid}: {label} must be 'any' or an IPv4 CIDR, got {value!r}")
    if net.version != 4:
        raise PolicyError(f"{rid}: {label} must be IPv4")
    return net


def _ports(value: str, proto: str, rid: str) -> tuple[int, int]:
    if value == "any":
        return (PORT_MIN, PORT_MAX)
    if proto in ("any", "icmp"):
        raise PolicyError(f"{rid}: a port cannot be set for proto {proto!r}")
    try:
        if "-" in value:
            lo, hi = (int(x) for x in value.split("-", 1))
        else:
            lo = hi = int(value)
    except ValueError:
        raise PolicyError(f"{rid}: port must be 'any', a number or a range")
    if not (1 <= lo <= hi <= 65535):
        raise PolicyError(f"{rid}: port range must satisfy 1 <= low <= high <= 65535")
    return (lo, hi)


def parse(data: dict) -> list[Rule]:
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise PolicyError("policy JSON needs a 'rules' list")
    raw = data["rules"]
    if len(raw) > MAX_RULES:
        raise PolicyError(f"policy limited to {MAX_RULES} rules")
    rules: list[Rule] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise PolicyError("each rule must be an object")
        rid = str(item.get("id", ""))
        if not rid or len(rid) > 40 or rid in seen:
            raise PolicyError(f"rule id missing, too long or duplicated: {rid!r}")
        seen.add(rid)
        action = str(item.get("action", "")).lower()
        proto = str(item.get("proto", "any")).lower()
        if action not in ACTIONS:
            raise PolicyError(f"{rid}: action must be allow or deny")
        if proto not in PROTOCOLS:
            raise PolicyError(f"{rid}: proto must be one of {PROTOCOLS}")
        src = str(item.get("src", "any"))
        dst = str(item.get("dst", "any"))
        dport = str(item.get("dport", "any"))
        comment = str(item.get("comment", ""))[:200]
        rule = Rule(id=rid, action=action, proto=proto, src=src, dst=dst, dport=dport,
                    enabled=bool(item.get("enabled", True)), comment=comment,
                    src_net=_net(src, "src", rid), dst_net=_net(dst, "dst", rid),
                    ports=_ports(dport, proto, rid))
        rules.append(rule)
    return rules


def proto_covers(a: str, b: str) -> bool:
    return a == "any" or a == b


def proto_overlaps(a: str, b: str) -> bool:
    return a == "any" or b == "any" or a == b


def net_covers(a: ipaddress.IPv4Network, b: ipaddress.IPv4Network) -> bool:
    return b.subnet_of(a)


def nets_overlap(a: ipaddress.IPv4Network, b: ipaddress.IPv4Network) -> bool:
    return a.overlaps(b)


def ports_cover(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] <= b[0] and b[1] <= a[1]


def ports_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] <= b[1] and b[0] <= a[1]


def covers(a: Rule, b: Rule) -> bool:
    """True when every packet matched by b is matched by a."""
    return (proto_covers(a.proto, b.proto) and net_covers(a.src_net, b.src_net)
            and net_covers(a.dst_net, b.dst_net) and ports_cover(a.ports, b.ports))


def overlaps(a: Rule, b: Rule) -> bool:
    """True when some packet is matched by both a and b."""
    return (proto_overlaps(a.proto, b.proto) and nets_overlap(a.src_net, b.src_net)
            and nets_overlap(a.dst_net, b.dst_net) and ports_overlap(a.ports, b.ports))


@dataclass(frozen=True)
class Packet:
    proto: str
    src: str
    dst: str
    dport: int | None = None


def match(rule: Rule, pkt: Packet) -> bool:
    if not rule.enabled:
        return False
    if rule.proto != "any" and rule.proto != pkt.proto:
        return False
    try:
        s = ipaddress.ip_address(pkt.src)
        d = ipaddress.ip_address(pkt.dst)
    except ValueError:
        raise PolicyError("packet addresses must be IPv4 addresses")
    if s not in rule.src_net or d not in rule.dst_net:
        return False
    if rule.ports != (PORT_MIN, PORT_MAX):
        if pkt.dport is None or not (rule.ports[0] <= pkt.dport <= rule.ports[1]):
            return False
    return True


def evaluate(rules: list[Rule], pkt: Packet) -> dict:
    """First match wins. Returns the decision and the rule that decided it (None = implicit default deny)."""
    if pkt.proto not in ("tcp", "udp", "icmp"):
        raise PolicyError("packet proto must be tcp, udp or icmp")
    if pkt.proto in ("tcp", "udp") and pkt.dport is None:
        raise PolicyError("tcp and udp packets need a destination port")
    for addr in (pkt.src, pkt.dst):
        try:
            if ipaddress.ip_address(addr).version != 4:
                raise ValueError
        except ValueError:
            raise PolicyError("packet addresses must be IPv4 addresses")
    for r in rules:
        if match(r, pkt):
            return {"decision": r.action, "rule": r.id, "implicit": False}
    return {"decision": "deny", "rule": None, "implicit": True}
