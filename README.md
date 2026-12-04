# Firewall Policy Analyser

![Overview](screenshots/overview.png)

A tool that reads an **ordered firewall rule list** and reports static problems: rules that can never match (shadowed), duplicate rules, specific rules that conflict with broader ones, administrative ports exposed to any source, and a policy with no explicit deny-all. It also answers **what-if** questions: which rule decides a given packet, using first-match-wins evaluation.

It analyses a policy file. It does not connect to, read from or change any firewall.

> **Data disclaimer.** The example policy (`samples/policy_example.json`) is synthetic and deliberately imperfect. Addresses are RFC 1918 lab values. Findings describe that file only.

## Problem statement
Firewall rule sets grow by addition. Old rules hide behind new ones, duplicates pile up, and a single "allow any" written for a vendor is never removed. Reviewers reading hundreds of lines miss these. The tool turns the ordering rules into checkable findings, each naming the rules involved.

## Objectives
- Model a policy as an ordered list with strict validation (actions, protocols, IPv4 CIDRs, port ranges, unique IDs, size limits).
- Compute shadowing, redundancy and partial-overlap conflicts from the rule geometry (source, destination, protocol and port intervals), not from text matching.
- Explain each finding with a check to perform.
- Evaluate a single packet with the same first-match logic the findings assume.

## Features
| Area | Detail |
|---|---|
| Model | fields: id, action (allow/deny), proto (any/tcp/udp/icmp), src, dst (IPv4 CIDR or any), dport (number, range or any), enabled, comment; ≤2000 rules |
| Findings | `any_any_allow` (critical); `admin_exposed`, `shadowed_conflict` (high); `broad_allow`, `overlap_conflict` (medium); `redundant`, `no_explicit_default_deny` (low); `disabled_rule` (info) |
| What-if | proto, source, destination, port → decision, deciding rule, or implicit deny |
| Import / export | JSON up to 512 KB; example policy endpoint; export |
| UI | vanilla JS, DOM-built tables, strict CSP, responsive |

## Architecture
```mermaid
flowchart LR
  P[Policy JSON] -->|validate| R[rules.parse]
  R --> A[analysis: geometry of rules]
  R --> E[evaluate: first match]
  A --> F[Findings with checks]
  E --> W[What-if decision]
  F --> UI[Browser UI]
  W --> UI
```

## Technology stack
Python 3.13, FastAPI, Uvicorn, Pydantic, pytest, httpx, Playwright (Edge channel, E2E and screenshot only).

## Installation
```powershell
cd 09-firewall-policy-analyzer
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

## Usage
```powershell
python -m uvicorn fwpolicy.app:create_app --factory --host 127.0.0.1 --port 8920
```
Open http://127.0.0.1:8920, press **Load example policy**, then try the what-if check.

```powershell
curl.exe -X POST -H "Content-Type: application/json" --data-binary "@samples/policy_example.json" http://127.0.0.1:8920/api/policy/import
curl.exe http://127.0.0.1:8920/api/analysis
```

## Testing
```powershell
python -m pytest -q                              # rule model, findings, evaluation, API
$env:FWPOL_E2E="1"; python -m pytest tests/e2e -q  # browser: example load, findings, what-if, mobile overflow
python -m pip_audit -r requirements.txt
gitleaks dir .
```

## Actual test results
Executed 2026-12-03; full detail in [reports/test-results.md](reports/test-results.md).
- **30 passed, 1 skipped** (browser test gated by `FWPOL_E2E`); **1 browser E2E passed**.
- `pip-audit`: no known vulnerabilities. `gitleaks`: no leaks.
- Defects found and fixed during the build: the overlap check reported every final deny-all against earlier allows as a conflict (now excluded, as intended); an IPv6 source address silently matched nothing instead of being refused; cramped columns wrapped words in the findings table (fixed in the screenshot review).

## Security considerations
- Policy files are untrusted input: size-capped, every field validated, IPv4 only.
- The analyser never applies a policy anywhere.
- Rule comments and messages are rendered as text only.
- No authentication: bind to loopback and load only policies you are authorised to review.

## Known limitations
- IPv4 only; no zones, interfaces, NAT, application identification, or user identity.
- Shadowing and overlap use exact geometry on the rules given; they do not know about routing, hosts behind a rule, or traffic volume (hit counts).
- An "admin port" list is a fixed set of eight ports.
- Findings are review prompts. Some overlaps are intended (for example specific denies before broad allows).
- In-memory policy; no persistence and no vendor-format import (the JSON model is this project's own).

## Future improvements
Vendor-format import (for example iptables-save or Cisco-style exports), hit-count integration, IPv6, a diff between two policy versions, and an optional "unused rule" check from logs.

## Repository layout
`fwpolicy/` (`rules`, `analysis`, `app`, `static/`) · `samples/` (example policy) · `tests/` (+`tests/e2e`) · `reports/` · `screenshots/` · `SECURITY.md` · `CHANGELOG.md`
