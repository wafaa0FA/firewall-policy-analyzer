# Test results - Firewall Policy Analyser 0.1.0

Environment: Windows 11 (10.0.26300), Python 3.13.17, FastAPI 0.165, Pydantic 2.14, Edge via Playwright. Date: 2026-12-03.

## Checks
| Check | Command | Result |
|---|---|---|
| Unit and API tests | `python -m pytest -q` | 30 passed, 1 skipped (browser test gated) |
| Browser E2E | `FWPOL_E2E=1 python -m pytest tests/e2e -q` | 1 passed: example loaded, 11 findings shown, what-if gives ALLOW by R01 and DENY by R03, no page errors, no horizontal overflow at 375 px |
| Dependency audit | `pip-audit -r requirements.txt` | No known vulnerabilities found |
| Secret scan | `gitleaks dir .` | no leaks found |

## Findings on the example policy (expected, from `samples/policy_example.json`)
| Finding | Rules | Severity |
|---|---|---|
| Allows every protocol and port from any source | R09 | critical |
| RDP from any source | R05 | high |
| Admin ports from any source | R09 | high |
| ICMP deny can never match | R10 (behind R09) | high |
| Final deny can never match for overlapping traffic | R12 (behind R09) | high |
| Allow then deny for the same web server | R01/R03, R02/R03, R06/R10 | medium |
| Duplicate copied during migration | R01/R02 | low |
| Subset of an earlier allow | R06/R08 | low |
| Disabled telnet block | R11 | info |

## Defects found and fixed during development
1. **Noise from the final deny-all**: every earlier allow was reported as overlapping the catch-all. Catch-all rules are now excluded from overlap findings; a test covers it.
2. **Silent IPv6 mismatch**: an IPv6 packet source matched no rule and was implicitly denied without an error. Packet input is now validated as IPv4.
3. **Cramped columns in the UI**: identifiers wrapped mid-word in the screenshot. Fixed with no-wrap columns and scrollable tables.

## Not tested
Vendor policy formats, real firewall exports, hit counts, IPv6, policies with thousands of rules (performance is O(n²) on the pairwise checks and was not measured at scale), concurrent users, persistence, a clean-machine install.
