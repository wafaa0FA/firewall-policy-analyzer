# Changelog

## 0.1.0 - 2026-12-03
- Ordered rule model with validation (actions, protocols, IPv4 CIDRs, port ranges, unique IDs, limits).
- Findings from rule geometry: shadowed, redundant, overlap conflicts, exposed admin ports, any-any allow, missing explicit deny-all, disabled rules.
- First-match what-if evaluation with implicit default deny.
- FastAPI service with strict CSP, example policy, import and export; vanilla UI.
- Tests: 30 unit and API tests, one gated browser test.
